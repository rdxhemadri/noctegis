use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use noctegis_core::sandbox::{SandboxSpec, run_sandboxed};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "noctegis-sandbox-test-{label}-{}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn spec(workdir: &Path, protected: Option<&Path>, command: &[&str]) -> SandboxSpec {
    SandboxSpec {
        workdir: workdir.to_path_buf(),
        timeout_secs: 10,
        read_only_paths: Vec::new(),
        protected_root: protected.map(Path::to_path_buf),
        command: command.iter().map(|s| s.to_string()).collect(),
    }
}

fn sh(script: &str) -> Vec<&str> {
    vec!["/bin/sh", "-c", script]
}

#[test]
fn writes_inside_workspace_but_cannot_read_outside_or_protected_root() {
    let base = TempDir::new("confinement");
    let workdir = base.path.join("workspace");
    let protected = base.path.join("home");
    fs::create_dir_all(&protected).unwrap();
    fs::write(protected.join("master.key"), "super-secret-key-material\n").unwrap();
    fs::set_permissions(
        protected.join("master.key"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(base.path.join("outside.txt"), "outside data\n").unwrap();

    let command = sh("echo sandbox-ok > out.txt");
    let outcome = run_sandboxed(&spec(&workdir, Some(&protected), &command)).unwrap();
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
    assert!(!outcome.timed_out);
    assert_eq!(
        fs::read_to_string(workdir.join("out.txt")).unwrap(),
        "sandbox-ok\n"
    );

    // A file outside the workspace but not under protected_root is still denied.
    let outside = base.path.join("outside.txt");
    let outcome = run_sandboxed(&spec(
        &workdir,
        Some(&protected),
        &["/bin/cat", outside.to_str().unwrap()],
    ))
    .unwrap();
    assert_ne!(
        outcome.exit_code,
        Some(0),
        "read outside workspace succeeded"
    );

    // The Noctegis home (master key) must never be readable from the sandbox.
    let key = protected.join("master.key");
    let outcome = run_sandboxed(&spec(
        &workdir,
        Some(&protected),
        &["/bin/cat", key.to_str().unwrap()],
    ))
    .unwrap();
    assert_ne!(
        outcome.exit_code,
        Some(0),
        "master key readable from sandbox"
    );
}

#[test]
fn read_only_grants_work_but_ancestors_of_the_protected_root_are_rejected() {
    let base = TempDir::new("ro-grants");
    let workdir = base.path.join("workspace");
    let protected = base.path.join("home");
    let shared = base.path.join("models");
    fs::create_dir_all(&protected).unwrap();
    fs::create_dir_all(&shared).unwrap();
    fs::write(protected.join("master.key"), "secret\n").unwrap();
    fs::write(shared.join("model.txt"), "model-data\n").unwrap();

    let mut ok = spec(
        &workdir,
        Some(&protected),
        &["/bin/cat", shared.join("model.txt").to_str().unwrap()],
    );
    ok.read_only_paths.push(shared.clone());
    let outcome = run_sandboxed(&ok).unwrap();
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");

    // Granting an ancestor of the protected root would expose master.key.
    let mut bad = spec(&workdir, Some(&protected), &["/bin/true"]);
    bad.read_only_paths.push(base.path.clone());
    let error = run_sandboxed(&bad).unwrap_err().to_string();
    assert!(error.contains("protected directory"), "{error}");

    // Granting the protected root itself is rejected for the same reason.
    let mut bad = spec(&workdir, Some(&protected), &["/bin/true"]);
    bad.read_only_paths.push(protected.clone());
    assert!(run_sandboxed(&bad).is_err());

    // The workdir may not contain the protected root either.
    let bad = spec(&base.path, Some(&protected), &["/bin/true"]);
    let error = run_sandboxed(&bad).unwrap_err().to_string();
    assert!(error.contains("protected directory"), "{error}");
}

#[test]
fn network_is_unavailable_inside_the_sandbox() {
    let base = TempDir::new("network");
    let workdir = base.path.join("workspace");
    let protected = base.path.join("home");
    fs::create_dir_all(&protected).unwrap();

    if !Path::new("/bin/bash").exists() {
        eprintln!("skipping network probe: /bin/bash not available");
        return;
    }

    // With an empty network namespace (loopback down) even localhost is unreachable.
    let mut probe = spec(
        &workdir,
        Some(&protected),
        &["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/9"],
    );
    probe.timeout_secs = 3;
    let outcome = run_sandboxed(&probe).unwrap();
    assert_ne!(
        outcome.exit_code,
        Some(0),
        "TCP connect unexpectedly succeeded inside sandbox: {outcome:?}"
    );
}

#[test]
fn timeout_kills_the_process_group_and_exit_codes_propagate() {
    let base = TempDir::new("timeout");
    let workdir = base.path.join("workspace");
    let protected = base.path.join("home");
    fs::create_dir_all(&protected).unwrap();

    let mut slow = spec(
        &workdir,
        Some(&protected),
        &["/bin/sh", "-c", "sleep 30 & wait"],
    );
    slow.timeout_secs = 1;
    let started = Instant::now();
    let outcome = run_sandboxed(&slow).unwrap();
    assert!(outcome.timed_out, "{outcome:?}");
    assert_eq!(outcome.shell_exit_code(), 124);
    assert!(
        started.elapsed().as_secs() < 10,
        "timeout did not kill the process group promptly"
    );

    let mut failing = spec(&workdir, Some(&protected), &["/bin/sh", "-c", "exit 7"]);
    failing.timeout_secs = 5;
    let outcome = run_sandboxed(&failing).unwrap();
    assert!(!outcome.timed_out);
    assert_eq!(outcome.exit_code, Some(7));
}

#[test]
fn environment_is_cleared_and_workspace_is_the_home() {
    let base = TempDir::new("env");
    let workdir = base.path.join("workspace");
    let protected = base.path.join("home");
    fs::create_dir_all(&protected).unwrap();

    // HOME must point at the canonical workspace; PATH is the fixed sandbox PATH.
    fs::create_dir_all(&workdir).unwrap();
    let canonical = fs::canonicalize(&workdir).unwrap();
    let script = format!(
        "test \"$HOME\" = \"{}\" && test \"$PWD\" = \"$HOME\" && test \"$PATH\" = \"/usr/local/bin:/usr/bin:/bin\" && test \"$LANG\" = \"C.UTF-8\"",
        canonical.display()
    );
    let outcome = run_sandboxed(&spec(&workdir, Some(&protected), &sh(&script))).unwrap();
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
    assert!(canonical.join(".tmp").is_dir());
}

#[test]
fn invalid_specs_are_rejected() {
    let base = TempDir::new("invalid");
    let protected = base.path.join("home");
    fs::create_dir_all(&protected).unwrap();

    // Empty command.
    let empty = SandboxSpec {
        workdir: base.path.join("w"),
        timeout_secs: 5,
        read_only_paths: Vec::new(),
        protected_root: Some(protected.clone()),
        command: Vec::new(),
    };
    assert!(run_sandboxed(&empty).is_err());

    // Zero timeout.
    let mut zero = spec(&base.path.join("w"), Some(&protected), &["/bin/true"]);
    zero.timeout_secs = 0;
    assert!(run_sandboxed(&zero).is_err());

    // Relative workspace and '/'.
    let relative = spec(
        Path::new("relative/workspace"),
        Some(&protected),
        &["/bin/true"],
    );
    assert!(run_sandboxed(&relative).is_err());
    let root = spec(Path::new("/"), Some(&protected), &["/bin/true"]);
    assert!(run_sandboxed(&root).is_err());

    // Relative and '/' read-only grants.
    let mut ro_relative = spec(&base.path.join("w"), Some(&protected), &["/bin/true"]);
    ro_relative
        .read_only_paths
        .push(PathBuf::from("relative/path"));
    assert!(run_sandboxed(&ro_relative).is_err());
    let mut ro_root = spec(&base.path.join("w"), Some(&protected), &["/bin/true"]);
    ro_root.read_only_paths.push(PathBuf::from("/"));
    assert!(run_sandboxed(&ro_root).is_err());
}
