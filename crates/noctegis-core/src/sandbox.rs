//! Rootless Linux sandbox for local AI agents and tools (Phase 1).
//!
//! Defences applied before `exec`:
//! * fresh user + network namespace (no network interfaces are reachable);
//! * Landlock filesystem allowlist: runtime paths read-only, workspace
//!   read-write, everything else denied;
//! * cleared environment, private `HOME`/`TMPDIR` inside the workspace;
//! * `no_new_privs`, resource limits, wall-clock timeout and process-group kill.
//!
//! This is a process sandbox, not a virtual machine. Firecracker microVMs and
//! WebAssembly sandboxes are Phase 3 work. The sandbox fails closed: if user
//! namespaces or Landlock are unavailable, the command is not started.

use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetStatus,
};

use crate::error::{Error, Result};

/// Read-only directories that make up a minimal Linux runtime.
const RUNTIME_RO_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"];

/// Read-only configuration and device paths required by common runtimes.
const RUNTIME_RO_PATHS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/passwd",
    "/etc/group",
    "/dev/urandom",
    "/dev/random",
    "/dev/zero",
];

const SANDBOX_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const MAX_FSIZE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_OPEN_FILES: u64 = 256;

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// Workspace directory. It is created if missing and becomes the only
    /// read-write filesystem subtree visible to the agent.
    pub workdir: PathBuf,
    /// Wall-clock limit in seconds.
    pub timeout_secs: u64,
    /// Extra read-only paths granted to the agent (absolute paths).
    pub read_only_paths: Vec<PathBuf>,
    /// A directory tree that must never be inside the granted workspace
    /// (the Noctegis home, which holds the master key and policy).
    pub protected_root: Option<PathBuf>,
    /// Program and arguments, with `command[0]` being the executable.
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
}

impl SandboxOutcome {
    pub fn shell_exit_code(&self) -> i32 {
        if self.timed_out {
            124
        } else if let Some(code) = self.exit_code {
            code
        } else {
            128 + self.signal.unwrap_or(0)
        }
    }
}

/// Run `spec.command` inside the sandbox and wait for it (or kill it on timeout).
pub fn run_sandboxed(spec: &SandboxSpec) -> Result<SandboxOutcome> {
    if spec.command.is_empty() {
        return Err(Error::Sandbox(
            "no command given (use `-- <command> [args...]`)".into(),
        ));
    }
    if spec.timeout_secs == 0 {
        return Err(Error::Sandbox(
            "timeout must be greater than 0 seconds".into(),
        ));
    }
    if !spec.workdir.is_absolute() {
        return Err(Error::Sandbox(format!(
            "workdir must be an absolute path (got {})",
            spec.workdir.display()
        )));
    }

    let workdir = prepare_workspace(&spec.workdir, spec.protected_root.as_deref())?;
    let protected_canonical = spec
        .protected_root
        .as_deref()
        .and_then(|root| fs::canonicalize(root).ok());

    let mut extra_ro = Vec::new();
    for raw in &spec.read_only_paths {
        if !raw.is_absolute() {
            return Err(Error::Sandbox(format!(
                "read-only path must be absolute (got {})",
                raw.display()
            )));
        }
        let path = fs::canonicalize(raw)
            .map_err(|e| Error::Sandbox(format!("read-only path {}: {e}", raw.display())))?;
        if path == Path::new("/") {
            return Err(Error::Sandbox(
                "refusing to grant read-only access to '/' as it nullifies filesystem confinement"
                    .into(),
            ));
        }
        // A read-only grant on an ancestor would expose the Noctegis home
        // (master key, policy, audit log) even though it is not the workdir.
        if let Some(protected) = &protected_canonical {
            if protected.starts_with(&path) {
                return Err(Error::Sandbox(format!(
                    "refusing read-only grant {}: it contains protected directory {}",
                    path.display(),
                    protected.display()
                )));
            }
        }
        extra_ro.push(path);
    }

    let ruleset = build_landlock_ruleset(&workdir, &extra_ro)?;
    let program = resolve_program(&spec.command[0])?;

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let uid_map = format!("0 {uid} 1\n").into_bytes();
    let gid_map = format!("0 {gid} 1\n").into_bytes();
    let cpu_limit = spec.timeout_secs.saturating_add(5);

    let mut command = Command::new(&program);
    command
        .args(&spec.command[1..])
        .current_dir(&workdir)
        .env_clear()
        .env("HOME", &workdir)
        .env("TMPDIR", workdir.join(".tmp"))
        .env("XDG_CONFIG_HOME", workdir.join(".config"))
        .env("XDG_CACHE_HOME", workdir.join(".cache"))
        .env("XDG_DATA_HOME", workdir.join(".local/share"))
        .env("XDG_STATE_HOME", workdir.join(".local/state"))
        .env("PATH", SANDBOX_PATH)
        .env("LANG", "C.UTF-8")
        .process_group(0);

    // Registration order matters: namespaces first, then resource limits, then
    // Landlock last (after this point /proc/self/uid_map would be unreachable).
    unsafe {
        command.pre_exec(move || isolate_network(&uid_map, &gid_map));
        command.pre_exec(move || apply_resource_limits(cpu_limit));
        let mut ruleset_slot = Some(ruleset);
        command.pre_exec(move || {
            let ruleset = ruleset_slot
                .take()
                .ok_or_else(|| io::Error::other("sandbox ruleset already consumed"))?;
            let status = ruleset
                .restrict_self()
                .map_err(|e| io::Error::other(format!("Landlock restrict_self failed: {e}")))?;
            if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
                return Err(io::Error::other(format!(
                    "Landlock was not fully enforced (status: {:?}, no_new_privs: {})",
                    status.ruleset, status.no_new_privs
                )));
            }
            Ok(())
        });
    }

    let started = Instant::now();
    let mut child = command.spawn().map_err(|e| {
        Error::Sandbox(format!(
            "failed to start sandboxed command (Linux 5.13+, Landlock and unprivileged user namespaces are required): {e}"
        ))
    })?;

    let deadline = started + Duration::from_secs(spec.timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(SandboxOutcome {
                    exit_code: status.code(),
                    signal: status.signal(),
                    timed_out: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    // Negative pid targets the whole process group created by process_group(0).
                    unsafe {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let status = child.wait().map_err(|e| {
                        Error::Sandbox(format!("failed to reap timed-out process: {e}"))
                    })?;
                    return Ok(SandboxOutcome {
                        exit_code: status.code(),
                        signal: status.signal(),
                        timed_out: true,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(Error::Sandbox(format!(
                    "failed to wait for child process: {e}"
                )));
            }
        }
    }
}

fn prepare_workspace(raw: &Path, protected_root: Option<&Path>) -> Result<PathBuf> {
    fs::create_dir_all(raw).map_err(|e| Error::io(raw, e))?;
    let workdir = fs::canonicalize(raw).map_err(|e| Error::io(raw, e))?;
    if workdir == Path::new("/") {
        return Err(Error::Sandbox(
            "refusing to use '/' as the agent workspace".into(),
        ));
    }
    if let Some(protected) = protected_root {
        if let Ok(protected) = fs::canonicalize(protected) {
            if protected.starts_with(&workdir) {
                return Err(Error::Sandbox(format!(
                    "workdir {} would grant access to protected directory {}",
                    workdir.display(),
                    protected.display()
                )));
            }
        }
    }
    for sub in [".tmp", ".config", ".cache", ".local/share", ".local/state"] {
        let dir = workdir.join(sub);
        fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
    }
    Ok(workdir)
}

fn resolve_program(program: &str) -> Result<PathBuf> {
    if program.is_empty() {
        return Err(Error::Sandbox("empty command".into()));
    }
    if program.contains('/') {
        return Ok(PathBuf::from(program));
    }
    for dir in SANDBOX_PATH.split(':') {
        let candidate = Path::new(dir).join(program);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Ok(candidate);
            }
        }
    }
    Err(Error::Sandbox(format!(
        "program {program:?} not found in sandbox PATH ({SANDBOX_PATH}); absolute paths must be under an allowed read-only path"
    )))
}

fn build_landlock_ruleset(workdir: &Path, extra_ro: &[PathBuf]) -> Result<RulesetCreated> {
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|e| Error::Sandbox(format!("Landlock handle_access failed: {e}")))?
        .create()
        .map_err(|e| {
            Error::Sandbox(format!(
                "Landlock is unavailable or not enforced by this kernel: {e}"
            ))
        })?;

    for path in RUNTIME_RO_DIRS {
        let path = Path::new(path);
        if path.exists() {
            ruleset = add_ro_rule(ruleset, path)?;
        }
    }
    for path in RUNTIME_RO_PATHS {
        let path = Path::new(path);
        if path.exists() {
            ruleset = add_ro_rule(ruleset, path)?;
        }
    }
    if Path::new("/dev/null").exists() {
        ruleset = add_rule(
            ruleset,
            Path::new("/dev/null"),
            AccessFs::ReadFile | AccessFs::WriteFile,
        )?;
    }
    for path in extra_ro {
        ruleset = add_ro_rule(ruleset, path)?;
    }

    // Full read/write access to the dedicated workspace subtree only.
    ruleset = add_rule(ruleset, workdir, AccessFs::from_all(ABI::V1))?;
    Ok(ruleset)
}

fn add_ro_rule(ruleset: RulesetCreated, path: &Path) -> Result<RulesetCreated> {
    let meta = fs::metadata(path).map_err(|e| {
        Error::Sandbox(format!(
            "cannot stat read-only path {}: {e}",
            path.display()
        ))
    })?;
    let access: landlock::BitFlags<AccessFs> = if meta.is_dir() {
        AccessFs::from_read(ABI::V1)
    } else {
        AccessFs::ReadFile.into()
    };
    add_rule(ruleset, path, access)
}

fn add_rule(
    ruleset: RulesetCreated,
    path: &Path,
    access: landlock::BitFlags<AccessFs>,
) -> Result<RulesetCreated> {
    let fd = PathFd::new(path).map_err(|e| {
        Error::Sandbox(format!(
            "cannot open path for Landlock rule {}: {e}",
            path.display()
        ))
    })?;
    ruleset.add_rule(PathBeneath::new(fd, access)).map_err(|e| {
        Error::Sandbox(format!(
            "cannot add Landlock rule for {}: {e}",
            path.display()
        ))
    })
}

fn isolate_network(uid_map: &[u8], gid_map: &[u8]) -> io::Result<()> {
    let ret = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    match write_proc(c"/proc/self/setgroups", b"deny") {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    write_proc(c"/proc/self/uid_map", uid_map)?;
    write_proc(c"/proc/self/gid_map", gid_map)?;
    Ok(())
}

fn write_proc(path: &CStr, content: &[u8]) -> io::Result<()> {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut written = 0usize;
    let mut result = Ok(());
    while written < content.len() {
        let n = unsafe {
            libc::write(
                fd,
                content[written..].as_ptr().cast(),
                content.len() - written,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            result = Err(err);
            break;
        }
        written += n as usize;
    }
    unsafe {
        libc::close(fd);
    }
    result
}

fn apply_resource_limits(cpu_seconds: u64) -> io::Result<()> {
    set_rlimit(libc::RLIMIT_CPU, cpu_seconds, cpu_seconds)?;
    set_rlimit(libc::RLIMIT_CORE, 0, 0)?;
    set_rlimit(libc::RLIMIT_NOFILE, MAX_OPEN_FILES, MAX_OPEN_FILES)?;
    set_rlimit(libc::RLIMIT_FSIZE, MAX_FSIZE_BYTES, MAX_FSIZE_BYTES)?;
    Ok(())
}

fn set_rlimit(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    let ret = unsafe { libc::setrlimit(resource, &limit) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
