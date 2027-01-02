use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_noctegis")
}

struct TempHome {
    root: PathBuf,
}

impl TempHome {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "noctegis-cli-{label}-{}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(bin())
            .arg("--home")
            .arg(&self.root)
            .args(args)
            .output()
            .expect("run noctegis")
    }

    fn init(&self) {
        let out = self.run(&["init"]);
        assert!(out.status.success(), "init failed: {out:?}");
    }

    fn audit_raw(&self) -> String {
        fs::read_to_string(self.root.join("audit.jsonl")).unwrap_or_default()
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ChildGuard(Child);

impl ChildGuard {
    fn kill_and_wait(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_socket(path: &PathBuf) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() && UnixStream::connect(path).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("broker socket {} did not appear", path.display());
}

fn broker_request(socket: &PathBuf, request: &str) -> serde_json::Value {
    let stream = UnixStream::connect(socket).expect("connect to broker");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    writeln!(writer, "{request}").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).expect("broker response is JSON")
}

#[test]
fn init_creates_locked_home_and_doctor_reports_ready() {
    let home = TempHome::new("init");
    home.init();

    let key = home.root.join("master.key");
    let policy = home.root.join("policy.json");
    assert!(key.is_file());
    assert!(policy.is_file());
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&policy).unwrap().permissions().mode() & 0o777,
        0o644
    );

    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&policy).unwrap()).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["egress"]["block_telemetry"], true);
    assert_eq!(json["proxy"]["listen"], "127.0.0.1:8787");

    // Re-running init without --force keeps the existing key.
    let key_before = fs::read(&key).unwrap();
    let out = home.run(&["init"]);
    assert!(out.status.success());
    assert_eq!(fs::read(&key).unwrap(), key_before);

    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "doctor failed: {stdout} {out:?}");
    assert!(stdout.contains("sandbox self-test: OK"), "{stdout}");
    assert!(stdout.contains("all checks passed"), "{stdout}");
}

#[test]
fn init_tightens_preexisting_home_and_doctor_checks_permissions() {
    let home = TempHome::new("perms");
    fs::set_permissions(&home.root, fs::Permissions::from_mode(0o755)).unwrap();
    home.init();
    assert_eq!(
        fs::metadata(&home.root).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // A loosened home directory must fail doctor with a fix hint.
    fs::set_permissions(&home.root, fs::Permissions::from_mode(0o755)).unwrap();
    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("home permissions: FAILED"), "{stdout}");
    assert!(stdout.contains("chmod 700"), "{stdout}");
    fs::set_permissions(&home.root, fs::Permissions::from_mode(0o700)).unwrap();

    // A world-readable master.key must fail doctor.
    let key = home.root.join("master.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("master.key"), "{stdout}");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "doctor should recover: {stdout}");
    assert!(stdout.contains("home permissions: OK"), "{stdout}");
}

#[test]
fn doctor_warns_on_non_loopback_listen_and_fails_on_writable_policy() {
    let home = TempHome::new("doctor-policy");
    home.init();

    // Non-loopback listen addresses are valid config but must be called out.
    let policy_path = home.root.join("policy.json");
    let mut policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
    policy["proxy"]["listen"] = serde_json::json!("0.0.0.0:8787");
    fs::write(&policy_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "doctor should warn, not fail: {stdout}"
    );
    assert!(stdout.contains("warning:"), "{stdout}");
    assert!(stdout.contains("not a loopback address"), "{stdout}");
    assert!(stdout.contains("--allow-non-loopback"), "{stdout}");

    // A group/world-writable policy is a failure with a fix hint.
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o664)).unwrap();
    let out = home.run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("home permissions: FAILED"), "{stdout}");
    assert!(
        stdout.contains("policy.json") && stdout.contains("group/world-writable"),
        "{stdout}"
    );

    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).unwrap();
    let out = home.run(&["doctor"]);
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn symlinked_home_files_are_refused() {
    use std::os::unix::fs::symlink;

    let home = TempHome::new("symlink");
    let target = home.root.join("target.txt");
    fs::write(&target, "untouched").unwrap();
    symlink(&target, home.root.join("master.key")).unwrap();

    let out = home.run(&["init"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout} {stderr}");
    assert!(stderr.contains("symbolic link"), "{stderr}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

    // A policy symlink is refused too.
    let home2 = TempHome::new("symlink-policy");
    let target2 = home2.root.join("target.json");
    fs::write(&target2, "untouched").unwrap();
    symlink(&target2, home2.root.join("policy.json")).unwrap();
    let out = home2.run(&["init"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains("symbolic link"), "{stderr}");
    assert_eq!(fs::read_to_string(&target2).unwrap(), "untouched");
}

#[test]
fn firewall_check_returns_allow_deny_and_exit_codes() {
    let home = TempHome::new("check");
    home.init();

    let out = home.run(&[
        "firewall",
        "check",
        "www.google-analytics.com",
        "example.com",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(
        stdout.contains("DENY  www.google-analytics.com (telemetry_block"),
        "{stdout}"
    );
    assert!(
        stdout.contains("ALLOW example.com (default_allow)"),
        "{stdout}"
    );

    let out = home.run(&["firewall", "check", "example.com", "api.github.com"]);
    assert_eq!(out.status.code(), Some(0));

    // Explicit deny rules override everything; wildcard matching is label-bounded.
    let mut policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.root.join("policy.json")).unwrap()).unwrap();
    policy["egress"]["deny"] = serde_json::json!(["*.blocked.example"]);
    policy["egress"]["allow"] = serde_json::json!(["*.sentry.io"]);
    fs::write(
        home.root.join("policy.json"),
        serde_json::to_string_pretty(&policy).unwrap(),
    )
    .unwrap();

    let out = home.run(&["firewall", "check", "api.blocked.example"]);
    assert_eq!(out.status.code(), Some(3));
    let out = home.run(&["firewall", "check", "events.sentry.io"]);
    assert_eq!(out.status.code(), Some(0));
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.contains("explicit_allow"), "{out}");
}

#[test]
fn decoy_broker_issues_isolated_decoys_and_audits_without_values() {
    let home = TempHome::new("decoy");
    home.init();

    let out = home.run(&["decoy", "bundle", "--app", "firefox"]);
    assert!(out.status.success());
    let bundle: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bundle["app"], "firefox");
    assert!(bundle["mac"].as_str().unwrap().len() == 17);
    assert_eq!(bundle["smbios_uuid"].as_str().unwrap().len(), 36);

    let out = home.run(&["decoy", "get", "--app", "firefox", "--kind", "mac"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        bundle["mac"].as_str().unwrap()
    );

    let out = home.run(&["decoy", "get", "--app", "firefox", "--kind", "nope"]);
    assert!(!out.status.success());

    // Start the broker on a private socket and query it over JSON lines.
    let socket = home.root.join("decoy.sock");
    let child = Command::new(bin())
        .arg("--home")
        .arg(&home.root)
        .args(["decoy", "serve"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn decoy broker");
    let guard = ChildGuard(child);
    wait_for_socket(&socket);

    let response = broker_request(&socket, r#"{"app":"firefox"}"#);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["bundle"]["mac"], bundle["mac"]);
    assert_eq!(response["bundle"]["smbios_uuid"], bundle["smbios_uuid"]);

    // A second broker must refuse to replace a live socket, and the first
    // broker must keep serving requests (T-DC-06).
    let second = home.run(&["decoy", "serve"]);
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !second.status.success(),
        "second broker should fail: {second:?}"
    );
    assert!(stderr.contains("already listening"), "{stderr}");
    let response = broker_request(&socket, r#"{"app":"firefox"}"#);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["bundle"]["mac"], bundle["mac"]);

    let response = broker_request(&socket, r#"{"app":"firefox","kind":"disk-serial"}"#);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["value"], bundle["disk_serial"]);
    assert!(response.get("bundle").is_none());

    let response = broker_request(&socket, r#"{"app":"other-app"}"#);
    assert_eq!(response["ok"], true);
    assert_ne!(response["bundle"]["mac"], bundle["mac"]);

    let response = broker_request(&socket, r#"{"app":"bad app name"}"#);
    assert_eq!(response["ok"], false, "{response}");
    assert!(response["error"].is_string());

    let response = broker_request(&socket, r#"{"app":"firefox","surprise":1}"#);
    assert_eq!(response["ok"], false, "{response}");

    // A SIGKILLed broker leaves a stale socket behind; a new broker must replace it.
    guard.kill_and_wait();
    assert!(
        socket.exists(),
        "expected the killed broker's socket to remain"
    );
    let child = Command::new(bin())
        .arg("--home")
        .arg(&home.root)
        .args(["decoy", "serve"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn second decoy broker");
    let guard = ChildGuard(child);
    wait_for_socket(&socket);
    let response = broker_request(&socket, r#"{"app":"firefox"}"#);
    assert_eq!(response["ok"], true, "{response}");
    guard.kill_and_wait();

    // Audit records issuance metadata but never the decoy identifiers themselves.
    let audit = home.audit_raw();
    assert!(audit.contains("\"kind\":\"decoy\""), "{audit}");
    assert!(audit.contains("\"target\":\"firefox\""), "{audit}");
    for field in [
        "mac",
        "smbios_uuid",
        "disk_serial",
        "gpu_serial",
        "canvas_seed",
    ] {
        let value = bundle[field].as_str().unwrap();
        assert!(!audit.contains(value), "audit log leaked {field}: {audit}");
    }
}

#[test]
fn decoy_broker_serves_other_clients_while_one_is_idle() {
    let home = TempHome::new("decoy-slow-client");
    home.init();

    let socket = home.root.join("decoy.sock");
    let child = Command::new(bin())
        .arg("--home")
        .arg(&home.root)
        .args(["decoy", "serve"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn decoy broker");
    let guard = ChildGuard(child);
    wait_for_socket(&socket);

    // An idle client would hold a serial broker for the full 2 s read timeout.
    let idle = UnixStream::connect(&socket).expect("connect idle client");
    thread::sleep(Duration::from_millis(50));

    let started = Instant::now();
    let response = broker_request(&socket, r#"{"app":"firefox"}"#);
    let elapsed = started.elapsed();
    assert_eq!(response["ok"], true, "{response}");
    assert!(
        elapsed < Duration::from_millis(1000),
        "normal request was blocked by idle client ({elapsed:?})"
    );

    drop(idle);
    guard.kill_and_wait();
}

#[test]
fn agent_run_confines_writes_and_blocks_home_reads_and_timeouts() {
    let home = TempHome::new("agent");
    home.init();

    let out = home.run(&["agent", "run", "--", "/bin/sh", "-c", "echo hi > out.txt"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        fs::read_to_string(home.root.join("workspace/out.txt")).unwrap(),
        "hi\n"
    );

    // Reading the Noctegis master key from inside the sandbox must fail.
    let key = home.root.join("master.key");
    let key_hex = fs::read_to_string(&key).unwrap();
    let key_secret = key_hex.trim();
    let out = home.run(&["agent", "run", "--", "/bin/cat", key.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "master key leaked to stdout");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains(key_secret),
        "master key leaked to stderr"
    );

    // Timeout exit code is 124, and the run is audited.
    let out = home.run(&[
        "agent",
        "run",
        "--timeout",
        "1",
        "--",
        "/bin/sh",
        "-c",
        "sleep 30",
    ]);
    assert_eq!(out.status.code(), Some(124), "{out:?}");

    let out = home.run(&["audit", "tail", "--limit", "10"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "agent" && e["reason"] == "exit_code=0"),
        "{stdout}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "agent" && e["reason"] == "timeout"),
        "{stdout}"
    );
    assert!(events.iter().all(|e| e["kind"] != "egress"), "{stdout}");
}

#[test]
fn audit_verify_reports_valid_chain_and_detects_tampering() {
    let home = TempHome::new("audit-verify");
    home.init();

    // No audit events yet is a valid empty log.
    let out = home.run(&["audit", "verify"]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no audit events"),
        "{out:?}"
    );

    // Generate two chained decoy issuance events.
    for kind in ["mac", "gpu-serial"] {
        let out = home.run(&["decoy", "get", "--app", "firefox", "--kind", kind]);
        assert!(out.status.success(), "{out:?}");
    }
    let raw = home.audit_raw();
    assert_eq!(raw.lines().count(), 2);
    assert!(raw.lines().all(|line| {
        line.contains("\"seq\"") && line.contains("\"prev_hash\"") && line.contains("\"hash\"")
    }));

    let out = home.run(&["audit", "verify"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("audit verify: OK"), "{stdout}");
    assert!(stdout.contains("events: 2 chained, 0 legacy"), "{stdout}");
    assert!(stdout.contains("sequence: 1..2"), "{stdout}");
    assert!(stdout.contains("head: "), "{stdout}");
    assert!(stdout.contains("local consistency only"), "{stdout}");

    // Simulate a rotated/archived segment starting at sequence 2.
    let lines: Vec<&str> = raw.lines().collect();
    fs::write(home.root.join("audit.jsonl"), format!("{}\n", lines[1])).unwrap();
    let out = home.run(&["audit", "verify"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("expected sequence 1, found 2"), "{stderr}");
    assert!(stderr.contains("--from 2"), "{stderr}");

    let out = home.run(&["audit", "verify", "--from", "2"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sequence: 2..2"), "{stdout}");
    assert!(stdout.contains("started at sequence 2"), "{stdout}");

    // Tampering with a field is detected with the line number.
    let tampered = lines[1].replace("firefox", "chrome");
    assert_ne!(tampered, lines[1]);
    fs::write(home.root.join("audit.jsonl"), format!("{tampered}\n")).unwrap();
    let out = home.run(&["audit", "verify", "--from", "2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("line 1") && stderr.contains("HMAC mismatch"),
        "{stderr}"
    );

    // Rotating master.key warns and fails verification of the old chain.
    let out = home.run(&["init", "--force"]);
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("previous master.key"), "{stderr}");
    let out = home.run(&["audit", "verify", "--from", "2"]);
    assert!(!out.status.success());
}

#[test]
fn unknown_policy_fields_and_missing_init_fail_cleanly() {
    let home = TempHome::new("errors");

    // Not initialized yet.
    let out = home.run(&["firewall", "check", "example.com"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not initialized"));

    home.init();
    let mut policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.root.join("policy.json")).unwrap()).unwrap();
    policy["unknown"] = serde_json::json!(true);
    fs::write(
        home.root.join("policy.json"),
        serde_json::to_string(&policy).unwrap(),
    )
    .unwrap();
    let out = home.run(&["firewall", "check", "example.com"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown field"));
}
