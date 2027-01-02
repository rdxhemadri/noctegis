use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::home::{NOFOLLOW_FLAGS, NoctegisHome, open_nofollow_error};

/// One line in `audit.jsonl`.
///
/// Audit events intentionally carry metadata only: never payload bodies,
/// URLs, prompts, tokens, or decoy secret values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts_unix_ms: u64,
    pub kind: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub reason: String,
}

impl AuditEvent {
    pub fn new(
        kind: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        decision: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            ts_unix_ms: now_unix_ms(),
            kind: kind.into(),
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            decision: decision.into(),
            reason: reason.into(),
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Append one event to `<home>/audit.jsonl` (mode 0600, created on demand).
pub fn append_event(home: &NoctegisHome, event: &AuditEvent) -> Result<()> {
    home.ensure_root()?;
    let path = home.audit_path();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(&path)
        .map_err(|e| open_nofollow_error(&path, e))?;
    // `.mode()` only applies when the file is created; correct a pre-existing
    // audit log with looser permissions too (T-CL-05).
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::io(&path, e))?;
    // Serialize writers (the broker handles clients concurrently) and write
    // the whole line in one call so events can never interleave.
    let _lock = ExclusiveFileLock::acquire(&file, &path)?;
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|e| Error::io(&path, e))?;
    Ok(())
}

/// Advisory exclusive `flock` held for the duration of an append. The lock is
/// released automatically when the file descriptor is closed, and explicitly
/// on drop.
struct ExclusiveFileLock {
    fd: std::os::unix::io::RawFd,
}

impl ExclusiveFileLock {
    fn acquire(file: &fs::File, path: &Path) -> Result<Self> {
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `flock` only operates on the valid open descriptor.
            let ret = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if ret == 0 {
                return Ok(Self { fd });
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::io(path, error));
        }
    }
}

impl Drop for ExclusiveFileLock {
    fn drop(&mut self) {
        // SAFETY: the caller keeps the file open until the end of the append.
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

/// Maximum bytes scanned from the end of the audit log by [`read_tail`].
/// Older entries beyond this window are not returned; archive or rotate the
/// log if you need them.
const TAIL_MAX_BYTES: u64 = 16 * 1024 * 1024;
const TAIL_CHUNK_BYTES: usize = 8 * 1024;
/// Lines longer than this are treated as malformed and skipped, so a corrupt
/// file cannot force unbounded buffering.
const TAIL_MAX_LINE_BYTES: usize = 64 * 1024;

/// Read up to the last `limit` well-formed events from `audit.jsonl`.
///
/// The file is scanned backwards in fixed-size chunks, so memory use is
/// bounded by `limit`, the chunk size, and the longest accepted line rather
/// than by the size of the log (T-EG-12). A missing audit file yields an empty
/// list. Malformed or blank lines are skipped.
pub fn read_tail(home: &NoctegisHome, limit: usize) -> Result<Vec<AuditEvent>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let path = home.audit_path();
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(open_nofollow_error(&path, e)),
    };
    let len = file.metadata().map_err(|e| Error::io(&path, e))?.len();
    if len == 0 {
        return Ok(Vec::new());
    }

    let min_pos = len.saturating_sub(TAIL_MAX_BYTES);
    let mut pos = len;
    // Bytes of a line that continues into chunks already scanned to the right.
    let mut pending: Vec<u8> = Vec::new();
    let mut oversized = false;
    let mut events: Vec<AuditEvent> = Vec::new();

    while pos > min_pos && events.len() < limit {
        let start = pos.saturating_sub(TAIL_CHUNK_BYTES as u64).max(min_pos);
        let size = (pos - start) as usize;
        let mut buf = vec![0u8; size];
        file.seek(SeekFrom::Start(start))
            .map_err(|e| Error::io(&path, e))?;
        file.read_exact(&mut buf).map_err(|e| Error::io(&path, e))?;
        pos = start;

        let newlines: Vec<usize> = buf
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (b == b'\n').then_some(i))
            .collect();
        if newlines.is_empty() {
            if !oversized {
                if pending.len() + buf.len() > TAIL_MAX_LINE_BYTES {
                    oversized = true;
                    pending.clear();
                } else {
                    let mut combined = buf;
                    combined.extend_from_slice(&pending);
                    pending = combined;
                }
            }
            continue;
        }

        // The bytes after the last newline finish the line whose prefix is in
        // `pending` (or at the end of the file, where `pending` is empty).
        let last_nl = newlines[newlines.len() - 1];
        if !oversized {
            let tail = &buf[last_nl + 1..];
            if !pending.is_empty() || !tail.is_empty() {
                let mut line = Vec::with_capacity(tail.len() + pending.len());
                line.extend_from_slice(tail);
                line.extend_from_slice(&pending);
                if let Some(event) = parse_event_line(&line) {
                    events.push(event);
                }
            }
        }
        oversized = false;
        pending.clear();

        // Complete lines between newlines, newest first.
        let mut right = last_nl;
        for &left in newlines[..newlines.len() - 1].iter().rev() {
            if events.len() >= limit {
                break;
            }
            if let Some(event) = parse_event_line(&buf[left + 1..right]) {
                events.push(event);
            }
            right = left;
        }
        if events.len() >= limit {
            break;
        }

        // Bytes before the first newline are a fragment; keep scanning left.
        let first_nl = newlines[0];
        if first_nl > 0 {
            if first_nl > TAIL_MAX_LINE_BYTES {
                oversized = true;
            } else {
                pending = buf[..first_nl].to_vec();
            }
        }
    }

    // The first line of the file has no preceding newline.
    if pos == 0 && events.len() < limit && !oversized && !pending.is_empty() {
        if let Some(event) = parse_event_line(&pending) {
            events.push(event);
        }
    }

    events.reverse();
    Ok(events)
}

fn parse_event_line(bytes: &[u8]) -> Option<AuditEvent> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    serde_json::from_str::<AuditEvent>(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_home(label: &str) -> (NoctegisHome, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "noctegis-audit-{label}-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let home = NoctegisHome::from_root(&dir);
        home.ensure_root().unwrap();
        (home, dir)
    }

    fn event(target: &str) -> AuditEvent {
        AuditEvent::new(
            "egress",
            "proxy",
            "request",
            target,
            "allow",
            "default_allow",
        )
    }

    #[test]
    fn append_and_tail_round_trip() {
        let (home, dir) = temp_home("round-trip");
        for i in 0..3 {
            append_event(&home, &event(&format!("host{i}.example"))).unwrap();
        }

        let tail = read_tail(&home, 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].target, "host1.example");
        assert_eq!(tail[1].target, "host2.example");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_enforces_0600_on_existing_file_and_refuses_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "noctegis-audit-perm-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let home = NoctegisHome::from_root(&dir);
        home.ensure_root().unwrap();

        fs::write(home.audit_path(), "").unwrap();
        fs::set_permissions(home.audit_path(), fs::Permissions::from_mode(0o644)).unwrap();
        let event = AuditEvent::new("test", "cli", "run", "target", "allow", "ok");
        append_event(&home, &event).unwrap();
        assert_eq!(
            fs::metadata(home.audit_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let target = dir.join("elsewhere");
        fs::write(&target, "keep").unwrap();
        fs::remove_file(home.audit_path()).unwrap();
        symlink(&target, home.audit_path()).unwrap();
        let err = append_event(&home, &event).unwrap_err().to_string();
        assert!(err.contains("symbolic link"), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_appends_never_interleave_lines() {
        let (home, dir) = temp_home("concurrent");
        let mut threads = Vec::new();
        for t in 0..8 {
            let home = home.clone();
            threads.push(std::thread::spawn(move || {
                for i in 0..25 {
                    append_event(&home, &event(&format!("t{t}-i{i}.example"))).unwrap();
                }
            }));
        }
        for handle in threads {
            handle.join().unwrap();
        }

        let raw = fs::read_to_string(home.audit_path()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 200);
        for line in lines {
            serde_json::from_str::<AuditEvent>(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_reads_many_lines_across_chunk_boundaries() {
        let (home, dir) = temp_home("large");
        let count = 5_000;
        let mut raw = String::new();
        for i in 0..count {
            raw.push_str(&serde_json::to_string(&event(&format!("host{i}.example"))).unwrap());
            raw.push('\n');
        }
        fs::write(home.audit_path(), raw).unwrap();

        for limit in [1, 2, 7, 100, 1000, 5000, 6000] {
            let tail = read_tail(&home, limit).unwrap();
            let expected = limit.min(count);
            assert_eq!(tail.len(), expected, "limit {limit}");
            assert_eq!(tail[0].target, format!("host{}.example", count - expected));
            assert_eq!(
                tail[expected - 1].target,
                format!("host{}.example", count - 1)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_skips_malformed_and_blank_lines() {
        let (home, dir) = temp_home("malformed");
        let good1 = serde_json::to_string(&event("one.example")).unwrap();
        let good2 = serde_json::to_string(&event("two.example")).unwrap();
        let raw = format!("{good1}\n\nnot json\n{{\"partial\":\n{good2}\n\n");
        fs::write(home.audit_path(), raw).unwrap();

        let tail = read_tail(&home, 10).unwrap();
        assert_eq!(tail.len(), 2, "{tail:?}");
        assert_eq!(tail[0].target, "one.example");
        assert_eq!(tail[1].target, "two.example");

        // A malformed trailing line without a newline is skipped.
        fs::write(home.audit_path(), format!("{good1}\n{{broken")).unwrap();
        let tail = read_tail(&home, 10).unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].target, "one.example");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_handles_empty_missing_and_unterminated_files() {
        let (home, dir) = temp_home("edges");
        assert!(read_tail(&home, 5).unwrap().is_empty());

        fs::write(home.audit_path(), "").unwrap();
        assert!(read_tail(&home, 5).unwrap().is_empty());

        let good = serde_json::to_string(&event("no-newline.example")).unwrap();
        fs::write(home.audit_path(), &good).unwrap();
        let tail = read_tail(&home, 5).unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].target, "no-newline.example");

        assert!(read_tail(&home, 0).unwrap().is_empty());

        // Non-UTF-8 bytes never panic.
        fs::write(home.audit_path(), b"\xff\xfe\n").unwrap();
        assert!(read_tail(&home, 5).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
