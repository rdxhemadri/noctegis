use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::home::{NOFOLLOW_FLAGS, NoctegisHome, open_nofollow_error};

type HmacSha256 = Hmac<Sha256>;

/// Previous-hash value for the first event in a hash chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Length of hex-encoded HMAC-SHA256 values in chained audit events.
const HASH_HEX_LEN: usize = 64;
const AUDIT_KEY_DOMAIN: &[u8] = b"noctegis audit hmac key v2";
const AUDIT_EVENT_DOMAIN: &[u8] = b"noctegis audit event v2";

/// One line in `audit.jsonl`.
///
/// Audit events intentionally carry metadata only: never payload bodies,
/// URLs, prompts, tokens, or decoy secret values.
///
/// Events appended since audit format v2 also carry additive chain fields:
/// a 1-based `seq`, the previous event's HMAC (`prev_hash`), and the event's
/// HMAC (`hash`, keyed with a subkey derived from `master.key`). Legacy v1
/// lines without these fields remain readable; they are reported as
/// unchained by [`verify_audit`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts_unix_ms: u64,
    pub kind: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub reason: String,
    /// 1-based position in the audit hash chain (absent on legacy lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// `hash` of the previous chained event, or [`AUDIT_GENESIS_HASH`] for `seq == 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    /// Hex HMAC-SHA256 over this event's fields, `seq`, and `prev_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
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
            seq: None,
            prev_hash: None,
            hash: None,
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

/// Derive the audit HMAC key from `master.key` so decoy and audit uses of the
/// master secret are domain-separated.
fn derived_audit_key(master_key: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts any key length");
    mac.update(AUDIT_KEY_DOMAIN);
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// HMAC-SHA256 over the event's metadata fields, `seq`, and `prev_hash`.
///
/// Fields are length-prefixed (except fixed-width integers and the fixed-length
/// previous hash) so no two distinct events can produce the same input.
fn event_hash(key: &[u8; 32], event: &AuditEvent, seq: u64, prev_hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(AUDIT_EVENT_DOMAIN);
    mac.update(&seq.to_be_bytes());
    mac.update(&(prev_hash.len() as u64).to_be_bytes());
    mac.update(prev_hash.as_bytes());
    mac.update(&event.ts_unix_ms.to_be_bytes());
    for field in [
        &event.kind,
        &event.actor,
        &event.action,
        &event.target,
        &event.decision,
        &event.reason,
    ] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    hex::encode(mac.finalize().into_bytes())
}

fn is_hex_hash(value: &str) -> bool {
    value.len() == HASH_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict on-disk representation used by the append and verify paths.
///
/// Unlike [`AuditEvent`] (which deliberately ignores unknown fields for
/// forward compatibility), verification rejects unknown keys, duplicate
/// fields, and missing or partial chain metadata.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAuditLine {
    ts_unix_ms: u64,
    kind: String,
    actor: String,
    action: String,
    target: String,
    decision: String,
    reason: String,
    #[serde(default)]
    seq: Option<u64>,
    #[serde(default)]
    prev_hash: Option<String>,
    #[serde(default)]
    hash: Option<String>,
}

impl StoredAuditLine {
    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "line is not valid UTF-8".to_string())?;
        let text = text.trim();
        if text.is_empty() {
            return Err("line is empty".into());
        }
        serde_json::from_str::<Self>(text).map_err(|e| format!("invalid JSON: {e}"))
    }

    fn chain(&self) -> std::result::Result<Option<(u64, &str, &str)>, &'static str> {
        match (self.seq, self.prev_hash.as_deref(), self.hash.as_deref()) {
            (None, None, None) => Ok(None),
            (Some(seq), Some(prev_hash), Some(hash)) => Ok(Some((seq, prev_hash, hash))),
            _ => Err("incomplete chain fields (seq, prev_hash, hash must appear together)"),
        }
    }

    fn audit_event(&self) -> AuditEvent {
        AuditEvent {
            ts_unix_ms: self.ts_unix_ms,
            kind: self.kind.clone(),
            actor: self.actor.clone(),
            action: self.action.clone(),
            target: self.target.clone(),
            decision: self.decision.clone(),
            reason: self.reason.clone(),
            seq: self.seq,
            prev_hash: self.prev_hash.clone(),
            hash: self.hash.clone(),
        }
    }
}

/// Advisory exclusive lock file serializing append (and future rotation)
/// across proxy, decoy broker, and CLI processes.
struct AuditLock {
    file: fs::File,
}

impl AuditLock {
    fn acquire(home: &NoctegisHome) -> Result<Self> {
        let path = home.audit_lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW_FLAGS)
            .open(&path)
            .map_err(|e| open_nofollow_error(&path, e))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::io(&path, e))?;
        loop {
            // SAFETY: `flock` operates on the valid open descriptor.
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if ret == 0 {
                return Ok(Self { file });
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::io(&path, error));
        }
    }
}

impl Drop for AuditLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is open for the lifetime of this guard.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Append one event to `<home>/audit.jsonl` (mode 0600, created on demand).
///
/// The event is HMAC-chained to the previous line (T-EG-11). Appends are
/// serialized with an exclusive `flock` on `<home>/audit.lock` and written as
/// one buffer. If the existing tail is malformed or fails HMAC verification
/// (tampering, or `master.key` was rotated), the append fails closed instead
/// of extending an unverifiable chain.
pub fn append_event(home: &NoctegisHome, event: &AuditEvent) -> Result<()> {
    home.ensure_root()?;
    let master_key = home.read_master_key()?;
    let audit_key = derived_audit_key(&master_key);
    let _lock = AuditLock::acquire(home)?;

    let path = home.audit_path();
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(&path)
        .map_err(|e| open_nofollow_error(&path, e))?;
    // `.mode()` only applies when the file is created; correct a pre-existing
    // audit log with looser permissions too (T-CL-05).
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::io(&path, e))?;

    let (seq, prev_hash, unterminated) = match read_last_line(&mut file, &path)? {
        None => (1u64, AUDIT_GENESIS_HASH.to_string(), false),
        Some((line, terminated)) => {
            let stored = StoredAuditLine::parse(&line).map_err(|reason| {
                Error::Audit(format!(
                    "refusing to append to {}: last line is malformed ({reason}); run `noctegis audit verify`",
                    path.display()
                ))
            })?;
            match stored.chain().map_err(|reason| {
                Error::Audit(format!(
                    "refusing to append to {}: {reason}; run `noctegis audit verify`",
                    path.display()
                ))
            })? {
                // Legacy v1 lines are readable, so a new chain starts after them.
                None => (1u64, AUDIT_GENESIS_HASH.to_string(), !terminated),
                Some((last_seq, last_prev, last_hash)) => {
                    if last_seq == 0 || !is_hex_hash(last_prev) || !is_hex_hash(last_hash) {
                        return Err(Error::Audit(format!(
                            "refusing to append to {}: last chained event has invalid chain fields; run `noctegis audit verify`",
                            path.display()
                        )));
                    }
                    let last_event = stored.audit_event();
                    if event_hash(&audit_key, &last_event, last_seq, last_prev) != last_hash {
                        return Err(Error::Audit(format!(
                            "refusing to append to {}: last event failed HMAC verification (modified log or master.key rotated with `init --force`); run `noctegis audit verify`",
                            path.display()
                        )));
                    }
                    let next_seq = last_seq
                        .checked_add(1)
                        .ok_or_else(|| Error::Audit("audit sequence number overflow".into()))?;
                    (next_seq, last_hash.to_string(), !terminated)
                }
            }
        }
    };

    let hash = event_hash(&audit_key, event, seq, &prev_hash);
    let mut signed = event.clone();
    signed.seq = Some(seq);
    signed.prev_hash = Some(prev_hash);
    signed.hash = Some(hash);

    let mut line = serde_json::to_string(&signed)?;
    if line.len() + usize::from(unterminated) + 1 > TAIL_MAX_LINE_BYTES {
        return Err(Error::Audit(format!(
            "audit event is too large ({} bytes; limit {} bytes)",
            line.len(),
            TAIL_MAX_LINE_BYTES - 1
        )));
    }
    if unterminated {
        line.insert(0, '\n');
    }
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|e| Error::io(&path, e))?;
    Ok(())
}

/// Read the last line of the audit file (without its trailing newline), plus
/// whether it was newline-terminated.
///
/// Only the final `TAIL_MAX_LINE_BYTES` bytes are read. A missing trailing
/// newline on a non-empty file is returned to the caller, which checks that
/// the line is valid before separating it.
fn read_last_line(file: &mut fs::File, path: &Path) -> Result<Option<(Vec<u8>, bool)>> {
    let len = file.metadata().map_err(|e| Error::io(path, e))?.len();
    if len == 0 {
        return Ok(None);
    }
    let window = TAIL_MAX_LINE_BYTES as u64;
    let start = len.saturating_sub(window);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| Error::io(path, e))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).map_err(|e| Error::io(path, e))?;

    let terminated = buf.last() == Some(&b'\n');
    let body = if terminated {
        &buf[..buf.len() - 1]
    } else {
        &buf[..]
    };
    let line_start = match body.iter().rposition(|&b| b == b'\n') {
        Some(index) => index + 1,
        None if start == 0 => 0,
        None => {
            return Err(Error::Audit(format!(
                "refusing to append to {}: last line exceeds {} bytes; run `noctegis audit verify`",
                path.display(),
                TAIL_MAX_LINE_BYTES
            )));
        }
    };
    let line = body[line_start..].to_vec();
    if line.is_empty() {
        return Err(Error::Audit(format!(
            "refusing to append to {}: audit log ends with an empty line; run `noctegis audit verify`",
            path.display()
        )));
    }
    Ok(Some((line, terminated)))
}

/// Result of [`verify_audit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditVerifyReport {
    /// Unchained legacy v1 events found before the hash chain (if any).
    pub legacy_events: u64,
    /// Events verified as part of the hash chain.
    pub chained_events: u64,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub head_hash: Option<String>,
    /// True when verification started after sequence 1, so the link to the
    /// preceding segment was not checked.
    pub partial_prefix: bool,
}

/// Verify the audit log's hash chain and HMACs starting at `from_seq`.
///
/// The file is streamed line by line with a bounded line buffer. Verification
/// covers local consistency: sequence continuity, `prev_hash` linkage, and the
/// HMAC of every chained event. Legacy v1 lines (without chain fields) are
/// permitted only at the start and are counted as unchained.
///
/// Limits: an attacker who can read `master.key` (same-user malware, root) can
/// forge a consistent chain, and truncating or replacing the tail cannot be
/// detected without an externally recorded head hash. `from_seq > 1` checks a
/// rotated/archived segment starting at that sequence and cannot verify its
/// link to earlier events.
pub fn verify_audit(home: &NoctegisHome, from_seq: u64) -> Result<AuditVerifyReport> {
    if from_seq == 0 {
        return Err(Error::Audit(
            "verification start sequence must be at least 1".into(),
        ));
    }
    let path = home.audit_path();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if from_seq > 1 {
                return Err(Error::Audit(format!(
                    "{}: no chained events found starting at sequence {from_seq}",
                    path.display()
                )));
            }
            return Ok(AuditVerifyReport::default());
        }
        Err(e) => return Err(open_nofollow_error(&path, e)),
    };

    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut line_no = 0u64;
    let mut report = AuditVerifyReport {
        partial_prefix: from_seq > 1,
        ..AuditVerifyReport::default()
    };
    let mut expected_seq = from_seq;
    let mut previous_hash: Option<String> = None;
    let mut audit_key: Option<[u8; 32]> = None;
    let mut first_chained_line = true;

    loop {
        line.clear();
        match read_audit_line(&mut reader, &mut line) {
            Ok(None) => break,
            Ok(Some(false)) => {
                return Err(audit_error(
                    &path,
                    line_no + 1,
                    "line is not newline-terminated (truncated write)",
                ));
            }
            Ok(Some(true)) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(audit_error(
                    &path,
                    line_no + 1,
                    &format!("line exceeds {TAIL_MAX_LINE_BYTES} bytes"),
                ));
            }
            Err(e) => return Err(Error::io(&path, e)),
        }
        line_no += 1;
        let raw = &line[..line.len() - 1];

        let stored =
            StoredAuditLine::parse(raw).map_err(|reason| audit_error(&path, line_no, &reason))?;
        match stored
            .chain()
            .map_err(|reason| audit_error(&path, line_no, reason))?
        {
            None => {
                if !first_chained_line {
                    return Err(audit_error(
                        &path,
                        line_no,
                        "unchained event after the hash chain started",
                    ));
                }
                report.legacy_events += 1;
            }
            Some((seq, prev_hash, hash)) => {
                if seq != expected_seq {
                    let reason = if first_chained_line && from_seq == 1 && seq > 1 {
                        format!(
                            "expected sequence 1, found {seq} (events were removed from the start, or this is a rotated segment; pass `--from {seq}` only when verifying a later segment)"
                        )
                    } else {
                        format!(
                            "expected sequence {expected_seq}, found {seq} (gap, duplicate, or reordering)"
                        )
                    };
                    return Err(audit_error(&path, line_no, &reason));
                }
                if !is_hex_hash(prev_hash) {
                    return Err(audit_error(
                        &path,
                        line_no,
                        "prev_hash is not 64 lowercase hex characters",
                    ));
                }
                if !is_hex_hash(hash) {
                    return Err(audit_error(
                        &path,
                        line_no,
                        "hash is not 64 lowercase hex characters",
                    ));
                }
                if first_chained_line && from_seq == 1 && prev_hash != AUDIT_GENESIS_HASH {
                    return Err(audit_error(
                        &path,
                        line_no,
                        "first chained event does not link to the genesis hash",
                    ));
                }
                if let Some(previous) = &previous_hash {
                    if prev_hash != previous {
                        return Err(audit_error(
                            &path,
                            line_no,
                            "prev_hash does not match the previous event's hash (chain broken)",
                        ));
                    }
                }
                let key = match audit_key {
                    Some(key) => key,
                    None => {
                        let master = home.read_master_key()?;
                        let key = derived_audit_key(&master);
                        audit_key = Some(key);
                        key
                    }
                };
                let event = stored.audit_event();
                if event_hash(&key, &event, seq, prev_hash) != hash {
                    return Err(audit_error(
                        &path,
                        line_no,
                        "HMAC mismatch (event modified, or master.key was rotated with `init --force`)",
                    ));
                }
                if report.first_seq.is_none() {
                    report.first_seq = Some(seq);
                }
                report.last_seq = Some(seq);
                report.head_hash = Some(hash.to_string());
                report.chained_events += 1;
                previous_hash = Some(hash.to_string());
                expected_seq = seq
                    .checked_add(1)
                    .ok_or_else(|| audit_error(&path, line_no, "sequence number overflow"))?;
                first_chained_line = false;
            }
        }
    }

    if report.chained_events == 0 && from_seq > 1 {
        return Err(Error::Audit(format!(
            "{}: no chained events found starting at sequence {from_seq}",
            path.display()
        )));
    }
    Ok(report)
}

fn audit_error(path: &Path, line_no: u64, reason: &str) -> Error {
    Error::Audit(format!(
        "audit verification failed at {} line {line_no}: {reason}",
        path.display()
    ))
}

/// Read one newline-terminated line into `buf` with a bounded buffer size.
///
/// Returns `Ok(None)` at EOF with no data, `Ok(Some(true))` for a complete
/// newline-terminated line, and `Ok(Some(false))` for a trailing fragment at
/// EOF without a newline. Lines longer than `TAIL_MAX_LINE_BYTES + 1` bytes
/// (JSON + newline) return an `InvalidData` I/O error.
fn read_audit_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Option<bool>> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if buf.is_empty() { None } else { Some(false) });
        }
        let (chunk_len, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        if buf.len() + chunk_len > TAIL_MAX_LINE_BYTES + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "audit line exceeds maximum length",
            ));
        }
        buf.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        if found_newline {
            return Ok(Some(true));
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
        home.initialize(false).unwrap();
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
        home.initialize(false).unwrap();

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

    #[test]
    fn chained_appends_verify_and_link_hashes() {
        let (home, dir) = temp_home("chain");
        for i in 0..3 {
            append_event(&home, &event(&format!("host{i}.example"))).unwrap();
        }

        let events = read_tail(&home, 10).unwrap();
        assert_eq!(events.len(), 3);
        for (i, event) in events.iter().enumerate() {
            assert_eq!(event.seq, Some(i as u64 + 1));
            let hash = event.hash.as_deref().unwrap();
            assert!(is_hex_hash(hash), "{hash}");
        }
        assert_eq!(events[0].prev_hash.as_deref(), Some(AUDIT_GENESIS_HASH));
        assert_eq!(events[1].prev_hash, events[0].hash);
        assert_eq!(events[2].prev_hash, events[1].hash);

        let report = verify_audit(&home, 1).unwrap();
        assert_eq!(report.legacy_events, 0);
        assert_eq!(report.chained_events, 3);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(3));
        assert_eq!(report.head_hash, events[2].hash);
        assert!(!report.partial_prefix);

        let raw = fs::read_to_string(home.audit_path()).unwrap();
        assert_eq!(raw.lines().count(), 3);
        assert!(raw.ends_with('\n'));
        assert!(raw.lines().next().unwrap().contains("\"seq\":1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_detects_tampering_gaps_and_unknown_fields() {
        let (home, dir) = temp_home("tamper");
        for i in 0..4 {
            append_event(&home, &event(&format!("host{i}.example"))).unwrap();
        }
        let raw = fs::read_to_string(home.audit_path()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();

        // Modified field: HMAC mismatch reported at the tampered line.
        let tampered = raw.replacen("host1.example", "evil.example", 1);
        fs::write(home.audit_path(), &tampered).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("line 2") && err.contains("HMAC mismatch"),
            "{err}"
        );

        // Removed middle event: sequence gap.
        let removed = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]);
        fs::write(home.audit_path(), &removed).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("line 2") && err.contains("expected sequence 2, found 3"),
            "{err}"
        );

        // Reordered events with intact hashes break the prev_hash link.
        let reordered = format!("{}\n{}\n{}\n{}\n", lines[1], lines[0], lines[2], lines[3]);
        fs::write(home.audit_path(), &reordered).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(err.contains("line 1"), "{err}");

        // Unknown field on an otherwise valid line is rejected by the strict parser.
        let mut value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        value["injected"] = serde_json::json!("extra");
        let injected = format!("{value}\n{}\n{}\n{}\n", lines[1], lines[2], lines[3]);
        fs::write(home.audit_path(), injected).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("line 1") && err.contains("invalid JSON"),
            "{err}"
        );

        // Partial chain fields are rejected.
        let mut value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        value.as_object_mut().unwrap().remove("hash");
        fs::write(home.audit_path(), format!("{value}\n")).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(err.contains("incomplete chain fields"), "{err}");

        // Non-hex hash is rejected.
        let mut value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        value["hash"] = serde_json::json!("not-a-hash");
        fs::write(home.audit_path(), format!("{value}\n")).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(err.contains("hash is not 64 lowercase hex"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_accepts_legacy_lines_before_chain_and_rejects_legacy_after() {
        let (home, dir) = temp_home("legacy");
        let legacy = serde_json::to_string(&event("legacy.example")).unwrap();
        // Legacy lines were readable before v2; verification counts them as unchained.
        fs::write(home.audit_path(), format!("{legacy}\n")).unwrap();
        let report = verify_audit(&home, 1).unwrap();
        assert_eq!(report.legacy_events, 1);
        assert_eq!(report.chained_events, 0);

        // A new chain starts at sequence 1 after legacy lines.
        append_event(&home, &event("new.example")).unwrap();
        let raw = fs::read_to_string(home.audit_path()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"target\":\"legacy.example\""));
        assert!(!lines[0].contains("\"seq\""));
        assert!(lines[1].contains("\"seq\":1"));

        let report = verify_audit(&home, 1).unwrap();
        assert_eq!(report.legacy_events, 1);
        assert_eq!(report.chained_events, 1);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(1));

        // Both legacy and chained lines remain readable through tail.
        let tail = read_tail(&home, 10).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].seq, None);
        assert_eq!(tail[1].seq, Some(1));

        // An unchained line after the chain began is rejected.
        fs::write(home.audit_path(), format!("{raw}{legacy}\n")).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("line 3") && err.contains("unchained event after"),
            "{err}"
        );

        // A legacy file without a trailing newline is separated before appending.
        let (home2, dir2) = temp_home("legacy-no-newline");
        fs::write(home2.audit_path(), &legacy).unwrap();
        append_event(&home2, &event("after.example")).unwrap();
        let raw2 = fs::read_to_string(home2.audit_path()).unwrap();
        assert_eq!(raw2.lines().count(), 2);
        let report = verify_audit(&home2, 1).unwrap();
        assert_eq!((report.legacy_events, report.chained_events), (1, 1));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn verify_from_checks_later_segment_only() {
        let (home, dir) = temp_home("from");
        for i in 0..5 {
            append_event(&home, &event(&format!("host{i}.example"))).unwrap();
        }
        let events = read_tail(&home, 10).unwrap();
        let raw = fs::read_to_string(home.audit_path()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();

        // Simulate a rotated/archived segment that starts at sequence 3.
        let segment = format!("{}\n{}\n{}\n", lines[2], lines[3], lines[4]);
        fs::write(home.audit_path(), &segment).unwrap();

        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("expected sequence 1, found 3") && err.contains("--from 3"),
            "{err}"
        );

        let report = verify_audit(&home, 3).unwrap();
        assert!(report.partial_prefix);
        assert_eq!(report.chained_events, 3);
        assert_eq!((report.first_seq, report.last_seq), (Some(3), Some(5)));
        assert_eq!(report.head_hash, events[4].hash);

        // A different --from does not match.
        let err = verify_audit(&home, 4).unwrap_err().to_string();
        assert!(err.contains("expected sequence 4, found 3"), "{err}");
        let err = verify_audit(&home, 0).unwrap_err().to_string();
        assert!(err.contains("at least 1"), "{err}");

        // Removing a line inside the segment is still detected.
        fs::write(home.audit_path(), format!("{}\n{}\n", lines[2], lines[4])).unwrap();
        let err = verify_audit(&home, 3).unwrap_err().to_string();
        assert!(err.contains("expected sequence 4, found 5"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_refuses_malformed_or_tampered_tail() {
        let (home, dir) = temp_home("tail-fail");
        append_event(&home, &event("one.example")).unwrap();
        let raw = fs::read_to_string(home.audit_path()).unwrap();

        // Tampered tail fails closed and is not extended.
        let tampered = raw.replace("one.example", "two.example");
        fs::write(home.audit_path(), &tampered).unwrap();
        let err = append_event(&home, &event("three.example"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("failed HMAC verification"), "{err}");
        assert_eq!(fs::read_to_string(home.audit_path()).unwrap(), tampered);

        // A partial/interrupted last line is refused.
        fs::write(home.audit_path(), "{\"partial\":\n").unwrap();
        let err = append_event(&home, &event("three.example"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("malformed"), "{err}");
        assert_eq!(
            fs::read_to_string(home.audit_path()).unwrap(),
            "{\"partial\":\n"
        );

        // Unknown fields on the tail line are also refused.
        let mut value: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
        value["extra"] = serde_json::json!(true);
        let injected = format!("{value}\n");
        fs::write(home.audit_path(), &injected).unwrap();
        let err = append_event(&home, &event("three.example"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("malformed"), "{err}");

        // Events that would exceed the on-disk line limit are refused.
        let (home2, dir2) = temp_home("oversized");
        let huge = event(&"a".repeat(TAIL_MAX_LINE_BYTES));
        let err = append_event(&home2, &huge).unwrap_err().to_string();
        assert!(err.contains("too large"), "{err}");
        assert!(read_tail(&home2, 5).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn concurrent_appends_produce_valid_chain() {
        let (home, dir) = temp_home("concurrent-chain");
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
        for line in &lines {
            serde_json::from_str::<AuditEvent>(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        }

        let report = verify_audit(&home, 1).unwrap();
        assert_eq!(report.chained_events, 200);
        assert_eq!((report.first_seq, report.last_seq), (Some(1), Some(200)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_key_rotation_breaks_chain_fail_closed() {
        let (home, dir) = temp_home("rotate");
        append_event(&home, &event("one.example")).unwrap();
        home.initialize(true).unwrap();

        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("HMAC mismatch") && err.contains("master.key"),
            "{err}"
        );

        let err = append_event(&home, &event("two.example"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("failed HMAC verification") && err.contains("rotated"),
            "{err}"
        );
        assert_eq!(
            fs::read_to_string(home.audit_path())
                .unwrap()
                .lines()
                .count(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_rejects_unterminated_blank_and_oversized_lines() {
        let (home, dir) = temp_home("verify-edges");
        append_event(&home, &event("one.example")).unwrap();
        let raw = fs::read_to_string(home.audit_path()).unwrap();

        // Crash/truncation without the trailing newline.
        fs::write(home.audit_path(), raw.trim_end_matches('\n')).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(err.contains("not newline-terminated"), "{err}");

        // Blank line inserted before the end.
        fs::write(home.audit_path(), format!("{raw}\n")).unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(
            err.contains("line 2") && err.contains("line is empty"),
            "{err}"
        );

        // Oversized line fails with a bounded buffer instead of exhausting memory.
        fs::write(
            home.audit_path(),
            format!("{}\n", "a".repeat(TAIL_MAX_LINE_BYTES + 10)),
        )
        .unwrap();
        let err = verify_audit(&home, 1).unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");

        // Missing file: empty report for a full verification, error for --from > 1.
        fs::remove_file(home.audit_path()).unwrap();
        let report = verify_audit(&home, 1).unwrap();
        assert_eq!(report, AuditVerifyReport::default());
        assert!(verify_audit(&home, 2).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
