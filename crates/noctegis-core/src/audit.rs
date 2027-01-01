use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::home::NoctegisHome;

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
        .open(&path)
        .map_err(|e| Error::io(&path, e))?;
    let line = serde_json::to_string(event)?;
    writeln!(file, "{line}").map_err(|e| Error::io(&path, e))?;
    Ok(())
}

/// Read up to the last `limit` well-formed events from `audit.jsonl`.
/// A missing audit file yields an empty list. Malformed lines are skipped.
pub fn read_tail(home: &NoctegisHome, limit: usize) -> Result<Vec<AuditEvent>> {
    let path = home.audit_path();
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(&path, e)),
    };

    let events: Vec<AuditEvent> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
        .collect();

    let skip = events.len().saturating_sub(limit);
    Ok(events.into_iter().skip(skip).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_tail_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "noctegis-audit-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let home = NoctegisHome::from_root(&dir);
        home.ensure_root().unwrap();

        for i in 0..3 {
            let event = AuditEvent::new(
                "egress",
                "proxy",
                "request",
                format!("host{i}.example"),
                "allow",
                "default_allow",
            );
            append_event(&home, &event).unwrap();
        }

        let tail = read_tail(&home, 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].target, "host1.example");
        assert_eq!(tail[1].target, "host2.example");

        let _ = fs::remove_dir_all(&dir);
    }
}
