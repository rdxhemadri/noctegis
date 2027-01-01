use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::egress::DomainPattern;
use crate::error::{Error, Result};

pub const POLICY_VERSION: u32 = 1;

/// Top-level Noctegis policy. Stored as `policy.json` in the Noctegis home.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub proxy: ProxyConfig,
    pub egress: EgressConfig,
    pub dlp: DlpConfig,
    pub decoy: DecoyConfig,
    pub agent: AgentConfig,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION,
            proxy: ProxyConfig::default(),
            egress: EgressConfig::default(),
            dlp: DlpConfig::default(),
            decoy: DecoyConfig::default(),
            agent: AgentConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Address the local HTTP/CONNECT proxy listens on.
    pub listen: String,
    /// Maximum number of concurrent client connections served by the proxy.
    /// Connections beyond this limit receive `503 Service Unavailable`.
    pub max_connections: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8787".to_string(),
            max_connections: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EgressConfig {
    /// Action for hosts that match no rule and are not in the telemetry catalog.
    pub default_action: Action,
    /// Block hosts that match the built-in telemetry/tracking catalog.
    pub block_telemetry: bool,
    /// Explicit allow rules. These override the telemetry catalog.
    pub allow: Vec<String>,
    /// Explicit deny rules. These override everything, including `allow`.
    pub deny: Vec<String>,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            default_action: Action::Allow,
            block_telemetry: true,
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DlpConfig {
    /// Block outbound plain-HTTP requests that contain high-confidence secret patterns.
    pub block_secrets: bool,
    /// Largest request body (in bytes) inspected by the proxy. Larger bodies are rejected.
    pub max_inspect_body_bytes: usize,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            block_secrets: true,
            max_inspect_body_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyConfig {
    /// Rotation period for per-app decoy machine identities, in seconds.
    pub ttl_secs: u64,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self { ttl_secs: 86_400 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Wall-clock limit for a sandboxed agent process, in seconds.
    pub timeout_secs: u64,
    /// Extra read-only paths granted to sandboxed agents (absolute paths).
    pub read_only_paths: Vec<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            read_only_paths: Vec::new(),
        }
    }
}

impl Policy {
    pub fn to_pretty_json(&self) -> Result<String> {
        Ok(format!("{}\n", serde_json::to_string_pretty(self)?))
    }

    pub fn from_json_str(input: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(input)
            .map_err(|e| Error::Config(format!("failed to parse policy: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::home::NOFOLLOW_FLAGS)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => crate::home::open_nofollow_error(path, e),
                _ => Error::Config(format!("cannot read policy at {}: {e}", path.display())),
            })?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| Error::Config(format!("cannot read policy at {}: {e}", path.display())))?;
        Self::from_json_str(&raw)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != POLICY_VERSION {
            return Err(Error::Config(format!(
                "unsupported policy version {} (expected {POLICY_VERSION})",
                self.version
            )));
        }

        self.proxy.listen.parse::<SocketAddr>().map_err(|e| {
            Error::Config(format!(
                "proxy.listen {:?} is not a valid socket address: {e}",
                self.proxy.listen
            ))
        })?;

        if !(1..=4096).contains(&self.proxy.max_connections) {
            return Err(Error::Config(
                "proxy.max_connections must be between 1 and 4096".into(),
            ));
        }

        if self.decoy.ttl_secs == 0 {
            return Err(Error::Config(
                "decoy.ttl_secs must be greater than 0".into(),
            ));
        }
        if self.agent.timeout_secs == 0 {
            return Err(Error::Config(
                "agent.timeout_secs must be greater than 0".into(),
            ));
        }
        if !(1024..=64 * 1024 * 1024).contains(&self.dlp.max_inspect_body_bytes) {
            return Err(Error::Config(
                "dlp.max_inspect_body_bytes must be between 1024 and 67108864".into(),
            ));
        }

        for pattern in self.egress.allow.iter().chain(self.egress.deny.iter()) {
            DomainPattern::parse(pattern)
                .map_err(|e| Error::Config(format!("invalid egress pattern {pattern:?}: {e}")))?;
        }

        for path in &self.agent.read_only_paths {
            if !Path::new(path).is_absolute() {
                return Err(Error::Config(format!(
                    "agent.read_only_paths entry {path:?} must be an absolute path"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid_and_round_trips() {
        let policy = Policy::default();
        policy.validate().unwrap();
        let json = policy.to_pretty_json().unwrap();
        let parsed = Policy::from_json_str(&json).unwrap();
        assert_eq!(policy, parsed);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = Policy::from_json_str(r#"{"version":1,"surprise":true}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut policy = Policy::default();
        policy.decoy.ttl_secs = 0;
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.proxy.listen = "not-an-address".into();
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.proxy.max_connections = 0;
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.proxy.max_connections = 4097;
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.egress.allow.push("https://example.com/path".into());
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.agent.read_only_paths.push("relative/path".into());
        assert!(policy.validate().is_err());
    }
}
