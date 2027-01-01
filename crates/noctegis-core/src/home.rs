use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::policy::Policy;

pub const POLICY_FILE: &str = "policy.json";
pub const KEY_FILE: &str = "master.key";
pub const AUDIT_FILE: &str = "audit.jsonl";
pub const DECOY_SOCKET: &str = "decoy.sock";
pub const WORKSPACE_DIR: &str = "workspace";

/// Resolved Noctegis home directory and paths within it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoctegisHome {
    root: PathBuf,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct InitReport {
    pub policy_created: bool,
    pub key_created: bool,
}

impl NoctegisHome {
    /// Resolve the home directory from an explicit override, `NOCTEGIS_HOME`,
    /// `XDG_CONFIG_HOME/noctegis`, or `~/.config/noctegis`.
    pub fn resolve(override_path: Option<PathBuf>) -> Result<Self> {
        if let Some(path) = override_path {
            return Ok(Self::from_root(path));
        }
        if let Ok(path) = std::env::var("NOCTEGIS_HOME") {
            if !path.is_empty() {
                return Ok(Self::from_root(path));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Ok(Self::from_root(PathBuf::from(xdg).join("noctegis")));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return Ok(Self::from_root(
                    PathBuf::from(home).join(".config").join("noctegis"),
                ));
            }
        }
        Err(Error::Other(
            "cannot determine a home directory; pass --home or set NOCTEGIS_HOME".into(),
        ))
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn policy_path(&self) -> PathBuf {
        self.root.join(POLICY_FILE)
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.root.join(KEY_FILE)
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join(AUDIT_FILE)
    }

    pub fn decoy_socket_path(&self) -> PathBuf {
        self.root.join(DECOY_SOCKET)
    }

    pub fn default_workspace(&self) -> PathBuf {
        self.root.join(WORKSPACE_DIR)
    }

    /// Create the home directory if needed and lock it down to the current user.
    pub fn ensure_root(&self) -> Result<()> {
        let existed = self.root.exists();
        fs::create_dir_all(&self.root).map_err(|e| Error::io(&self.root, e))?;
        if !existed {
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::io(&self.root, e))?;
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.policy_path().is_file() && self.master_key_path().is_file()
    }

    pub fn load_policy(&self) -> Result<Policy> {
        let path = self.policy_path();
        if !path.is_file() {
            return Err(Error::NotInitialized(self.root.display().to_string()));
        }
        Policy::load(&path)
    }

    pub fn read_master_key(&self) -> Result<[u8; 32]> {
        let path = self.master_key_path();
        let raw = fs::read_to_string(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NotInitialized(self.root.display().to_string())
            } else {
                Error::io(&path, e)
            }
        })?;
        let bytes = hex::decode(raw.trim())
            .map_err(|_| Error::Config(format!("{} is not valid hex", path.display())))?;
        bytes.try_into().map_err(|v: Vec<u8>| {
            Error::Config(format!(
                "{} must contain exactly 32 bytes (got {})",
                path.display(),
                v.len()
            ))
        })
    }

    /// Create or validate `policy.json` and `master.key`.
    ///
    /// Without `force`, existing files are kept and validated. With `force`,
    /// both are regenerated (this invalidates previous decoy identities).
    pub fn initialize(&self, force: bool) -> Result<InitReport> {
        self.ensure_root()?;
        let mut report = InitReport {
            policy_created: false,
            key_created: false,
        };

        let policy_path = self.policy_path();
        if !force && policy_path.exists() {
            self.load_policy().map_err(|e| {
                Error::Config(format!(
                    "existing policy at {} is invalid ({e}); rerun with --force to replace it",
                    policy_path.display()
                ))
            })?;
        } else {
            write_file(
                &policy_path,
                Policy::default().to_pretty_json()?.as_bytes(),
                0o644,
            )?;
            report.policy_created = true;
        }

        let key_path = self.master_key_path();
        if !force && key_path.exists() {
            self.read_master_key().map_err(|e| {
                Error::Config(format!(
                    "existing key at {} is invalid ({e}); rerun with --force to replace it",
                    key_path.display()
                ))
            })?;
        } else {
            let mut key = [0u8; 32];
            read_urandom(&mut key)?;
            let mut encoded = hex::encode(key);
            encoded.push('\n');
            write_file(&key_path, encoded.as_bytes(), 0o600)?;
            report.key_created = true;
        }

        Ok(report)
    }
}

fn read_urandom(buf: &mut [u8]) -> Result<()> {
    let mut file = File::open("/dev/urandom").map_err(|e| Error::io("/dev/urandom", e))?;
    file.read_exact(buf)
        .map_err(|e| Error::io("/dev/urandom", e))
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| Error::io(path, e))?;
    file.write_all(bytes).map_err(|e| Error::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_is_idempotent_and_force_rotates_key() {
        let dir = std::env::temp_dir().join(format!(
            "noctegis-home-test-{}-{}",
            std::process::id(),
            crate::audit::now_unix_ms()
        ));
        let home = NoctegisHome::from_root(&dir);

        let first = home.initialize(false).unwrap();
        assert!(first.policy_created && first.key_created);
        assert!(home.is_initialized());
        let key1 = home.read_master_key().unwrap();

        let second = home.initialize(false).unwrap();
        assert!(!second.policy_created && !second.key_created);
        assert_eq!(key1, home.read_master_key().unwrap());

        let third = home.initialize(true).unwrap();
        assert!(third.policy_created && third.key_created);
        assert_ne!(key1, home.read_master_key().unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
