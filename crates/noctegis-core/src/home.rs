use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::policy::Policy;

pub const POLICY_FILE: &str = "policy.json";
pub const KEY_FILE: &str = "master.key";
pub const AUDIT_FILE: &str = "audit.jsonl";
pub const AUDIT_LOCK_FILE: &str = "audit.lock";
pub const DECOY_SOCKET: &str = "decoy.sock";
pub const WORKSPACE_DIR: &str = "workspace";

/// Flags used for every file in the Noctegis home: refuse symlinks
/// (T-CL-02) and never leak the descriptor across exec.
pub(crate) const NOFOLLOW_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Map an open failure, giving symlink rejection a clear error message.
pub(crate) fn open_nofollow_error(path: &Path, error: std::io::Error) -> Error {
    if error.raw_os_error() == Some(libc::ELOOP) {
        Error::Config(format!(
            "refusing to use {}: it is a symbolic link (Noctegis home files must be regular files)",
            path.display()
        ))
    } else {
        Error::io(path, error)
    }
}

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

    pub fn audit_lock_path(&self) -> PathBuf {
        self.root.join(AUDIT_LOCK_FILE)
    }

    pub fn decoy_socket_path(&self) -> PathBuf {
        self.root.join(DECOY_SOCKET)
    }

    pub fn default_workspace(&self) -> PathBuf {
        self.root.join(WORKSPACE_DIR)
    }

    /// Create the home directory if needed and lock it down to the current user.
    ///
    /// Existing directories are tightened too: a home left at `0755` by a
    /// backup or dotfile tool must not stay readable by other users (T-CL-01).
    pub fn ensure_root(&self) -> Result<()> {
        fs::create_dir_all(&self.root).map_err(|e| Error::io(&self.root, e))?;
        let meta = fs::metadata(&self.root).map_err(|e| Error::io(&self.root, e))?;
        if !meta.is_dir() {
            return Err(Error::Config(format!(
                "Noctegis home {} is not a directory",
                self.root.display()
            )));
        }
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::io(&self.root, e))?;
        Ok(())
    }

    /// Report permission problems in the home directory and its files.
    ///
    /// An empty list means the home is owned by the current user and is not
    /// group/world accessible, and `master.key` / `audit.jsonl` (when present)
    /// are `0600`. Used by `noctegis doctor`.
    pub fn permission_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let euid = unsafe { libc::geteuid() };
        check_private_mode(&self.root, 0o700, "home directory", true, euid, &mut issues);
        check_private_mode(
            &self.master_key_path(),
            0o600,
            "master.key",
            true,
            euid,
            &mut issues,
        );
        check_private_mode(
            &self.audit_path(),
            0o600,
            "audit.jsonl",
            false,
            euid,
            &mut issues,
        );
        check_not_group_or_world_writable(&self.policy_path(), "policy.json", &mut issues);
        issues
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
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW_FLAGS)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotInitialized(self.root.display().to_string()));
            }
            Err(e) => return Err(open_nofollow_error(&path, e)),
        };
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| Error::io(&path, e))?;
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
        .custom_flags(NOFOLLOW_FLAGS)
        .open(path)
        .map_err(|e| open_nofollow_error(path, e))?;
    // chmod the opened descriptor (not the path) so a pre-existing file with
    // looser permissions is corrected and no path race is possible.
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| Error::io(path, e))?;
    file.write_all(bytes).map_err(|e| Error::io(path, e))?;
    Ok(())
}

fn check_private_mode(
    path: &Path,
    expected_mode: u32,
    label: &str,
    required: bool,
    euid: u32,
    issues: &mut Vec<String>,
) {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => return,
        Err(e) => {
            issues.push(format!("cannot stat {label} at {}: {e}", path.display()));
            return;
        }
    };
    if meta.uid() != euid {
        issues.push(format!(
            "{label} at {} is owned by uid {} (current user is {euid})",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        issues.push(format!(
            "{label} at {} has mode {mode:04o}; expected {expected_mode:04o} (run `chmod {expected_mode:o} {}`)",
            path.display(),
            path.display()
        ));
    }
}

/// Group- or world-writable configuration lets other local accounts change
/// egress/sandbox policy, so `doctor` treats it as a failure.
fn check_not_group_or_world_writable(path: &Path, label: &str, issues: &mut Vec<String>) {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            issues.push(format!("cannot stat {label} at {}: {e}", path.display()));
            return;
        }
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        issues.push(format!(
            "{label} at {} has mode {mode:04o} and is group/world-writable; remove write bits for group/other (run `chmod go-w {}`)",
            path.display(),
            path.display()
        ));
    }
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

    #[test]
    fn permission_issues_report_loose_modes_and_audit_file() {
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!(
            "noctegis-home-perm-test-{}-{}",
            std::process::id(),
            crate::audit::now_unix_ms()
        ));
        let home = NoctegisHome::from_root(&dir);
        home.initialize(false).unwrap();
        assert!(home.permission_issues().is_empty());

        fs::set_permissions(home.root(), fs::Permissions::from_mode(0o755)).unwrap();
        let issues = home.permission_issues();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("home directory") && i.contains("0700")),
            "{issues:?}"
        );
        fs::set_permissions(home.root(), fs::Permissions::from_mode(0o700)).unwrap();

        fs::set_permissions(home.master_key_path(), fs::Permissions::from_mode(0o644)).unwrap();
        let issues = home.permission_issues();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("master.key") && i.contains("0600")),
            "{issues:?}"
        );
        fs::set_permissions(home.master_key_path(), fs::Permissions::from_mode(0o600)).unwrap();

        let mut audit = File::create(home.audit_path()).unwrap();
        audit.write_all(b"\n").unwrap();
        fs::set_permissions(home.audit_path(), fs::Permissions::from_mode(0o644)).unwrap();
        let issues = home.permission_issues();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("audit.jsonl") && i.contains("0600")),
            "{issues:?}"
        );
        fs::set_permissions(home.audit_path(), fs::Permissions::from_mode(0o600)).unwrap();

        // A group/world-writable policy is rejected; read-only policy modes are fine.
        fs::set_permissions(home.policy_path(), fs::Permissions::from_mode(0o664)).unwrap();
        let issues = home.permission_issues();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("policy.json") && i.contains("group/world-writable")),
            "{issues:?}"
        );
        fs::set_permissions(home.policy_path(), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(home.permission_issues().is_empty());
        fs::set_permissions(home.policy_path(), fs::Permissions::from_mode(0o644)).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn initialize_refuses_symlinked_key_and_does_not_touch_target() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "noctegis-home-symlink-test-{}-{}",
            std::process::id(),
            crate::audit::now_unix_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.with_extension("target");
        fs::write(&target, "untouched").unwrap();
        symlink(&target, dir.join(KEY_FILE)).unwrap();

        let home = NoctegisHome::from_root(&dir);
        let err = home.initialize(false).unwrap_err().to_string();
        assert!(err.contains("symbolic link"), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir_all(&dir);
    }
}
