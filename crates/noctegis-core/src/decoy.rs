//! Per-app decoy machine identities.
//!
//! Phase 1 derives deterministic, rotating decoys from a master key with
//! HMAC-SHA256 and serves them through a local broker (Unix socket). Kernel or
//! runtime interception hooks that feed these values to applications are
//! Phase 2 work and documented in the RFC.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::audit::{AuditEvent, append_event, now_unix_secs};
use crate::error::{Error, Result};
use crate::home::NoctegisHome;

type HmacSha256 = Hmac<Sha256>;

const DERIVATION_DOMAIN: &str = "noctegis:decoy:v1";
const MAX_APP_NAME_LEN: usize = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum DecoyKind {
    Mac,
    SmbiosUuid,
    DiskSerial,
    GpuSerial,
    CanvasSeed,
}

impl DecoyKind {
    pub const ALL: [DecoyKind; 5] = [
        DecoyKind::Mac,
        DecoyKind::SmbiosUuid,
        DecoyKind::DiskSerial,
        DecoyKind::GpuSerial,
        DecoyKind::CanvasSeed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::SmbiosUuid => "smbios-uuid",
            Self::DiskSerial => "disk-serial",
            Self::GpuSerial => "gpu-serial",
            Self::CanvasSeed => "canvas-seed",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "mac" => Ok(Self::Mac),
            "smbios-uuid" => Ok(Self::SmbiosUuid),
            "disk-serial" => Ok(Self::DiskSerial),
            "gpu-serial" => Ok(Self::GpuSerial),
            "canvas-seed" => Ok(Self::CanvasSeed),
            other => Err(Error::Decoy(format!(
                "unknown decoy kind {other:?}; expected one of: mac, smbios-uuid, disk-serial, gpu-serial, canvas-seed"
            ))),
        }
    }
}

/// Complete set of decoys for one application in one rotation epoch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoyBundle {
    pub app: String,
    pub epoch: u64,
    pub ttl_secs: u64,
    pub expires_at_unix: u64,
    pub mac: String,
    pub smbios_uuid: String,
    pub disk_serial: String,
    pub gpu_serial: String,
    pub canvas_seed: String,
}

impl DecoyBundle {
    pub fn value(&self, kind: DecoyKind) -> &str {
        match kind {
            DecoyKind::Mac => &self.mac,
            DecoyKind::SmbiosUuid => &self.smbios_uuid,
            DecoyKind::DiskSerial => &self.disk_serial,
            DecoyKind::GpuSerial => &self.gpu_serial,
            DecoyKind::CanvasSeed => &self.canvas_seed,
        }
    }
}

/// Deterministic decoy derivation from a 256-bit master key.
#[derive(Debug, Clone)]
pub struct DecoyBroker {
    key: [u8; 32],
    ttl_secs: u64,
}

impl DecoyBroker {
    pub fn new(key: [u8; 32], ttl_secs: u64) -> Result<Self> {
        if ttl_secs == 0 {
            return Err(Error::Decoy("ttl_secs must be greater than 0".into()));
        }
        Ok(Self { key, ttl_secs })
    }

    pub fn load(home: &NoctegisHome) -> Result<Self> {
        let policy = home.load_policy()?;
        let key = home.read_master_key()?;
        Self::new(key, policy.decoy.ttl_secs)
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    pub fn bundle_for(&self, app: &str, now_unix: u64) -> Result<DecoyBundle> {
        validate_app_name(app)?;
        let epoch = now_unix / self.ttl_secs;
        let expires_at_unix = (epoch + 1).saturating_mul(self.ttl_secs);

        let mac_bytes = self.derive(app, DecoyKind::Mac, epoch);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&mac_bytes[..6]);
        // Locally administered (bit 1 set), unicast (bit 0 clear).
        mac[0] = (mac[0] & 0xfc) | 0x02;
        let mac = mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");

        let uuid_bytes = self.derive(app, DecoyKind::SmbiosUuid, epoch);
        let smbios_uuid = format_uuid_v4(&uuid_bytes[..16]);

        let disk_bytes = self.derive(app, DecoyKind::DiskSerial, epoch);
        let disk_serial = format!("NTG-{}", hex::encode_upper(&disk_bytes[..8]));

        let gpu_bytes = self.derive(app, DecoyKind::GpuSerial, epoch);
        let gpu_serial = format!("GPU-{}", hex::encode_upper(&gpu_bytes[..8]));

        let canvas_bytes = self.derive(app, DecoyKind::CanvasSeed, epoch);
        let canvas_seed = hex::encode(&canvas_bytes[..16]);

        Ok(DecoyBundle {
            app: app.to_string(),
            epoch,
            ttl_secs: self.ttl_secs,
            expires_at_unix,
            mac,
            smbios_uuid,
            disk_serial,
            gpu_serial,
            canvas_seed,
        })
    }

    pub fn value_for(&self, app: &str, kind: DecoyKind, now_unix: u64) -> Result<String> {
        let bundle = self.bundle_for(app, now_unix)?;
        Ok(bundle.value(kind).to_string())
    }

    fn derive(&self, app: &str, kind: DecoyKind, epoch: u64) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(DERIVATION_DOMAIN.as_bytes());
        mac.update(b":");
        mac.update(app.as_bytes());
        mac.update(b":");
        mac.update(kind.as_str().as_bytes());
        mac.update(b":");
        mac.update(epoch.to_string().as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }
}

fn validate_app_name(app: &str) -> Result<()> {
    if app.is_empty() {
        return Err(Error::Decoy("app name must not be empty".into()));
    }
    if app.len() > MAX_APP_NAME_LEN {
        return Err(Error::Decoy(format!(
            "app name is too long (max {MAX_APP_NAME_LEN} bytes)"
        )));
    }
    if !app
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(Error::Decoy(
            "app name may only contain ASCII letters, digits, '.', '_', '-', and '@'".into(),
        ));
    }
    Ok(())
}

fn format_uuid_v4(bytes: &[u8]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&bytes[..16]);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---------------------------------------------------------------------------
// Broker protocol (v1): one JSON request per line over a Unix socket.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DecoyRequest {
    pub app: String,
    #[serde(default)]
    pub kind: Option<DecoyKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoyResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<DecoyBundle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DecoyResponse {
    fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            value: None,
            bundle: None,
            error: Some(message.into()),
        }
    }
}

/// Maximum number of broker clients handled at once. Clients beyond this
/// limit receive a `busy` response instead of spawning more threads (T-DC-07).
const MAX_BROKER_CLIENTS: usize = 32;

/// Serve decoy requests on `<home>/decoy.sock` (or `socket_override`) until
/// `shutdown` is set. The socket is created with mode 0600.
///
/// Each accepted client is handled on its own thread (up to
/// [`MAX_BROKER_CLIENTS`]) so a slow or idle client cannot block requests
/// from other apps (T-DC-07).
pub fn serve_decoy_broker(
    home: &NoctegisHome,
    socket_override: Option<PathBuf>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let broker = DecoyBroker::load(home)?;
    let socket_path = socket_override.unwrap_or_else(|| home.decoy_socket_path());
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    remove_stale_socket(&socket_path)?;

    let listener = UnixListener::bind(&socket_path).map_err(|e| Error::io(&socket_path, e))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::io(&socket_path, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| Error::io(&socket_path, e))?;

    let mut clients: Vec<JoinHandle<()>> = Vec::new();

    while !shutdown.load(Ordering::Relaxed) {
        reap_finished_clients(&mut clients);
        match listener.accept() {
            Ok((stream, _addr)) => {
                if clients.len() >= MAX_BROKER_CLIENTS {
                    reject_busy(stream);
                    continue;
                }
                let client_home = home.clone();
                let client_broker = broker.clone();
                clients.push(thread::spawn(move || {
                    handle_broker_client(stream, &client_home, &client_broker);
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(listener);
                let _ = fs::remove_file(&socket_path);
                for handle in clients {
                    let _ = handle.join();
                }
                return Err(Error::io(&socket_path, e));
            }
        }
    }

    drop(listener);
    let _ = fs::remove_file(&socket_path);
    for handle in clients {
        let _ = handle.join();
    }
    Ok(())
}

/// Join client threads that already finished and keep the cap counting only
/// live handlers.
fn reap_finished_clients(clients: &mut Vec<JoinHandle<()>>) {
    let mut live = Vec::with_capacity(clients.len());
    for handle in clients.drain(..) {
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            live.push(handle);
        }
    }
    *clients = live;
}

/// Answer a client over the concurrency cap without reading its request.
fn reject_busy(mut stream: UnixStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let response = DecoyResponse::error("decoy broker is busy; retry shortly");
    if let Ok(mut json) = serde_json::to_string(&response) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.flush();
    }
}

fn remove_stale_socket(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            // A socket file on disk may still have a live broker behind it.
            // Unlinking it then would orphan that broker and let new clients
            // connect to ours instead (socket hijack / DoS). Only replace
            // sockets that actively refuse connections (stale after SIGKILL).
            match UnixStream::connect(path) {
                Ok(_) => Err(Error::Decoy(format!(
                    "refusing to replace {}: a decoy broker is already listening on it",
                    path.display()
                ))),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(path).map_err(|e| Error::io(path, e))
                }
                Err(e) => Err(Error::Decoy(format!(
                    "refusing to replace {}: cannot determine whether a broker is live ({e})",
                    path.display()
                ))),
            }
        }
        Ok(_) => Err(Error::Decoy(format!(
            "refusing to remove {}: it exists and is not a Unix socket",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io(path, e)),
    }
}

fn handle_broker_client(mut stream: UnixStream, home: &NoctegisHome, broker: &DecoyBroker) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut line = String::new();
    let read_result = match stream.try_clone() {
        Ok(clone) => BufReader::new(clone.take(8192)).read_line(&mut line),
        Err(e) => Err(e),
    };

    let response = match read_result {
        Ok(0) => return,
        Ok(_) => match serde_json::from_str::<DecoyRequest>(line.trim_end()) {
            Ok(request) => build_response(home, broker, &request),
            Err(_) => {
                let _ = append_event(
                    home,
                    &AuditEvent::new(
                        "decoy",
                        "broker",
                        "issue",
                        "unknown",
                        "deny",
                        "invalid_request",
                    ),
                );
                DecoyResponse::error("invalid request")
            }
        },
        Err(_) => DecoyResponse::error("failed to read request"),
    };

    if let Ok(mut json) = serde_json::to_string(&response) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.flush();
    }
}

fn build_response(
    home: &NoctegisHome,
    broker: &DecoyBroker,
    request: &DecoyRequest,
) -> DecoyResponse {
    let now = now_unix_secs();
    let result = broker.bundle_for(&request.app, now);

    let bundle = match result {
        Ok(bundle) => bundle,
        Err(e) => {
            let _ = append_event(
                home,
                &AuditEvent::new(
                    "decoy",
                    "broker",
                    "issue",
                    "invalid-app",
                    "deny",
                    "invalid_request",
                ),
            );
            return DecoyResponse::error(e.to_string());
        }
    };

    let reason = match request.kind {
        Some(kind) => kind.as_str(),
        None => "bundle",
    };
    if append_event(
        home,
        &AuditEvent::new("decoy", "broker", "issue", &request.app, "allow", reason),
    )
    .is_err()
    {
        return DecoyResponse::error("audit log unavailable; refusing to issue decoy");
    }

    match request.kind {
        Some(kind) => DecoyResponse {
            ok: true,
            value: Some(bundle.value(kind).to_string()),
            bundle: None,
            error: None,
        },
        None => DecoyResponse {
            ok: true,
            value: None,
            bundle: Some(bundle),
            error: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn broker() -> DecoyBroker {
        DecoyBroker::new([7u8; 32], 3600).unwrap()
    }

    #[test]
    fn decoys_are_deterministic_within_an_epoch_and_rotate_after() {
        let broker = broker();
        let a1 = broker.bundle_for("firefox", 1_000_000).unwrap();
        let a2 = broker.bundle_for("firefox", 1_000_010).unwrap();
        assert_eq!(a1, a2);

        let next = broker.bundle_for("firefox", 1_000_000 + 3600).unwrap();
        assert_eq!(next.epoch, a1.epoch + 1);
        assert_ne!(next.mac, a1.mac);
        assert_ne!(next.smbios_uuid, a1.smbios_uuid);
        assert_ne!(next.disk_serial, a1.disk_serial);
        assert_ne!(next.gpu_serial, a1.gpu_serial);
        assert_ne!(next.canvas_seed, a1.canvas_seed);
        assert_eq!(a1.expires_at_unix, (a1.epoch + 1) * 3600);
    }

    #[test]
    fn decoys_are_isolated_per_application_and_kind() {
        let broker = broker();
        let a = broker.bundle_for("firefox", 1_000_000).unwrap();
        let b = broker.bundle_for("chromium", 1_000_000).unwrap();
        assert_ne!(a.mac, b.mac);
        assert_ne!(a.smbios_uuid, b.smbios_uuid);
        assert_ne!(a.disk_serial, b.disk_serial);
        assert_ne!(a.canvas_seed, b.canvas_seed);

        let derived = broker.derive("firefox", DecoyKind::Mac, a.epoch);
        let derived_uuid = broker.derive("firefox", DecoyKind::SmbiosUuid, a.epoch);
        assert_ne!(derived, derived_uuid);
    }

    #[test]
    fn formats_are_well_formed() {
        let bundle = broker().bundle_for("signal", 12345).unwrap();

        let octets: Vec<&str> = bundle.mac.split(':').collect();
        assert_eq!(octets.len(), 6);
        assert!(octets.iter().all(|o| o.len() == 2));
        let first = u8::from_str_radix(octets[0], 16).unwrap();
        assert_eq!(
            first & 0x03,
            0x02,
            "MAC must be locally administered and unicast"
        );
        assert_eq!(bundle.mac.len(), 17);

        assert_eq!(bundle.smbios_uuid.len(), 36);
        let parts: Vec<&str> = bundle.smbios_uuid.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(
            bundle
                .smbios_uuid
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == '-')
        );
        assert!(bundle.smbios_uuid.chars().all(|c| !c.is_ascii_uppercase()));
        assert_eq!(&bundle.smbios_uuid[14..15], "4", "UUID version 4");
        assert!(matches!(&bundle.smbios_uuid[19..20], "8" | "9" | "a" | "b"));
        // version nibble at index 14, variant nibble at index 19

        assert!(bundle.disk_serial.starts_with("NTG-"));
        assert_eq!(bundle.disk_serial.len(), 20);
        assert!(bundle.gpu_serial.starts_with("GPU-"));
        assert_eq!(bundle.gpu_serial.len(), 20);
        assert_eq!(bundle.canvas_seed.len(), 32);
    }

    #[test]
    fn app_names_are_validated() {
        let broker = broker();
        for bad in [
            "",
            "with space",
            "colon:app",
            "semi;colon",
            "slash/path",
            "new\nline",
        ] {
            assert!(broker.bundle_for(bad, 1).is_err(), "should reject {bad:?}");
        }
        assert!(broker.bundle_for(&"a".repeat(129), 1).is_err());
        assert!(broker.bundle_for("com.example.App_1-beta@work", 1).is_ok());
    }

    #[test]
    fn kind_parsing_and_serde_agree() {
        for kind in DecoyKind::ALL {
            assert_eq!(DecoyKind::parse(kind.as_str()).unwrap(), kind);
            let json = serde_json::to_string(&kind).unwrap();
            let parsed: DecoyKind = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, kind);
        }
        assert!(DecoyKind::parse("uuid").is_err());
    }

    #[test]
    fn ttl_zero_is_rejected() {
        assert!(DecoyBroker::new([0u8; 32], 0).is_err());
    }
}
