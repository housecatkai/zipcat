//! Core protocol, site profile, URI parsing, server identity, and transfer telemetry types.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported remote filesystem protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ProtocolKind {
    /// SSH File Transfer Protocol (SFTP v3 over SSH2).
    #[default]
    Sftp,
    /// SFTP + SSH2 Exec channel enabled (enables instant server-side `cp -a` / `mv` / `sha256sum`).
    Ssh,
    /// Explicit FTPS (`AUTH TLS` upgrade over port 21).
    FtpsExplicit,
    /// Implicit FTPS (immediate TLS handshake on port 990).
    FtpsImplicit,
    /// Plain unencrypted FTP (port 21 — displays an unencrypted connection warning icon in UI).
    Ftp,
}

impl ProtocolKind {
    pub const ALL: [Self; 5] = [
        Self::Sftp,
        Self::Ssh,
        Self::FtpsExplicit,
        Self::FtpsImplicit,
        Self::Ftp,
    ];

    pub fn default_port(self) -> u16 {
        match self {
            Self::Sftp | Self::Ssh => 22,
            Self::FtpsExplicit | Self::Ftp => 21,
            Self::FtpsImplicit => 990,
        }
    }

    pub fn scheme(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Ssh => "ssh",
            Self::FtpsExplicit => "ftps",
            Self::FtpsImplicit => "ftpsi",
            Self::Ftp => "ftp",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Sftp => "SFTP (SSH File Transfer)",
            Self::Ssh => "SFTP + SSH Shell (Server-Side Fast Copy)",
            Self::FtpsExplicit => "FTPS (Explicit TLS)",
            Self::FtpsImplicit => "FTPS (Implicit TLS · 990)",
            Self::Ftp => "FTP (Unencrypted)",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::Sftp => "SFTP · SSH2",
            Self::Ssh => "SSH2 · SFTP+Exec",
            Self::FtpsExplicit => "FTPS · Explicit TLS",
            Self::FtpsImplicit => "FTPS · Implicit TLS",
            Self::Ftp => "FTP · UNENCRYPTED",
        }
    }

    /// Returns `true` if transport traffic is encrypted (SSH2 or TLS 1.2/1.3).
    /// Plain `Ftp` returns `false` so the UI displays a clear warning indicator.
    pub fn is_encrypted(self) -> bool {
        !matches!(self, Self::Ftp)
    }

    pub fn is_ssh_family(self) -> bool {
        matches!(self, Self::Sftp | Self::Ssh)
    }
}

/// Canonical identity of a remote server endpoint, used to detect when both Dual-Pane
/// explorer panes are connected to the **same** server so copy/move operations execute
/// instantaneously server-side without downloading/uploading locally.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerIdentity {
    pub protocol_family: ProtocolFamily,
    pub host: String,
    pub port: u16,
    pub username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolFamily {
    Ssh,
    Ftp { tls: bool },
}

impl ServerIdentity {
    pub fn from_config(protocol: ProtocolKind, host: &str, port: u16, username: &str) -> Self {
        let protocol_family = match protocol {
            ProtocolKind::Sftp | ProtocolKind::Ssh => ProtocolFamily::Ssh,
            ProtocolKind::FtpsExplicit | ProtocolKind::FtpsImplicit => {
                ProtocolFamily::Ftp { tls: true }
            }
            ProtocolKind::Ftp => ProtocolFamily::Ftp { tls: false },
        };
        Self {
            protocol_family,
            host: host.trim().to_ascii_lowercase(),
            port,
            username: username.trim().to_owned(),
        }
    }
}

/// Zeroizing secret string wrapper used inside saved/ephemeral credentials.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(***)")
    }
}

/// Authentication mechanism for a remote site.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub enum AuthConfig {
    /// Anonymous login (`anonymous` / `anonymous@`).
    Anonymous,
    /// Password (or SSH keyboard-interactive) authentication.
    #[default]
    Password,
    /// Windows OpenSSH Authentication Agent (`\\.\pipe\openssh-ssh-agent`).
    SshAgent,
    /// SSH Private Key file on disk (Ed25519 / ECDSA / RSA) with optional encrypted key passphrase.
    PrivateKeyFile { key_path: PathBuf },
    /// SSH Private Key PEM/OpenSSH text stored directly inside the encrypted Vault.
    PrivateKeyInline,
}

impl AuthConfig {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Anonymous => "Anonymous",
            Self::Password => "Password",
            Self::SshAgent => "Windows OpenSSH Agent",
            Self::PrivateKeyFile { .. } => "SSH Private Key File",
            Self::PrivateKeyInline => "Vault-Embedded SSH Key",
        }
    }
}

/// Complete connection profile (either ephemeral in RAM for Quick-Connect or persisted inside `vault.zc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteProfile {
    pub id: String,
    pub label: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthConfig,
    pub secret: SecretText,
    pub inline_private_key: SecretText,
    pub default_remote_dir: String,
    /// Accept self-signed TLS certificates on FTPS (for NAS / homelab servers).
    pub accept_invalid_tls_certs: bool,
}

impl Default for SiteProfile {
    fn default() -> Self {
        Self {
            id: new_random_id(),
            label: String::new(),
            protocol: ProtocolKind::Sftp,
            host: String::new(),
            port: 22,
            username: String::new(),
            auth: AuthConfig::Password,
            secret: SecretText::default(),
            inline_private_key: SecretText::default(),
            default_remote_dir: "/".to_owned(),
            accept_invalid_tls_certs: false,
        }
    }
}

impl SiteProfile {
    pub fn identity(&self) -> ServerIdentity {
        ServerIdentity::from_config(self.protocol, &self.host, self.port, &self.username)
    }

    pub fn display_title(&self) -> String {
        if !self.label.trim().is_empty() {
            self.label.trim().to_owned()
        } else if self.username.is_empty() {
            format!("{}:{}", self.host, self.port)
        } else {
            format!("{}@{}", self.username, self.host)
        }
    }

    pub fn format_uri(&self, remote_dir: &str) -> String {
        let dir = normalize_remote_path(remote_dir);
        let user_part = if self.username.is_empty() {
            String::new()
        } else {
            format!("{}@", self.username)
        };
        let port_part = if self.port == self.protocol.default_port() {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!(
            "{}://{}{}{}{}",
            self.protocol.scheme(),
            user_part,
            self.host,
            port_part,
            dir
        )
    }
}

/// Parsed remote URI entered directly into ZipCat's Windows-Explorer-style address bar
/// (e.g. `sftp://deploy@10.0.0.5:2222/var/backups`, `ftps://nas.local/archives`, `ftp://mirror.org/pub`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemoteUri {
    pub protocol: ProtocolKind,
    pub username: Option<String>,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_remote_uri(input: &str) -> Option<ParsedRemoteUri> {
    let trimmed = input.trim();
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let protocol = match scheme_raw.to_ascii_lowercase().as_str() {
        "sftp" => ProtocolKind::Sftp,
        "ssh" => ProtocolKind::Ssh,
        "ftps" => ProtocolKind::FtpsExplicit,
        "ftpsi" | "ftps-implicit" => ProtocolKind::FtpsImplicit,
        "ftp" => ProtocolKind::Ftp,
        _ => return None,
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }

    let (username, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_owned()), hp),
        _ => (None, authority),
    };

    // Handle IPv6 `[::1]:22` or standard `host:port`
    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str.parse::<u16>().ok()?
        } else {
            protocol.default_port()
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let port = p_str.parse::<u16>().ok()?;
        (h.to_owned(), port)
    } else {
        (host_port.to_owned(), protocol.default_port())
    };

    if host.trim().is_empty() {
        return None;
    }

    Some(ParsedRemoteUri {
        protocol,
        username,
        host,
        port,
        path: normalize_remote_path(raw_path),
    })
}

/// Normalize a POSIX remote path (`/var/backups/../data` -> `/var/data`, `""` -> `"/"`).
pub fn normalize_remote_path(path: &str) -> String {
    let unified = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Join a POSIX remote directory and child name cleanly.
pub fn join_remote_path(base: &str, child: &str) -> String {
    if child.starts_with('/') {
        return normalize_remote_path(child);
    }
    let clean_base = normalize_remote_path(base);
    if clean_base == "/" {
        normalize_remote_path(&format!("/{child}"))
    } else {
        normalize_remote_path(&format!("{clean_base}/{child}"))
    }
}

/// Return parent POSIX directory (`None` when already at `"/"`).
pub fn parent_remote_path(path: &str) -> Option<String> {
    let clean = normalize_remote_path(path);
    if clean == "/" {
        return None;
    }
    match clean.rsplit_once('/') {
        Some(("", _)) | None => Some("/".to_owned()),
        Some((parent, _)) => Some(parent.to_owned()),
    }
}

/// File or folder entry listed from a remote SFTP/FTPS server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub modified: String,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
}

impl RemoteEntry {
    pub fn format_permissions(&self) -> String {
        let Some(mode) = self.permissions else {
            return if self.is_dir {
                "drwxr-xr-x".into()
            } else {
                "-rw-r--r--".into()
            };
        };
        let kind = if self.is_symlink {
            'l'
        } else if self.is_dir {
            'd'
        } else {
            '-'
        };
        let bit = |mask: u32, ch: char| if mode & mask != 0 { ch } else { '-' };
        format!(
            "{}{}{}{}{}{}{}{}{}{}",
            kind,
            bit(0o400, 'r'),
            bit(0o200, 'w'),
            bit(0o100, 'x'),
            bit(0o040, 'r'),
            bit(0o020, 'w'),
            bit(0o010, 'x'),
            bit(0o004, 'r'),
            bit(0o002, 'w'),
            bit(0o001, 'x'),
        )
    }
}

/// Result of a server-side copy or move command when both panes point to the same remote server.
#[derive(Debug, Clone)]
pub struct ServerSideOpReport {
    pub items_affected: usize,
    pub method_used: String,
}

/// SSH Host-Key verification challenge surfaced to the UI when connecting to an unknown
/// or changed SSH server before any user credentials are sent.
#[derive(Debug, Clone)]
pub struct HostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    /// `None` on first connect (TOFU); `Some(old_fp)` if the server's key changed (potential MITM!).
    pub previous_fingerprint: Option<String>,
}

/// Destination conflict handling policy for file transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TransferConflictPolicy {
    #[default]
    Overwrite,
    Resume,
    OverwriteIfNewer,
    Skip,
    AutoRename,
}

impl TransferConflictPolicy {
    pub const ALL: [Self; 5] = [
        Self::Overwrite,
        Self::Resume,
        Self::OverwriteIfNewer,
        Self::Skip,
        Self::AutoRename,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overwrite => "Overwrite",
            Self::Resume => "Resume (.zcpart)",
            Self::OverwriteIfNewer => "Overwrite if Newer",
            Self::Skip => "Skip Existing",
            Self::AutoRename => "Auto-Rename",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Download,
    Upload,
    ServerSideCopy,
    ServerSideMove,
    RemoteRelay,
    ArchiveToRemote,
    RemoteToArchive,
}

impl TransferDirection {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Download => "↓ GET",
            Self::Upload => "↑ PUT",
            Self::ServerSideCopy => "⚡ SRV COPY",
            Self::ServerSideMove => "⚡ SRV MOVE",
            Self::RemoteRelay => "⇄ RELAY",
            Self::ArchiveToRemote => "📦→↑ EXT",
            Self::RemoteToArchive => "↓→📦 ADD",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferItemStatus {
    Queued,
    Active { worker_id: usize },
    Paused,
    Completed,
    Skipped,
    Failed(String),
    Cancelled,
}

impl TransferItemStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Skipped | Self::Failed(_) | Self::Cancelled
        )
    }
}

/// Snapshot of a single concurrent worker thread/channel (`1..=8`) rendered in real time.
#[derive(Debug, Clone)]
pub struct WorkerLaneSnapshot {
    pub worker_id: usize,
    pub busy: bool,
    pub label: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub mib_per_sec: f64,
}

/// Snapshot of an individual queued/active/completed transfer item.
#[derive(Debug, Clone)]
pub struct TransferItemSnapshot {
    pub id: u64,
    pub direction: TransferDirection,
    pub name: String,
    pub source_display: String,
    pub dest_display: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub mib_per_sec: f64,
    pub status: TransferItemStatus,
}

/// Lock-free aggregate snapshot polled at 60 FPS by `zipcat-gui`'s Transfer Manager drawer.
#[derive(Debug, Clone, Default)]
pub struct TransferQueueSnapshot {
    pub active_count: usize,
    pub queued_count: usize,
    pub completed_count: usize,
    pub failed_count: usize,
    pub paused: bool,
    pub max_workers: usize,
    pub speed_limit_kib: u64,
    pub total_bytes_done: u64,
    pub total_bytes_queued: u64,
    pub aggregate_mib_per_sec: f64,
    pub eta_seconds: Option<u64>,
    pub throughput_history: Vec<f32>,
    pub workers: Vec<WorkerLaneSnapshot>,
    pub items: Vec<TransferItemSnapshot>,
}

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SSH error: {0}")]
    Ssh(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error("FTP/FTPS error: {0}")]
    Ftp(String),

    #[error("Authentication failed: {0}")]
    AuthFailed(String),

    #[error("Host key verification required for {host}:{port} ({fingerprint})")]
    HostKeyUntrusted {
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
        previous_fingerprint: Option<String>,
    },

    #[error("Vault is locked — enter your Master Passphrase to unlock saved credentials")]
    VaultLocked,

    #[error("Vault decryption failed (incorrect Master Passphrase or corrupted vault file)")]
    VaultCryptoFailed,

    #[error("Server-side operation unsupported by server: {0}")]
    ServerSideUnsupported(String),

    #[error("Operation cancelled")]
    Cancelled,
}

pub type NetResult<T> = Result<T, NetError>;

pub fn new_random_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn format_unix_timestamp(ts: i64) -> String {
    // Civil date calculation (Howard Hinnant algorithm) — zero external chrono dependency needed.
    if ts <= 0 {
        return "—".to_owned();
    }
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote_uris_and_identities() {
        let u1 = parse_remote_uri("sftp://deploy@10.0.0.15:2222/var/backups/daily").unwrap();
        assert_eq!(u1.protocol, ProtocolKind::Sftp);
        assert_eq!(u1.username.as_deref(), Some("deploy"));
        assert_eq!(u1.host, "10.0.0.15");
        assert_eq!(u1.port, 2222);
        assert_eq!(u1.path, "/var/backups/daily");
        assert!(u1.protocol.is_encrypted());

        let u2 = parse_remote_uri("ftp://mirror.example.org/pub").unwrap();
        assert_eq!(u2.protocol, ProtocolKind::Ftp);
        assert!(!u2.protocol.is_encrypted());
        assert_eq!(u2.port, 21);
        assert_eq!(u2.path, "/pub");

        let u3 = parse_remote_uri("ftps://admin@nas.local").unwrap();
        assert_eq!(u3.protocol, ProtocolKind::FtpsExplicit);
        assert!(u3.protocol.is_encrypted());
        assert_eq!(u3.path, "/");

        // Same SSH host/user across Sftp and Ssh modes shares ServerIdentity
        let id_a = ServerIdentity::from_config(ProtocolKind::Sftp, "Prod.Host", 22, "deploy");
        let id_b = ServerIdentity::from_config(ProtocolKind::Ssh, "prod.host", 22, "deploy");
        assert_eq!(id_a, id_b);
    }
}
