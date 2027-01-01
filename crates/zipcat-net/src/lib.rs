//! Network filesystem (SFTP, SSH, FTP, FTPS), DPAPI / Argon2id+AES-256-GCM credential vault,
//! server-side copy/move operations, and real-time multi-threaded transfer manager for ZipCat.

pub mod ftp_driver;
pub mod known_hosts;
pub mod manager;
pub mod sftp_driver;
pub mod transfer;
pub mod types;
pub mod vault;

pub use known_hosts::{HostKeyVerdict, KnownHostsStore};
pub use manager::{NetManager, NetUiEvent, RemoteConnection, SessionId};
pub use transfer::{
    DEFAULT_CONCURRENT_TRANSFERS, MAX_CONCURRENT_TRANSFERS, TransferManager, TransferRequest,
};
pub use types::{
    AuthConfig, HostKeyChallenge, NetError, NetResult, ParsedRemoteUri, ProtocolFamily,
    ProtocolKind, RemoteEntry, SecretText, ServerIdentity, ServerSideOpReport, SiteProfile,
    TransferConflictPolicy, TransferDirection, TransferItemSnapshot, TransferItemStatus,
    TransferQueueSnapshot, WorkerLaneSnapshot, join_remote_path, normalize_remote_path,
    parent_remote_path, parse_remote_uri,
};
pub use vault::{CredentialVault, VaultProtection};
