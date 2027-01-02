//! Error types for ZipCat's download and BitTorrent engines.

use thiserror::Error;

pub type DlResult<T> = Result<T, DlError>;

#[derive(Debug, Error)]
pub enum DlError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid URL or URI: {0}")]
    InvalidUrl(String),

    #[error("HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },

    #[error("Network protocol error: {0}")]
    Protocol(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("Invalid Bencode data: {0}")]
    Bencode(String),

    #[error("Invalid .torrent or magnet link: {0}")]
    Metainfo(String),

    #[error("Checksum mismatch (expected {expected}, computed {actual})")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("VPN connection required: {0}")]
    VpnRequired(String),

    #[error("Download paused")]
    Paused,

    #[error("Download cancelled")]
    Cancelled,
}
