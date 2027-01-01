//! Core archiving, extraction, and encryption engine for ZipCat.

pub mod archive;
pub mod crypto;
pub mod updater;
pub mod zipslip;

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current release channel label displayed in the UI and CLI.
pub const RELEASE_CHANNEL: &str = "BETA";

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveFormat {
    SevenZip,
    Zip,
    Tar,
    TarGz,
    TarZst,
}

impl ArchiveFormat {
    /// Detect archive format from a file path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            Some(Self::TarZst)
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Some(Self::TarGz)
        } else if name.ends_with(".tar") {
            Some(Self::Tar)
        } else if name.ends_with(".7z") {
            Some(Self::SevenZip)
        } else if name.ends_with(".zip")
            || name.ends_with(".jar")
            || name.ends_with(".apk")
            || name.ends_with(".epub")
            || name.ends_with(".docx")
        {
            Some(Self::Zip)
        } else {
            None
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::SevenZip => "7-Zip (.7z)",
            Self::Zip => "ZIP (.zip)",
            Self::Tar => "TAR (.tar)",
            Self::TarGz => "TAR + Gzip (.tar.gz)",
            Self::TarZst => "TAR + Zstandard (.tar.zst)",
        }
    }

    /// Whether this format natively supports encrypting directory headers/filenames.
    pub fn supports_filename_encryption(self) -> bool {
        matches!(self, Self::SevenZip)
    }
}

/// Compression level presets mapped to per-codec parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CompressionLevel {
    Store,
    Fast,
    #[default]
    Normal,
    High,
    Ultra,
}

/// Metadata for a single entry inside an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub method: String,
    pub encrypted: bool,
    pub crc32: Option<u32>,
}

/// High-level summary of an opened archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub format: ArchiveFormat,
    pub entries: Vec<ArchiveEntry>,
    pub total_size: u64,
    pub total_packed: u64,
    pub encrypted: bool,
    pub headers_encrypted: bool,
}

impl ArchiveSummary {
    pub fn ratio_percent(&self) -> f64 {
        if self.total_size == 0 {
            100.0
        } else {
            (self.total_packed as f64 / self.total_size as f64) * 100.0
        }
    }
}

#[derive(Debug, Error)]
pub enum ZipCatError {
    #[error("unsupported archive format for path: {0}")]
    UnsupportedFormat(String),
    #[error("unsafe archive entry path rejected (ZipSlip): {0}")]
    UnsafePath(String),
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("archive error: {0}")]
    Codec(String),
}
