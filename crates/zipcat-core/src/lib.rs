//! Core archiving, extraction, and encryption engine for ZipCat.

pub mod archive;
pub mod crypto;
pub mod fs_nav;
pub mod jobs;
pub mod updater;
pub mod vfs;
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
    pub const ALL: [Self; 5] = [
        Self::SevenZip,
        Self::Zip,
        Self::TarZst,
        Self::TarGz,
        Self::Tar,
    ];

    /// Detect archive format from a file path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        let stripped = strip_split_suffix(&name);
        if stripped.ends_with(".tar.zst") || stripped.ends_with(".tzst") {
            Some(Self::TarZst)
        } else if stripped.ends_with(".tar.gz") || stripped.ends_with(".tgz") {
            Some(Self::TarGz)
        } else if stripped.ends_with(".tar") {
            Some(Self::Tar)
        } else if stripped.ends_with(".7z") {
            Some(Self::SevenZip)
        } else if stripped.ends_with(".zip")
            || stripped.ends_with(".jar")
            || stripped.ends_with(".apk")
            || stripped.ends_with(".epub")
            || stripped.ends_with(".docx")
        {
            Some(Self::Zip)
        } else {
            None
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::SevenZip => "7z",
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarZst => "tar.zst",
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

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::SevenZip => "7z · LZMA2",
            Self::Zip => "ZIP · Deflate",
            Self::Tar => "TAR · Store",
            Self::TarGz => "TAR · Gzip",
            Self::TarZst => "TAR · Zstd MT",
        }
    }

    /// Whether this format natively supports encrypting directory headers/filenames.
    pub fn supports_filename_encryption(self) -> bool {
        matches!(self, Self::SevenZip)
    }

    /// Whether this format natively supports entry data encryption.
    pub fn supports_encryption(self) -> bool {
        matches!(self, Self::SevenZip | Self::Zip)
    }
}

fn strip_split_suffix(name: &str) -> &str {
    if let Some((stem, ext)) = name.rsplit_once('.')
        && ext.len() == 3
        && ext.bytes().all(|b| b.is_ascii_digit())
    {
        return stem;
    }
    name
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

impl CompressionLevel {
    pub const ALL: [Self; 5] = [
        Self::Store,
        Self::Fast,
        Self::Normal,
        Self::High,
        Self::Ultra,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Fast => "Fast",
            Self::Normal => "Normal",
            Self::High => "High",
            Self::Ultra => "Ultra",
        }
    }
}

/// How destination file conflicts are resolved during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OverwriteMode {
    #[default]
    Overwrite,
    Skip,
    AutoRename,
}

impl OverwriteMode {
    pub const ALL: [Self; 3] = [Self::Overwrite, Self::Skip, Self::AutoRename];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overwrite => "Overwrite existing files",
            Self::Skip => "Skip existing files",
            Self::AutoRename => "Auto-rename extracted files",
        }
    }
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
    #[error("password required or incorrect: {0}")]
    Encryption(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("archive error: {0}")]
    Codec(String),
}
