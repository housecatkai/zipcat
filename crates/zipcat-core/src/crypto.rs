//! Zeroized passphrase handling and streaming file checksums (CRC32, SHA-256, BLAKE3).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ZipCatError;

/// A passphrase stored in a zeroizing buffer so plaintext secrets are wiped on drop.
#[derive(Clone)]
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(Zeroizing::new(secret.into()))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Encryption parameters for archive creation.
#[derive(Clone, Default)]
pub struct EncryptOptions {
    pub passphrase: Option<Passphrase>,
    /// Encrypt archive headers/filenames when supported by the target format (e.g. `.7z`).
    pub encrypt_filenames: bool,
}

/// Checksums computed in a single streaming pass over a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashes {
    pub crc32: u32,
    pub sha256: String,
    pub blake3: String,
    pub bytes: u64,
}

/// Compute CRC32, SHA-256, and BLAKE3 in one buffered streaming pass.
pub fn hash_file(path: &Path) -> Result<FileHashes, ZipCatError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut crc = crc32fast::Hasher::new();
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut bytes = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        crc.update(chunk);
        sha.update(chunk);
        b3.update(chunk);
        bytes += n as u64;
    }

    Ok(FileHashes {
        crc32: crc.finalize(),
        sha256: hex_lower(&sha.finalize()),
        blake3: b3.finalize().to_hex().to_string(),
        bytes,
    })
}

/// Compute CRC32, SHA-256, and BLAKE3 across multiple files in parallel via Rayon.
pub fn hash_files_parallel(paths: &[PathBuf]) -> Vec<(PathBuf, Result<FileHashes, ZipCatError>)> {
    paths
        .par_iter()
        .map(|p| (p.clone(), hash_file(p)))
        .collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_known_content() {
        let path = std::env::temp_dir().join(format!("zipcat-hash-{}.bin", std::process::id()));
        std::fs::write(&path, b"hello zipcat").unwrap();
        let h = hash_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(h.bytes, 12);
        assert_eq!(h.sha256.len(), 64);
        assert_eq!(h.blake3.len(), 64);
        assert_ne!(h.crc32, 0);
    }
}
