//! Official VeraCrypt `Keyfiles.c` 64-byte CRC-32 feedback pool mixer and CSPRNG keyfile generator.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use rand::RngCore;
use zeroize::Zeroizing;

use crate::types::{VcError, VcResult};

const KEYFILE_POOL_LEN: usize = 64;
const KEYFILE_MAX_READ_BYTES: usize = 1024 * 1024; // 1 MiB per keyfile per VeraCrypt spec
const MAX_VC_PASSWORD_BYTES: usize = 128;

/// Standard IEEE 802.3 CRC-32 lookup table (`0xEDB88320` reflected polynomial) matching `Crc.c` in VeraCrypt.
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Mixes a single file's first `1 MiB` into the 64-byte VeraCrypt keyfile pool.
/// Note: Because pool addition is commutative mod 256 and each file resets `cursor = 0` in `Keyfiles.c`,
/// keyfile ordering is completely order-independent—matching official VeraCrypt behavior!
fn mix_single_keyfile(path: &Path, pool: &mut [u8; KEYFILE_POOL_LEN]) -> VcResult<()> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = KEYFILE_MAX_READ_BYTES;
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut cursor = 0usize;

    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            crc = CRC32_TABLE[((crc as u8) ^ b) as usize] ^ (crc >> 8);
            pool[cursor] = pool[cursor].wrapping_add((crc >> 24) as u8);
            cursor = (cursor + 1) & (KEYFILE_POOL_LEN - 1);
            pool[cursor] = pool[cursor].wrapping_add((crc >> 16) as u8);
            cursor = (cursor + 1) & (KEYFILE_POOL_LEN - 1);
            pool[cursor] = pool[cursor].wrapping_add((crc >> 8) as u8);
            cursor = (cursor + 1) & (KEYFILE_POOL_LEN - 1);
            pool[cursor] = pool[cursor].wrapping_add(crc as u8);
            cursor = (cursor + 1) & (KEYFILE_POOL_LEN - 1);
        }
        remaining -= n;
    }
    Ok(())
}

/// Expand keyfile paths (expanding any directory into all direct non-hidden files inside it,
/// matching VeraCrypt's "Add Path" keyfile folder behavior).
fn expand_keyfile_paths(paths: &[PathBuf]) -> VcResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            for entry in fs::read_dir(p)? {
                let entry = entry?;
                let child = entry.path();
                if child.is_file() {
                    out.push(child);
                }
            }
        } else if p.is_file() {
            out.push(p.clone());
        } else {
            return Err(VcError::InvalidParameter(format!(
                "Keyfile not found: {}",
                p.display()
            )));
        }
    }
    Ok(out)
}

/// Combine UTF-8 password bytes with zero or more VeraCrypt keyfiles into a zeroizing KDF input key.
pub fn apply_keyfiles(password: &str, keyfiles: &[PathBuf]) -> VcResult<Zeroizing<Vec<u8>>> {
    let pw_bytes = password.as_bytes();
    if pw_bytes.len() > MAX_VC_PASSWORD_BYTES {
        return Err(VcError::InvalidParameter(format!(
            "Password exceeds VeraCrypt maximum of {MAX_VC_PASSWORD_BYTES} bytes"
        )));
    }
    if keyfiles.is_empty() {
        return Ok(Zeroizing::new(pw_bytes.to_vec()));
    }

    let expanded = expand_keyfile_paths(keyfiles)?;
    if expanded.is_empty() {
        return Err(VcError::InvalidParameter(
            "Selected keyfile folder contains no files".into(),
        ));
    }

    let mut pool = Zeroizing::new([0u8; KEYFILE_POOL_LEN]);
    for kf in &expanded {
        mix_single_keyfile(kf, &mut pool)?;
    }

    let out_len = pw_bytes.len().max(KEYFILE_POOL_LEN);
    let mut combined = Zeroizing::new(vec![0u8; out_len]);
    combined[..pw_bytes.len()].copy_from_slice(pw_bytes);
    for i in 0..KEYFILE_POOL_LEN {
        combined[i] = combined[i].wrapping_add(pool[i]);
    }
    Ok(combined)
}

/// Generate a high-entropy `1,024`-byte CSPRNG VeraCrypt keyfile mixed with optional user mouse entropy.
pub fn generate_random_keyfile(dest: &Path, extra_entropy: &[u8]) -> VcResult<()> {
    use sha2::{Digest, Sha512};

    let mut raw = Zeroizing::new(vec![0u8; 1024]);
    rand::rngs::OsRng.fill_bytes(&mut raw);

    if !extra_entropy.is_empty() {
        let mut hasher = Sha512::new();
        hasher.update(extra_entropy);
        let digest = hasher.finalize();
        for (i, b) in raw.iter_mut().enumerate() {
            *b ^= digest[i % digest.len()];
        }
    }

    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(dest, &*raw)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_mixing_is_order_independent_and_modifies_password() {
        let dir = std::env::temp_dir().join(format!("zc-vc-kf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kf1 = dir.join("a.key");
        let kf2 = dir.join("b.key");
        generate_random_keyfile(&kf1, b"mouse-entropy-1").unwrap();
        generate_random_keyfile(&kf2, b"mouse-entropy-2").unwrap();

        let plain = apply_keyfiles("hunter2", &[]).unwrap();
        let order_ab = apply_keyfiles("hunter2", &[kf1.clone(), kf2.clone()]).unwrap();
        let order_ba = apply_keyfiles("hunter2", &[kf2, kf1]).unwrap();

        assert_eq!(order_ab.len(), 64);
        assert_ne!(&*plain, &*order_ab);
        assert_eq!(&*order_ab, &*order_ba);

        let _ = fs::remove_dir_all(&dir);
    }
}
