//! Official VeraCrypt `v5` (`64 KiB`) Volume Header parser, builder, backup/restore,
//! re-keying, and cancellable KDF + Cipher auto-detection engine.

use std::sync::atomic::{AtomicBool, Ordering};

use rand::RngCore;
use zeroize::Zeroizing;

use crate::ciphers::VcXtsEngine;
use crate::kdf::derive_header_keys;
use crate::keyfile::apply_keyfiles;
use crate::types::{
    VC_DATA_UNIT_BYTES, VC_ENCRYPTED_HEADER_LEN, VC_ENCRYPTED_HEADER_OFFSET, VC_HEADER_SIZE,
    VC_MAX_KEY_BYTES, VC_SALT_LEN, VcCipherSuite, VcCredentials, VcError, VcKdf, VcResult,
};

const MAGIC_VERA: &[u8; 4] = b"VERA";
const MAGIC_TRUE: &[u8; 4] = b"TRUE";
const VC_HEADER_VERSION: u16 = 0x0005;
const VC_MIN_PROGRAM_VERSION: u16 = 0x010B; // VeraCrypt 1.0b+

/// Decrypted metadata and master key schedule extracted from a `64 KiB` VeraCrypt volume header.
pub struct DecryptedVolumeHeader {
    pub cipher: VcCipherSuite,
    pub kdf: VcKdf,
    pub is_legacy_truecrypt: bool,
    pub is_hidden_volume: bool,
    pub format_version: u16,
    pub min_program_version: u16,
    pub hidden_volume_size: u64,
    pub volume_data_size: u64,
    pub encrypted_area_start: u64,
    pub encrypted_area_length: u64,
    pub flags: u32,
    pub sector_size: u32,
    /// `256`-byte master key data block (`bytes 256..512` of the decrypted header),
    /// kept in a zeroizing buffer (and locked in RAM via `zipcat_sys` when mounted).
    pub master_key_data: Zeroizing<[u8; 256]>,
}

impl DecryptedVolumeHeader {
    /// Build an initialized `VcXtsEngine` for the volume's data sectors.
    pub fn build_data_engine(&self) -> VcResult<VcXtsEngine> {
        VcXtsEngine::from_concatenated_keys(self.cipher, &self.master_key_data[..])
    }
}

/// Parameters for encoding a brand-new `64 KiB` VeraCrypt header (primary, hidden, or backup).
pub struct NewHeaderParams<'a> {
    pub cipher: VcCipherSuite,
    pub kdf: VcKdf,
    pub password_and_keyfiles: &'a [u8],
    pub pim: Option<u32>,
    pub hidden_volume_size: u64,
    pub volume_data_size: u64,
    pub encrypted_area_start: u64,
    pub encrypted_area_length: u64,
    pub sector_size: u32,
    pub master_key_data: &'a [u8; 256],
}

/// Construct and XTS-encrypt a complete `64 KiB` VeraCrypt volume header with a fresh CSPRNG salt
/// and indistinguishable encrypted random padding across bytes `512..65,536`.
pub fn encode_volume_header(params: &NewHeaderParams<'_>) -> VcResult<Vec<u8>> {
    let mut header = vec![0u8; VC_HEADER_SIZE];
    // Fill entire 64 KiB buffer with CSPRNG randomness first (salt in 0..64, random padding in 512..65536)
    rand::rngs::OsRng.fill_bytes(&mut header);

    let mut salt = [0u8; VC_SALT_LEN];
    salt.copy_from_slice(&header[0..VC_SALT_LEN]);

    // Clear metadata slice 64..256 before populating big-endian fields
    header[64..256].fill(0);
    header[64..68].copy_from_slice(MAGIC_VERA);
    header[68..70].copy_from_slice(&VC_HEADER_VERSION.to_be_bytes());
    header[70..72].copy_from_slice(&VC_MIN_PROGRAM_VERSION.to_be_bytes());

    // Master keys live in 256..512; bytes beyond `total_key_bytes` remain CSPRNG random
    header[256..512].copy_from_slice(params.master_key_data);
    let crc_keys = crc32fast::hash(&header[256..512]);
    header[72..76].copy_from_slice(&crc_keys.to_be_bytes());

    // 76..92: Zeroed timestamps/reserved (16 bytes)
    header[92..100].copy_from_slice(&params.hidden_volume_size.to_be_bytes());
    header[100..108].copy_from_slice(&params.volume_data_size.to_be_bytes());
    header[108..116].copy_from_slice(&params.encrypted_area_start.to_be_bytes());
    header[116..124].copy_from_slice(&params.encrypted_area_length.to_be_bytes());
    header[124..128].copy_from_slice(&0u32.to_be_bytes()); // flags = 0 (non-system volume)
    header[128..132].copy_from_slice(&params.sector_size.to_be_bytes());

    let crc_hdr = crc32fast::hash(&header[64..252]);
    header[252..256].copy_from_slice(&crc_hdr.to_be_bytes());

    // Derive header encryption keys from salt + password/keyfiles
    let dk = derive_header_keys(
        params.kdf,
        params.password_and_keyfiles,
        &salt,
        params.pim,
        false,
        VC_MAX_KEY_BYTES,
    )?;
    let hdr_engine = VcXtsEngine::from_concatenated_keys(params.cipher, &dk)?;

    // Encrypt bytes 64..512 as XTS data unit 0 (exact match to VeraCrypt VolumeReadHeader/VolumeCreateHeader)
    hdr_engine.encrypt_single_unit(
        0,
        &mut header[VC_ENCRYPTED_HEADER_OFFSET..VC_ENCRYPTED_HEADER_OFFSET + VC_ENCRYPTED_HEADER_LEN],
    );
    // Encrypt remaining random padding (512..65536 = 127 x 512B units) so the entire 64 KiB header
    // is uniformly encrypted under the header key schedule.
    hdr_engine.encrypt_data_units(1, &mut header[512..VC_HEADER_SIZE]);

    Ok(header)
}

/// Attempt to decrypt a `512`+ byte raw header slice using a pre-derived `192`-byte header key `dk`
/// and a specific `VcCipherSuite`.
fn try_decrypt_with_dk(
    encrypted_448: &[u8; VC_ENCRYPTED_HEADER_LEN],
    dk: &[u8],
    cipher: VcCipherSuite,
    kdf: VcKdf,
    allow_truecrypt: bool,
    is_hidden_slot: bool,
) -> Option<DecryptedVolumeHeader> {
    let engine = VcXtsEngine::from_concatenated_keys(cipher, dk).ok()?;
    let mut work = Zeroizing::new(*encrypted_448);
    engine.decrypt_single_unit(0, &mut *work);

    // `work[0..448]` corresponds to `raw_header[64..512]`
    let is_tc = if &work[0..4] == MAGIC_VERA {
        false
    } else if allow_truecrypt && &work[0..4] == MAGIC_TRUE {
        true
    } else {
        return None;
    };

    // Verify header fields CRC-32 (`raw[64..252]` == `work[0..188]`, stored at `work[188..192]`)
    let expected_hdr_crc = u32::from_be_bytes(work[188..192].try_into().ok()?);
    if crc32fast::hash(&work[0..188]) != expected_hdr_crc {
        return None;
    }

    // Verify master key block CRC-32 (`raw[256..512]` == `work[192..448]`, stored at `work[8..12]`)
    let expected_key_crc = u32::from_be_bytes(work[8..12].try_into().ok()?);
    if crc32fast::hash(&work[192..448]) != expected_key_crc {
        return None;
    }

    let format_version = u16::from_be_bytes(work[4..6].try_into().ok()?);
    let min_program_version = u16::from_be_bytes(work[6..8].try_into().ok()?);
    let hidden_volume_size = u64::from_be_bytes(work[28..36].try_into().ok()?);
    let volume_data_size = u64::from_be_bytes(work[36..44].try_into().ok()?);
    let encrypted_area_start = u64::from_be_bytes(work[44..52].try_into().ok()?);
    let encrypted_area_length = u64::from_be_bytes(work[52..60].try_into().ok()?);
    let flags = u32::from_be_bytes(work[60..64].try_into().ok()?);
    let mut sector_size = u32::from_be_bytes(work[64..68].try_into().ok()?);
    if sector_size == 0 {
        sector_size = VC_DATA_UNIT_BYTES as u32;
    }
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        return None;
    }

    let mut master_key_data = Zeroizing::new([0u8; 256]);
    master_key_data.copy_from_slice(&work[192..448]);

    Some(DecryptedVolumeHeader {
        cipher,
        kdf,
        is_legacy_truecrypt: is_tc,
        is_hidden_volume: is_hidden_slot || hidden_volume_size > 0,
        format_version,
        min_program_version,
        hidden_volume_size,
        volume_data_size,
        encrypted_area_start,
        encrypted_area_length,
        flags,
        sector_size,
        master_key_data,
    })
}

/// Decrypt a `512`+ byte VeraCrypt header (primary, hidden, or backup), automatically probing
/// KDFs and all 15 cipher suites when `creds.kdf` or `creds.cipher` is `None`.
///
/// Notice the performance optimization: KDF derivation is the expensive step (`500,000` PBKDF2
/// iterations or `416 MiB` Argon2id), while testing all 15 XTS cipher suites against `448` bytes
/// takes `< 0.05 ms`! So we derive `192` bytes **once per candidate KDF** and test all candidate
/// cipher suites against that single `dk`!
pub fn decrypt_volume_header(
    raw_header_512: &[u8],
    creds: &VcCredentials,
    is_hidden_slot: bool,
    cancel_flag: Option<&AtomicBool>,
) -> VcResult<DecryptedVolumeHeader> {
    if raw_header_512.len() < VC_ENCRYPTED_HEADER_OFFSET + VC_ENCRYPTED_HEADER_LEN {
        return Err(VcError::CorruptHeader(
            "Volume header is shorter than 512 bytes".into(),
        ));
    }

    let mut salt = [0u8; VC_SALT_LEN];
    salt.copy_from_slice(&raw_header_512[0..VC_SALT_LEN]);
    let enc_448: &[u8; VC_ENCRYPTED_HEADER_LEN] = raw_header_512
        [VC_ENCRYPTED_HEADER_OFFSET..VC_ENCRYPTED_HEADER_OFFSET + VC_ENCRYPTED_HEADER_LEN]
        .try_into()
        .unwrap();

    let pw_material = apply_keyfiles(&creds.password, &creds.keyfiles)?;

    let kdfs: Vec<VcKdf> = match creds.kdf {
        Some(k) => vec![k],
        None => VcKdf::AUTODETECT_ORDER.to_vec(),
    };
    let ciphers: Vec<VcCipherSuite> = match creds.cipher {
        Some(c) => vec![c],
        None => VcCipherSuite::AUTODETECT_ORDER.to_vec(),
    };

    // Pass 1: Standard VeraCrypt KDFs
    for &kdf in &kdfs {
        if cancel_flag.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(VcError::Cancelled);
        }
        let dk = derive_header_keys(
            kdf,
            &pw_material,
            &salt,
            creds.pim,
            false,
            VC_MAX_KEY_BYTES,
        )?;
        for &suite in &ciphers {
            if let Some(hdr) =
                try_decrypt_with_dk(enc_448, &dk, suite, kdf, false, is_hidden_slot)
            {
                return Ok(hdr);
            }
        }
    }

    // Pass 2: Optional Legacy TrueCrypt (`"TRUE"`, 1000/2000 PBKDF2 iterations)
    if creds.truecrypt_legacy {
        for &kdf in &[VcKdf::Sha512, VcKdf::Whirlpool, VcKdf::Sha256] {
            if creds.kdf.is_some_and(|explicit| explicit != kdf) {
                continue;
            }
            if cancel_flag.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(VcError::Cancelled);
            }
            let dk = derive_header_keys(kdf, &pw_material, &salt, None, true, VC_MAX_KEY_BYTES)?;
            for &suite in &ciphers {
                if let Some(hdr) =
                    try_decrypt_with_dk(enc_448, &dk, suite, kdf, true, is_hidden_slot)
                {
                    return Ok(hdr);
                }
            }
        }
    }

    Err(VcError::AuthFailed)
}

/// Probe both Standard (`offset 0`) and Hidden (`offset 65,536`) `512`-byte header slots
/// per candidate KDF so PBKDF2 Hidden Volumes unlock immediately without first running
/// a `416 MiB` Argon2id probe against the outer header.
pub fn unlock_dual_header_slots(
    std_header_512: &[u8],
    hid_header_512: &[u8],
    creds: &VcCredentials,
    cancel_flag: Option<&AtomicBool>,
) -> VcResult<DecryptedVolumeHeader> {
    if std_header_512.len() < 512 || hid_header_512.len() < 512 {
        return Err(VcError::CorruptHeader(
            "Volume header slots must be at least 512 bytes".into(),
        ));
    }

    let kdfs: Vec<VcKdf> = match creds.kdf {
        Some(k) => vec![k],
        None => VcKdf::AUTODETECT_ORDER.to_vec(),
    };
    let ciphers: Vec<VcCipherSuite> = match creds.cipher {
        Some(c) => vec![c],
        None => VcCipherSuite::AUTODETECT_ORDER.to_vec(),
    };
    let pw_material = apply_keyfiles(&creds.password, &creds.keyfiles)?;

    let mut std_salt = [0u8; VC_SALT_LEN];
    std_salt.copy_from_slice(&std_header_512[0..VC_SALT_LEN]);
    let std_enc: &[u8; VC_ENCRYPTED_HEADER_LEN] = std_header_512
        [VC_ENCRYPTED_HEADER_OFFSET..VC_ENCRYPTED_HEADER_OFFSET + VC_ENCRYPTED_HEADER_LEN]
        .try_into()
        .unwrap();

    let mut hid_salt = [0u8; VC_SALT_LEN];
    hid_salt.copy_from_slice(&hid_header_512[0..VC_SALT_LEN]);
    let hid_enc: &[u8; VC_ENCRYPTED_HEADER_LEN] = hid_header_512
        [VC_ENCRYPTED_HEADER_OFFSET..VC_ENCRYPTED_HEADER_OFFSET + VC_ENCRYPTED_HEADER_LEN]
        .try_into()
        .unwrap();

    for &kdf in &kdfs {
        if cancel_flag.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(VcError::Cancelled);
        }
        let dk_std = derive_header_keys(
            kdf,
            &pw_material,
            &std_salt,
            creds.pim,
            false,
            VC_MAX_KEY_BYTES,
        )?;
        for &suite in &ciphers {
            if let Some(hdr) = try_decrypt_with_dk(std_enc, &dk_std, suite, kdf, false, false) {
                return Ok(hdr);
            }
        }

        let dk_hid = derive_header_keys(
            kdf,
            &pw_material,
            &hid_salt,
            creds.pim,
            false,
            VC_MAX_KEY_BYTES,
        )?;
        for &suite in &ciphers {
            if let Some(hdr) = try_decrypt_with_dk(hid_enc, &dk_hid, suite, kdf, false, true) {
                return Ok(hdr);
            }
        }
    }

    if creds.truecrypt_legacy {
        for &kdf in &[VcKdf::Sha512, VcKdf::Whirlpool, VcKdf::Sha256] {
            if creds.kdf.is_some_and(|explicit| explicit != kdf) {
                continue;
            }
            if cancel_flag.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(VcError::Cancelled);
            }
            let dk_std =
                derive_header_keys(kdf, &pw_material, &std_salt, None, true, VC_MAX_KEY_BYTES)?;
            for &suite in &ciphers {
                if let Some(hdr) = try_decrypt_with_dk(std_enc, &dk_std, suite, kdf, true, false) {
                    return Ok(hdr);
                }
            }
            let dk_hid =
                derive_header_keys(kdf, &pw_material, &hid_salt, None, true, VC_MAX_KEY_BYTES)?;
            for &suite in &ciphers {
                if let Some(hdr) = try_decrypt_with_dk(hid_enc, &dk_hid, suite, kdf, true, true) {
                    return Ok(hdr);
                }
            }
        }
    }

    Err(VcError::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_encode_and_autodetect_decrypt_across_cascades() {
        let mut master = [0u8; 256];
        rand::rngs::OsRng.fill_bytes(&mut master);

        let pw_mat = apply_keyfiles("correct-horse-battery-staple", &[]).unwrap();
        let raw_hdr = encode_volume_header(&NewHeaderParams {
            cipher: VcCipherSuite::SerpentTwofishAes,
            kdf: VcKdf::Blake2s,
            password_and_keyfiles: &pw_mat,
            pim: Some(2),
            hidden_volume_size: 0,
            volume_data_size: 64 * 1024 * 1024,
            encrypted_area_start: 131_072,
            encrypted_area_length: 64 * 1024 * 1024,
            sector_size: 512,
            master_key_data: &master,
        })
        .unwrap();

        assert_eq!(raw_hdr.len(), VC_HEADER_SIZE);
        // Must NOT contain plaintext "VERA"
        assert!(!raw_hdr.windows(4).any(|w| w == b"VERA"));

        // Auto-detect cipher & KDF (`cipher: None, kdf: None`)
        let creds = VcCredentials {
            password: "correct-horse-battery-staple".into(),
            keyfiles: Vec::new(),
            pim: Some(2),
            kdf: None,
            cipher: None,
            truecrypt_legacy: false,
        };
        let dec = decrypt_volume_header(&raw_hdr, &creds, false, None).unwrap();
        assert_eq!(dec.cipher, VcCipherSuite::SerpentTwofishAes);
        assert_eq!(dec.kdf, VcKdf::Blake2s);
        assert_eq!(dec.encrypted_area_start, 131_072);
        assert_eq!(&*dec.master_key_data, &master);

        // Wrong password must fail cleanly
        let bad = VcCredentials::with_password("wrong-password").with_pim(2);
        assert!(matches!(
            decrypt_volume_header(&raw_hdr, &bad, false, None),
            Err(VcError::AuthFailed)
        ));
    }
}
