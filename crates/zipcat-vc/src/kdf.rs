//! Official VeraCrypt 1.26+ Key Derivation Functions:
//! - **Argon2id** (VeraCrypt 1.26.20+ PIM memory/time formulas, `p = 1`)
//! - **PBKDF2-HMAC** (`SHA-512`, `SHA-256`, `BLAKE2s-256`, `Whirlpool`, `Streebog-512`)
//! - Legacy TrueCrypt (`1000` / `2000` iteration PBKDF2) opt-in read-only support.

use argon2::{Algorithm, Argon2, Params, Version};
use blake2::Blake2s256;
use hmac::{Mac, SimpleHmac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use streebog::Streebog512;
use whirlpool::Whirlpool;
use zeroize::{Zeroize, Zeroizing};

use crate::types::{VC_MAX_KEY_BYTES, VC_SALT_LEN, VcError, VcKdf, VcResult};

/// Compute PBKDF2-HMAC iteration count for non-system VeraCrypt volumes.
pub fn pbkdf2_iterations(kdf: VcKdf, pim: Option<u32>, truecrypt_legacy: bool) -> u32 {
    if truecrypt_legacy {
        return match kdf {
            VcKdf::Sha512 | VcKdf::Whirlpool => 1_000,
            _ => 2_000,
        };
    }
    match pim.unwrap_or(0) {
        0 => 500_000,
        p => 15_000u32.saturating_add(p.saturating_mul(1_000)),
    }
}

/// Compute `(m_cost_kib, t_cost_iterations)` for VeraCrypt 1.26.20+ Argon2id volumes from PIM:
/// - Default (`None` or `Some(0)` => `PIM = 12`): `416 MiB` (`425,984 KiB`), `6` passes, `p = 1`.
/// - `m_cost(pim) = min(64 MiB + (pim - 1) * 32 MiB, 1024 MiB)`
/// - `t_cost(pim) = 3 + (pim - 1) / 3` for `pim <= 31`, else `13 + (pim - 31)`.
pub fn argon2id_params(pim: Option<u32>) -> (u32, u32) {
    let eff_pim = match pim.unwrap_or(0) {
        0 => 12,
        p => p,
    };
    let m_mib = (64u32.saturating_add(eff_pim.saturating_sub(1).saturating_mul(32))).min(1024);
    let t_cost = if eff_pim <= 31 {
        3 + (eff_pim - 1) / 3
    } else {
        13 + (eff_pim - 31)
    };
    (m_mib * 1024, t_cost)
}

/// Derive up to `192` bytes (`VC_MAX_KEY_BYTES`) of header decryption key material.
pub fn derive_header_keys(
    kdf: VcKdf,
    password_and_keyfiles: &[u8],
    salt: &[u8; VC_SALT_LEN],
    pim: Option<u32>,
    truecrypt_legacy: bool,
    out_len: usize,
) -> VcResult<Zeroizing<Vec<u8>>> {
    let len = out_len.clamp(64, VC_MAX_KEY_BYTES);
    let mut dk = Zeroizing::new(vec![0u8; len]);

    match kdf {
        VcKdf::Argon2id => {
            if truecrypt_legacy {
                return Err(VcError::InvalidParameter(
                    "Legacy container format does not support Argon2id".into(),
                ));
            }
            let (m_kib, t_cost) = argon2id_params(pim);
            let params = Params::new(m_kib, t_cost, 1, Some(len))
                .map_err(|e| VcError::InvalidParameter(format!("Argon2id params: {e}")))?;
            let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            ctx.hash_password_into(password_and_keyfiles, salt, &mut dk)
                .map_err(|e| VcError::InvalidParameter(format!("Argon2id KDF failed: {e}")))?;
        }
        VcKdf::Sha512 => {
            let iters = pbkdf2_iterations(kdf, pim, truecrypt_legacy);
            pbkdf2_hmac::<Sha512>(password_and_keyfiles, salt, iters, &mut dk);
        }
        VcKdf::Sha256 => {
            let iters = pbkdf2_iterations(kdf, pim, truecrypt_legacy);
            pbkdf2_hmac::<Sha256>(password_and_keyfiles, salt, iters, &mut dk);
        }
        VcKdf::Blake2s => {
            let iters = pbkdf2_iterations(kdf, pim, truecrypt_legacy);
            pbkdf2_hmac_blake2s(password_and_keyfiles, salt, iters, &mut dk);
        }
        VcKdf::Whirlpool => {
            let iters = pbkdf2_iterations(kdf, pim, truecrypt_legacy);
            pbkdf2_hmac::<Whirlpool>(password_and_keyfiles, salt, iters, &mut dk);
        }
        VcKdf::Streebog => {
            let iters = pbkdf2_iterations(kdf, pim, truecrypt_legacy);
            pbkdf2_hmac::<Streebog512>(password_and_keyfiles, salt, iters, &mut dk);
        }
    }

    Ok(dk)
}

/// RFC 2898 `PBKDF2-HMAC-BLAKE2s-256` (`SimpleHmac<Blake2s256>`, 64-byte HMAC block size, 32-byte digest).
fn pbkdf2_hmac_blake2s(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    type HmacBlake2s = SimpleHmac<Blake2s256>;
    let rounds = rounds.max(1);
    let prf_template =
        HmacBlake2s::new_from_slice(password).expect("HMAC accepts arbitrary key length");

    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let block_idx = ((i + 1) as u32).to_be_bytes();
        let mut mac = prf_template.clone();
        mac.update(salt);
        mac.update(&block_idx);
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;

        for _ in 1..rounds {
            let mut step = prf_template.clone();
            step.update(&u);
            u = step.finalize().into_bytes().into();
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }

        chunk.copy_from_slice(&t[..chunk.len()]);
        u.zeroize();
        t.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veracrypt_argon2id_pim_formulas_match_spec() {
        assert_eq!(argon2id_params(None), (416 * 1024, 6));
        assert_eq!(argon2id_params(Some(0)), (416 * 1024, 6));
        assert_eq!(argon2id_params(Some(1)), (64 * 1024, 3));
        assert_eq!(argon2id_params(Some(31)), (1024 * 1024, 13));
        assert_eq!(argon2id_params(Some(32)), (1024 * 1024, 14));
    }

    #[test]
    fn pbkdf2_all_five_prfs_derive_distinct_192b_keys() {
        let salt = [0x42u8; VC_SALT_LEN];
        let mut results = Vec::new();
        for kdf in [
            VcKdf::Sha512,
            VcKdf::Sha256,
            VcKdf::Blake2s,
            VcKdf::Whirlpool,
            VcKdf::Streebog,
        ] {
            // Use PIM=1 in unit test for fast execution (`16,000` iterations)
            let dk = derive_header_keys(kdf, b"test-pass", &salt, Some(1), false, 192).unwrap();
            assert_eq!(dk.len(), 192);
            assert!(!results.contains(&dk));
            results.push(dk);
        }
    }
}
