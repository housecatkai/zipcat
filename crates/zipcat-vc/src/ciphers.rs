//! IEEE P1619 XTS-128 multi-threaded block encryption engine supporting all 15 official
//! VeraCrypt single and 2/3-way cascaded cipher suites (`AES-256`, `Serpent-256`, `Twofish-256`,
//! `Camellia-256`, and `Kuznyechik-256`), plus a live multi-core CPU speed benchmark.

use std::time::Instant;

use aes::Aes256;
use camellia::Camellia256;
use cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use kuznyechik::Kuznyechik;
use rayon::prelude::*;
use serpent::Serpent;
use twofish::Twofish;

use crate::types::{
    CipherBenchRow, SingleCipher, VC_DATA_UNIT_BYTES, VcCipherSuite, VcError, VcResult,
};

/// Multiply a 128-bit little-endian XTS tweak value by $\alpha$ (`x`) in
/// $\text{GF}(2^{128}) / (x^{128} + x^7 + x^2 + x + 1)$ per IEEE P1619.
#[inline(always)]
fn gf128_mul_alpha(tweak: &mut [u8; 16]) {
    let lo = u64::from_le_bytes([
        tweak[0], tweak[1], tweak[2], tweak[3], tweak[4], tweak[5], tweak[6], tweak[7],
    ]);
    let hi = u64::from_le_bytes([
        tweak[8], tweak[9], tweak[10], tweak[11], tweak[12], tweak[13], tweak[14], tweak[15],
    ]);
    let carry = (hi >> 63) & 1;
    let new_hi = (hi << 1) | (lo >> 63);
    let new_lo = (lo << 1) ^ (carry * 0x87);
    tweak[0..8].copy_from_slice(&new_lo.to_le_bytes());
    tweak[8..16].copy_from_slice(&new_hi.to_le_bytes());
}

#[inline(always)]
fn xor_block_16(dst: &mut [u8; 16], mask: &[u8; 16]) {
    let d0 = u64::from_ne_bytes(dst[0..8].try_into().unwrap())
        ^ u64::from_ne_bytes(mask[0..8].try_into().unwrap());
    let d1 = u64::from_ne_bytes(dst[8..16].try_into().unwrap())
        ^ u64::from_ne_bytes(mask[8..16].try_into().unwrap());
    dst[0..8].copy_from_slice(&d0.to_ne_bytes());
    dst[8..16].copy_from_slice(&d1.to_ne_bytes());
}

fn xts_encrypt_unit_generic<C: BlockEncrypt>(
    data_cipher: &C,
    tweak_cipher: &C,
    data_unit_no: u64,
    buf: &mut [u8],
) {
    debug_assert!(buf.len() >= 16 && buf.len().is_multiple_of(16));
    let mut tweak = [0u8; 16];
    tweak[0..8].copy_from_slice(&data_unit_no.to_le_bytes());
    tweak_cipher.encrypt_block(Block::<C>::from_mut_slice(&mut tweak));

    for blk in buf.as_chunks_mut::<16>().0 {
        xor_block_16(blk, &tweak);
        data_cipher.encrypt_block(Block::<C>::from_mut_slice(blk));
        xor_block_16(blk, &tweak);
        gf128_mul_alpha(&mut tweak);
    }
}

fn xts_decrypt_unit_generic<C: BlockEncrypt + BlockDecrypt>(
    data_cipher: &C,
    tweak_cipher: &C,
    data_unit_no: u64,
    buf: &mut [u8],
) {
    debug_assert!(buf.len() >= 16 && buf.len().is_multiple_of(16));
    let mut tweak = [0u8; 16];
    tweak[0..8].copy_from_slice(&data_unit_no.to_le_bytes());
    tweak_cipher.encrypt_block(Block::<C>::from_mut_slice(&mut tweak));

    for blk in buf.as_chunks_mut::<16>().0 {
        xor_block_16(blk, &tweak);
        data_cipher.decrypt_block(Block::<C>::from_mut_slice(blk));
        xor_block_16(blk, &tweak);
        gf128_mul_alpha(&mut tweak);
    }
}

/// One initialized XTS-256 cipher layer ($K_1$ primary data key + $K_2$ tweak key).
enum XtsLayer {
    Aes(Box<(Aes256, Aes256)>),
    Serpent(Box<(Serpent, Serpent)>),
    Twofish(Box<(Twofish, Twofish)>),
    Camellia(Box<(Camellia256, Camellia256)>),
    Kuznyechik(Box<(Kuznyechik, Kuznyechik)>),
}

impl XtsLayer {
    fn new(kind: SingleCipher, k1: &[u8; 32], k2: &[u8; 32]) -> Self {
        match kind {
            SingleCipher::Aes => Self::Aes(Box::new((
                Aes256::new_from_slice(k1).expect("32-byte AES-256 key"),
                Aes256::new_from_slice(k2).expect("32-byte AES-256 tweak key"),
            ))),
            SingleCipher::Serpent => Self::Serpent(Box::new((
                Serpent::new_from_slice(k1).expect("32-byte Serpent-256 key"),
                Serpent::new_from_slice(k2).expect("32-byte Serpent-256 tweak key"),
            ))),
            SingleCipher::Twofish => Self::Twofish(Box::new((
                Twofish::new_from_slice(k1).expect("32-byte Twofish-256 key"),
                Twofish::new_from_slice(k2).expect("32-byte Twofish-256 tweak key"),
            ))),
            SingleCipher::Camellia => Self::Camellia(Box::new((
                Camellia256::new_from_slice(k1).expect("32-byte Camellia-256 key"),
                Camellia256::new_from_slice(k2).expect("32-byte Camellia-256 tweak key"),
            ))),
            SingleCipher::Kuznyechik => Self::Kuznyechik(Box::new((
                Kuznyechik::new_from_slice(k1).expect("32-byte Kuznyechik key"),
                Kuznyechik::new_from_slice(k2).expect("32-byte Kuznyechik tweak key"),
            ))),
        }
    }

    #[inline]
    fn encrypt_unit(&self, unit_no: u64, buf: &mut [u8]) {
        match self {
            Self::Aes(pair) => xts_encrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Serpent(pair) => xts_encrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Twofish(pair) => xts_encrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Camellia(pair) => xts_encrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Kuznyechik(pair) => xts_encrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
        }
    }

    #[inline]
    fn decrypt_unit(&self, unit_no: u64, buf: &mut [u8]) {
        match self {
            Self::Aes(pair) => xts_decrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Serpent(pair) => xts_decrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Twofish(pair) => xts_decrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Camellia(pair) => xts_decrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
            Self::Kuznyechik(pair) => xts_decrypt_unit_generic(&pair.0, &pair.1, unit_no, buf),
        }
    }
}

/// Thread-safe initialized VeraCrypt XTS cipher/cascade engine.
pub struct VcXtsEngine {
    suite: VcCipherSuite,
    /// Layers ordered from **innermost** (`[0]`) to **outermost** (`[n - 1]`).
    layers: Vec<XtsLayer>,
}

impl VcXtsEngine {
    /// Initialize from VeraCrypt's concatenated `[PrimaryKeys (32*k) | SecondaryTweakKeys (32*k)]` layout.
    pub fn from_concatenated_keys(suite: VcCipherSuite, key_material: &[u8]) -> VcResult<Self> {
        let chain = suite.chain_inner_to_outer();
        let k = chain.len();
        let needed = k * 64;
        if key_material.len() < needed {
            return Err(VcError::InvalidParameter(format!(
                "{} requires {needed} key bytes, got {}",
                suite.short_badge(),
                key_material.len()
            )));
        }
        let primary_base = 0;
        let secondary_base = k * 32;
        let mut layers = Vec::with_capacity(k);
        for (i, &cipher_kind) in chain.iter().enumerate() {
            let k1: &[u8; 32] = key_material[primary_base + i * 32..primary_base + (i + 1) * 32]
                .try_into()
                .unwrap();
            let k2: &[u8; 32] =
                key_material[secondary_base + i * 32..secondary_base + (i + 1) * 32]
                    .try_into()
                    .unwrap();
            layers.push(XtsLayer::new(cipher_kind, k1, k2));
        }
        Ok(Self { suite, layers })
    }

    pub fn suite(&self) -> VcCipherSuite {
        self.suite
    }

    /// Encrypt a single variable-length 16-byte-aligned XTS data unit (such as the 448-byte volume header at `unit_no = 0`).
    pub fn encrypt_single_unit(&self, data_unit_no: u64, buf: &mut [u8]) {
        for layer in &self.layers {
            layer.encrypt_unit(data_unit_no, buf);
        }
    }

    /// Decrypt a single variable-length 16-byte-aligned XTS data unit (outermost -> innermost).
    pub fn decrypt_single_unit(&self, data_unit_no: u64, buf: &mut [u8]) {
        for layer in self.layers.iter().rev() {
            layer.decrypt_unit(data_unit_no, buf);
        }
    }

    /// Encrypt one or more `512`-byte VeraCrypt data units in parallel across CPU cores via `rayon`.
    pub fn encrypt_data_units(&self, start_unit_no: u64, buf: &mut [u8]) {
        debug_assert!(buf.len().is_multiple_of(VC_DATA_UNIT_BYTES));
        if buf.len() <= VC_DATA_UNIT_BYTES * 8 {
            for (i, unit) in buf
                .as_chunks_mut::<VC_DATA_UNIT_BYTES>()
                .0
                .iter_mut()
                .enumerate()
            {
                self.encrypt_single_unit(start_unit_no + i as u64, unit);
            }
        } else {
            buf.par_chunks_exact_mut(VC_DATA_UNIT_BYTES)
                .enumerate()
                .for_each(|(i, unit)| {
                    self.encrypt_single_unit(start_unit_no + i as u64, unit);
                });
        }
    }

    /// Decrypt one or more `512`-byte VeraCrypt data units in parallel across CPU cores via `rayon`.
    pub fn decrypt_data_units(&self, start_unit_no: u64, buf: &mut [u8]) {
        debug_assert!(buf.len().is_multiple_of(VC_DATA_UNIT_BYTES));
        if buf.len() <= VC_DATA_UNIT_BYTES * 8 {
            for (i, unit) in buf
                .as_chunks_mut::<VC_DATA_UNIT_BYTES>()
                .0
                .iter_mut()
                .enumerate()
            {
                self.decrypt_single_unit(start_unit_no + i as u64, unit);
            }
        } else {
            buf.par_chunks_exact_mut(VC_DATA_UNIT_BYTES)
                .enumerate()
                .for_each(|(i, unit)| {
                    self.decrypt_single_unit(start_unit_no + i as u64, unit);
                });
        }
    }
}

/// Run a live multi-core CPU throughput benchmark (`MiB/s`) across all 15 VeraCrypt cipher suites.
pub fn benchmark_all_cipher_suites(sample_bytes: usize) -> Vec<CipherBenchRow> {
    let aligned = (sample_bytes.max(1024 * 1024) / VC_DATA_UNIT_BYTES) * VC_DATA_UNIT_BYTES;
    let dummy_keys = [0x5Au8; 192];
    let mut buf = vec![0xA5u8; aligned];
    let mut rows = Vec::with_capacity(VcCipherSuite::ALL.len());

    for suite in VcCipherSuite::ALL {
        let engine = VcXtsEngine::from_concatenated_keys(suite, &dummy_keys).unwrap();
        let t_enc = Instant::now();
        engine.encrypt_data_units(256, &mut buf);
        let enc_secs = t_enc.elapsed().as_secs_f64().max(1e-6);

        let t_dec = Instant::now();
        engine.decrypt_data_units(256, &mut buf);
        let dec_secs = t_dec.elapsed().as_secs_f64().max(1e-6);

        let mib = aligned as f64 / (1024.0 * 1024.0);
        rows.push(CipherBenchRow {
            suite,
            encrypt_mib_s: mib / enc_secs,
            decrypt_mib_s: mib / dec_secs,
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official IEEE P1619 / NIST SP 800-38E XTS-AES-256 Vector (256+256 bit key, Data Unit 0).
    #[test]
    fn xts_aes256_matches_ieee_p1619_vector_and_all_15_suites_roundtrip() {
        // IEEE P1619 XTS-AES-256 Vector #10:
        // Key1 = 2718281828459045235360287471352662497757247093699959574966967627
        // Key2 = 3141592653589793238462643383279502884197169399375105820974944592
        // DataUnit = 0, Plaintext (32 bytes) = 000102..1f
        let k1: [u8; 32] = [
            0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28, 0x74, 0x71,
            0x35, 0x26, 0x62, 0x49, 0x77, 0x57, 0x24, 0x70, 0x93, 0x69, 0x99, 0x59, 0x57, 0x49,
            0x66, 0x96, 0x76, 0x27,
        ];
        let k2: [u8; 32] = [
            0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83,
            0x27, 0x95, 0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05, 0x82, 0x09,
            0x74, 0x94, 0x45, 0x92,
        ];
        // IEEE P1619-D16 Annex B XTS-AES-256 Vector #10 (Sector = 0xff, first 32 bytes):
        let expected_ct: [u8; 32] = [
            0x1c, 0x3b, 0x3a, 0x10, 0x2f, 0x77, 0x03, 0x86, 0xe4, 0x83, 0x6c, 0x99, 0xe3, 0x70,
            0xcf, 0x9b, 0xea, 0x00, 0x80, 0x3f, 0x5e, 0x48, 0x23, 0x57, 0xa4, 0xae, 0x12, 0xd4,
            0x14, 0xa3, 0xe6, 0x3b,
        ];

        let mut concat = [0u8; 64];
        concat[0..32].copy_from_slice(&k1);
        concat[32..64].copy_from_slice(&k2);

        let eng = VcXtsEngine::from_concatenated_keys(VcCipherSuite::Aes, &concat).unwrap();
        let orig: Vec<u8> = (0u8..32).collect();
        let mut work = orig.clone();
        eng.encrypt_single_unit(0xff, &mut work);
        assert_eq!(work.as_slice(), &expected_ct);
        eng.decrypt_single_unit(0xff, &mut work);
        assert_eq!(work, orig);

        // Verify all 15 single & cascaded suites roundtrip across multi-sector parallel buffers!
        let mut keys_192 = [0u8; 192];
        for (i, b) in keys_192.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let sample: Vec<u8> = (0..16 * 512).map(|i| (i % 251) as u8).collect();
        for suite in VcCipherSuite::ALL {
            let engine = VcXtsEngine::from_concatenated_keys(suite, &keys_192).unwrap();
            let mut buf = sample.clone();
            engine.encrypt_data_units(256, &mut buf);
            assert_ne!(buf, sample);
            engine.decrypt_data_units(256, &mut buf);
            assert_eq!(buf, sample, "roundtrip failed for {}", suite.short_badge());
        }
    }
}
