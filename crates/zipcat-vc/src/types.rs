//! Core types, constants, cipher suites, KDF identifiers, and error definitions
//! for the VeraCrypt 1.26+ volume engine.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

/// Size of each volume header region (`64 KiB`).
pub const VC_HEADER_SIZE: usize = 65_536;
/// Byte offset of the hidden volume header (`64 KiB`).
pub const VC_HIDDEN_HEADER_OFFSET: u64 = 65_536;
/// Standard start offset of the encrypted filesystem area (`128 KiB`).
pub const VC_DEFAULT_DATA_OFFSET: u64 = 131_072;
/// Total reserved tail size for embedded backup headers (`128 KiB` = `64 KiB` std + `64 KiB` hidden).
pub const VC_BACKUP_HEADERS_TOTAL: u64 = 131_072;
/// Size of the unencrypted header salt (`512` bits = `64` bytes).
pub const VC_SALT_LEN: usize = 64;
/// Offset of the encrypted portion inside a `64 KiB` volume header.
pub const VC_ENCRYPTED_HEADER_OFFSET: usize = 64;
/// Length of the primary decrypted metadata + master-key region (`448` bytes = `64..512`).
pub const VC_ENCRYPTED_HEADER_LEN: usize = 448;
/// VeraCrypt fixed XTS encryption data unit size (`512` bytes, even on `4096`-byte sector volumes).
pub const VC_DATA_UNIT_BYTES: usize = 512;
/// Maximum master key buffer length (`3` ciphers × `2` XTS keys × `32` bytes = `192` bytes).
pub const VC_MAX_KEY_BYTES: usize = 192;

#[derive(Debug, Error)]
pub enum VcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Authentication failed — incorrect password, keyfiles, PIM, or not a VeraCrypt volume")]
    AuthFailed,

    #[error("Header integrity check failed: {0}")]
    CorruptHeader(String),

    #[error("Invalid volume parameters: {0}")]
    InvalidParameter(String),

    #[error("Volume is mounted read-only (or protected by Hidden Volume write guard)")]
    ReadOnly,

    #[error("Write blocked to protect Hidden Volume data region")]
    HiddenVolumeProtected,

    #[error("Unsupported or unrecognized inner filesystem: {0}")]
    Filesystem(String),

    #[error("Drive letter mount failed: {0}")]
    DriveMount(String),

    #[error("Operation cancelled")]
    Cancelled,
}

pub type VcResult<T> = Result<T, VcError>;

/// Individual 128-bit block cipher primitives (each using a 256-bit data key + 256-bit XTS tweak key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SingleCipher {
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
}

impl SingleCipher {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::Serpent => "Serpent",
            Self::Twofish => "Twofish",
            Self::Camellia => "Camellia",
            Self::Kuznyechik => "Kuznyechik",
        }
    }
}

/// All 15 official VeraCrypt XTS encryption standards (5 single ciphers + 5 two-way cascades + 5 three-way cascades).
///
/// For cascade notation `Outer(Middle(Inner))` (matching official VeraCrypt UI):
/// - **Encryption** runs `Inner -> Middle -> Outer`.
/// - **Decryption** runs `Outer -> Middle -> Inner`.
/// - Keys in the derived/master key stream are ordered `[Inner, Middle, Outer]` for primary keys,
///   followed by `[Inner, Middle, Outer]` for secondary XTS tweak keys!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VcCipherSuite {
    #[default]
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
    // 2-Cipher Cascades
    AesTwofish,
    SerpentAes,
    TwofishSerpent,
    CamelliaKuznyechik,
    CamelliaSerpent,
    // 3-Cipher Cascades
    AesTwofishSerpent,
    SerpentTwofishAes,
    KuznyechikTwofishCamellia,
    KuznyechikSerpentCamellia,
    TwofishCamelliaAes,
}

impl VcCipherSuite {
    pub const ALL: [Self; 15] = [
        Self::Aes,
        Self::Serpent,
        Self::Twofish,
        Self::Camellia,
        Self::Kuznyechik,
        Self::AesTwofish,
        Self::SerpentAes,
        Self::TwofishSerpent,
        Self::CamelliaKuznyechik,
        Self::CamelliaSerpent,
        Self::AesTwofishSerpent,
        Self::SerpentTwofishAes,
        Self::KuznyechikTwofishCamellia,
        Self::KuznyechikSerpentCamellia,
        Self::TwofishCamelliaAes,
    ];

    /// Standard cascades tested during VeraCrypt header auto-detection (ordered by real-world frequency).
    pub const AUTODETECT_ORDER: [Self; 15] = [
        Self::Aes,
        Self::SerpentAes,
        Self::AesTwofishSerpent,
        Self::SerpentTwofishAes,
        Self::Serpent,
        Self::Twofish,
        Self::Camellia,
        Self::AesTwofish,
        Self::TwofishSerpent,
        Self::CamelliaSerpent,
        Self::Kuznyechik,
        Self::CamelliaKuznyechik,
        Self::KuznyechikTwofishCamellia,
        Self::KuznyechikSerpentCamellia,
        Self::TwofishCamelliaAes,
    ];

    /// Ordered from **innermost** (first to encrypt plaintext) to **outermost** (last to encrypt).
    pub fn chain_inner_to_outer(self) -> &'static [SingleCipher] {
        use SingleCipher::*;
        match self {
            Self::Aes => &[Aes],
            Self::Serpent => &[Serpent],
            Self::Twofish => &[Twofish],
            Self::Camellia => &[Camellia],
            Self::Kuznyechik => &[Kuznyechik],

            // Outer(Inner) => Inner encrypts first, Outer encrypts second
            Self::AesTwofish => &[Twofish, Aes],
            Self::SerpentAes => &[Aes, Serpent],
            Self::TwofishSerpent => &[Serpent, Twofish],
            Self::CamelliaKuznyechik => &[Kuznyechik, Camellia],
            Self::CamelliaSerpent => &[Serpent, Camellia],

            // Outer(Middle(Inner)) => Inner -> Middle -> Outer
            Self::AesTwofishSerpent => &[Serpent, Twofish, Aes],
            Self::SerpentTwofishAes => &[Aes, Twofish, Serpent],
            Self::KuznyechikTwofishCamellia => &[Camellia, Twofish, Kuznyechik],
            Self::KuznyechikSerpentCamellia => &[Camellia, Serpent, Kuznyechik],
            Self::TwofishCamelliaAes => &[Aes, Camellia, Twofish],
        }
    }

    /// Total key bytes required (`64` for single, `128` for 2-cascade, `192` for 3-cascade).
    pub fn total_key_bytes(self) -> usize {
        self.chain_inner_to_outer().len() * 64
    }

    /// Primary key bytes (`32` for single, `64` for 2-cascade, `96` for 3-cascade).
    pub fn primary_key_bytes(self) -> usize {
        self.chain_inner_to_outer().len() * 32
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Aes => "AES-256 (XTS · Hardware AES-NI)",
            Self::Serpent => "Serpent-256 (XTS)",
            Self::Twofish => "Twofish-256 (XTS)",
            Self::Camellia => "Camellia-256 (XTS)",
            Self::Kuznyechik => "Kuznyechik-256 (XTS)",
            Self::AesTwofish => "AES(Twofish) — 512-bit Cascade",
            Self::SerpentAes => "Serpent(AES) — 512-bit Cascade",
            Self::TwofishSerpent => "Twofish(Serpent) — 512-bit Cascade",
            Self::CamelliaKuznyechik => "Camellia(Kuznyechik) — 512-bit Cascade",
            Self::CamelliaSerpent => "Camellia(Serpent) — 512-bit Cascade",
            Self::AesTwofishSerpent => "AES(Twofish(Serpent)) — 768-bit Triple Cascade",
            Self::SerpentTwofishAes => "Serpent(Twofish(AES)) — 768-bit Triple Cascade",
            Self::KuznyechikTwofishCamellia => {
                "Kuznyechik(Twofish(Camellia)) — 768-bit Triple Cascade"
            }
            Self::KuznyechikSerpentCamellia => {
                "Kuznyechik(Serpent(Camellia)) — 768-bit Triple Cascade"
            }
            Self::TwofishCamelliaAes => "Twofish(Camellia(AES)) — 768-bit Triple Cascade",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::Aes => "AES-256",
            Self::Serpent => "SERPENT",
            Self::Twofish => "TWOFISH",
            Self::Camellia => "CAMELLIA",
            Self::Kuznyechik => "KUZNYECHIK",
            Self::AesTwofish => "AES-TWOFISH",
            Self::SerpentAes => "SERPENT-AES",
            Self::TwofishSerpent => "TWOFISH-SERPENT",
            Self::CamelliaKuznyechik => "CAMELLIA-KUZ",
            Self::CamelliaSerpent => "CAMELLIA-SERPENT",
            Self::AesTwofishSerpent => "AES-TWOFISH-SERPENT",
            Self::SerpentTwofishAes => "SERPENT-TWOFISH-AES",
            Self::KuznyechikTwofishCamellia => "KUZ-TWOFISH-CAM",
            Self::KuznyechikSerpentCamellia => "KUZ-SERPENT-CAM",
            Self::TwofishCamelliaAes => "TWOFISH-CAM-AES",
        }
    }
}

/// VeraCrypt Key Derivation Functions (Argon2id + all 5 PBKDF2-HMAC PRFs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VcKdf {
    #[default]
    Argon2id,
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool,
    Streebog,
}

impl VcKdf {
    pub const ALL: [Self; 6] = [
        Self::Argon2id,
        Self::Sha512,
        Self::Sha256,
        Self::Blake2s,
        Self::Whirlpool,
        Self::Streebog,
    ];

    /// Auto-detection order: fast PBKDF2-HMAC PRFs first, followed by memory-hard Argon2id
    /// so PBKDF2 volumes open quickly without paying a 416 MiB Argon2id probe first.
    pub const AUTODETECT_ORDER: [Self; 6] = [
        Self::Sha512,
        Self::Sha256,
        Self::Blake2s,
        Self::Whirlpool,
        Self::Streebog,
        Self::Argon2id,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Argon2id => "Argon2id (Memory-Hard · VeraCrypt 1.26+ Recommended)",
            Self::Sha512 => "HMAC-SHA-512 (PBKDF2 · 500,000 iters)",
            Self::Sha256 => "HMAC-SHA-256 (PBKDF2 · 500,000 iters)",
            Self::Blake2s => "HMAC-BLAKE2s-256 (PBKDF2 · 500,000 iters)",
            Self::Whirlpool => "HMAC-Whirlpool (PBKDF2 · 500,000 iters)",
            Self::Streebog => "HMAC-Streebog-512 (PBKDF2 · 500,000 iters)",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::Argon2id => "ARGON2ID",
            Self::Sha512 => "SHA-512",
            Self::Sha256 => "SHA-256",
            Self::Blake2s => "BLAKE2S",
            Self::Whirlpool => "WHIRLPOOL",
            Self::Streebog => "STREEBOG",
        }
    }
}

/// Inner volume filesystem format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VcFilesystemKind {
    #[default]
    Fat32,
    ExFat,
    Ntfs,
}

impl VcFilesystemKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fat32 => "FAT32 (Universal Read/Write)",
            Self::ExFat => "exFAT (Large Files > 4 GiB · Read/Write)",
            Self::Ntfs => "NTFS (Existing Volumes · Read-Only in Pure Rust)",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::Fat32 => "FAT32",
            Self::ExFat => "exFAT",
            Self::Ntfs => "NTFS",
        }
    }
}

/// Credentials used to unlock or create a VeraCrypt volume (zeroized on drop).
#[derive(Clone, Default)]
pub struct VcCredentials {
    pub password: String,
    pub keyfiles: Vec<PathBuf>,
    /// Optional custom Personal Iterations Multiplier (`None` or `Some(0)` = VeraCrypt default).
    pub pim: Option<u32>,
    /// Explicit KDF (`None` = auto-detect across all 6 VeraCrypt KDFs).
    pub kdf: Option<VcKdf>,
    /// Explicit cipher suite (`None` = auto-detect across all 15 VeraCrypt cipher suites).
    pub cipher: Option<VcCipherSuite>,
    /// Allow legacy TrueCrypt (`"TRUE"` magic + `1000`/`2000` PBKDF2 iterations) in read-only mode.
    pub truecrypt_legacy: bool,
}

impl VcCredentials {
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            keyfiles: Vec::new(),
            pim: None,
            kdf: None,
            cipher: None,
            truecrypt_legacy: false,
        }
    }

    pub fn with_pim(mut self, pim: u32) -> Self {
        self.pim = Some(pim);
        self
    }
}

impl Drop for VcCredentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Live entry inside a mounted VeraCrypt filesystem.
#[derive(Debug, Clone)]
pub struct VcEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
    pub readonly: bool,
}

/// Throughput benchmark result for a single cipher suite on the current CPU.
#[derive(Debug, Clone)]
pub struct CipherBenchRow {
    pub suite: VcCipherSuite,
    pub encrypt_mib_s: f64,
    pub decrypt_mib_s: f64,
}
