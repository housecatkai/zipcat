//! Dual-mode Encrypted Credentials Vault (`vault.zc`):
//! - **Default Mode (`VaultProtection::Dpapi`)**: 256-bit random Vault Master Key sealed via
//!   Windows DPAPI (`CryptProtectData` bound to the current signed-in Windows user) wrapping an
//!   **AES-256-GCM** authenticated payload. Zero password prompts while preventing offline theft.
//! - **Opt-In Mode (`VaultProtection::MasterPassphrase`)**: 256-bit Vault Master Key derived from
//!   a user-chosen Master Passphrase via **Argon2id** (`64 MiB`, `t = 3`, `p = 4`, 128-bit random salt)
//!   wrapping an **AES-256-GCM** authenticated payload.
//!
//! Strict zero-history guarantee: Only explicitly saved [`SiteProfile`] records are stored.
//! No browsed directories, transferred filenames, or Quick-Connect sessions are ever written.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::types::{NetError, NetResult, SiteProfile};

const VAULT_DPAPI_ENTROPY: &[u8] = b"Housecat::ZipCat::Vault::DPAPI::v1";
const VAULT_AAD_DPAPI: &[u8] = b"ZipCat-Vault-v1-DPAPI";
const VAULT_AAD_MASTER: &[u8] = b"ZipCat-Vault-v1-MasterPassphrase";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum VaultProtection {
    /// Windows DPAPI user-bound key sealing + AES-256-GCM (Default).
    #[default]
    Dpapi,
    /// Opt-in Master Passphrase via Argon2id + AES-256-GCM.
    MasterPassphrase,
}

impl VaultProtection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dpapi => "Windows DPAPI (Automatic User-Bound Encryption)",
            Self::MasterPassphrase => "Master Passphrase (Argon2id + AES-256-GCM)",
        }
    }
}

/// On-disk envelope stored in `%LOCALAPPDATA%\ZipCat\vault.zc`.
/// Contains zero plaintext metadata—even site names and hostnames live inside `ciphertext_b64`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultDiskEnvelope {
    version: u32,
    protection: VaultProtection,
    /// For `Dpapi`: DPAPI-sealed 32-byte Vault Master Key (base64).
    /// For `MasterPassphrase`: 16-byte random Argon2id salt (base64).
    key_material_b64: String,
    /// 12-byte random AES-256-GCM nonce (base64).
    nonce_b64: String,
    /// AES-256-GCM ciphertext + 128-bit authentication tag of serialized `VaultPayload` (base64).
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultPayload {
    sites: Vec<SiteProfile>,
}

/// Live Vault manager owned by the GUI / CLI session.
pub struct CredentialVault {
    path: PathBuf,
    protection: VaultProtection,
    unlocked_key: Option<Zeroizing<[u8; 32]>>,
    /// Argon2id salt retained while unlocked in `MasterPassphrase` mode so saves reuse or rotate cleanly.
    sites: Vec<SiteProfile>,
    locked: bool,
    last_activity: Instant,
    pub auto_lock_timeout: Option<Duration>,
}

impl CredentialVault {
    pub fn default_path() -> PathBuf {
        // Support portable mode if `portable.flag` or sibling `vault.zc` exists next to executable
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let portable_vault = dir.join("vault.zc");
            if dir.join("portable.txt").exists() || portable_vault.exists() {
                return portable_vault;
            }
        }
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("ZipCat");
        let _ = fs::create_dir_all(&dir);
        dir.join("vault.zc")
    }

    /// Load or initialize the vault at its default path.
    /// - If no vault file exists yet, initializes an empty unlocked `Dpapi` vault in memory
    ///   (nothing is written to disk until the user explicitly saves a site or sets a Master Passphrase).
    /// - If a `Dpapi` vault exists on disk, unseals and authenticates it automatically.
    /// - If a `MasterPassphrase` vault exists on disk, starts in `locked = true` state until
    ///   [`Self::unlock_with_passphrase`] is called.
    pub fn load_default() -> Self {
        Self::load_from_path(Self::default_path())
    }

    pub fn load_from_path(path: PathBuf) -> Self {
        let default_timeout = Some(Duration::from_secs(15 * 60));
        let Ok(raw) = fs::read_to_string(&path) else {
            return Self {
                path,
                protection: VaultProtection::Dpapi,
                unlocked_key: None,
                sites: Vec::new(),
                locked: false,
                last_activity: Instant::now(),
                auto_lock_timeout: default_timeout,
            };
        };

        let Ok(env) = serde_json::from_str::<VaultDiskEnvelope>(&raw) else {
            return Self {
                path,
                protection: VaultProtection::Dpapi,
                unlocked_key: None,
                sites: Vec::new(),
                locked: false,
                last_activity: Instant::now(),
                auto_lock_timeout: default_timeout,
            };
        };

        match env.protection {
            VaultProtection::Dpapi => match Self::decrypt_dpapi_envelope(&env) {
                Ok((key, payload)) => Self {
                    path,
                    protection: VaultProtection::Dpapi,
                    unlocked_key: Some(key),
                    sites: payload.sites,
                    locked: false,
                    last_activity: Instant::now(),
                    auto_lock_timeout: default_timeout,
                },
                Err(_) => Self {
                    path,
                    protection: VaultProtection::Dpapi,
                    unlocked_key: None,
                    sites: Vec::new(),
                    locked: false,
                    last_activity: Instant::now(),
                    auto_lock_timeout: default_timeout,
                },
            },
            VaultProtection::MasterPassphrase => Self {
                path,
                protection: VaultProtection::MasterPassphrase,
                unlocked_key: None,
                sites: Vec::new(),
                locked: true,
                last_activity: Instant::now(),
                auto_lock_timeout: default_timeout,
            },
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn protection(&self) -> VaultProtection {
        self.protection
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Check idle timer and auto-lock if in `MasterPassphrase` mode and idle past `auto_lock_timeout`.
    pub fn check_idle_lock(&mut self) -> bool {
        if self.protection == VaultProtection::MasterPassphrase
            && !self.locked
            && let Some(timeout) = self.auto_lock_timeout
            && self.last_activity.elapsed() >= timeout
        {
            self.lock();
            return true;
        }
        false
    }

    /// Immediately wipe decrypted sites and key material from RAM (`MasterPassphrase` mode).
    pub fn lock(&mut self) {
        if self.protection == VaultProtection::MasterPassphrase {
            self.sites.clear();
            self.unlocked_key = None;
            self.locked = true;
        }
    }

    /// Unlock a `MasterPassphrase`-protected vault.
    pub fn unlock_with_passphrase(&mut self, passphrase: &str) -> NetResult<()> {
        let raw = fs::read_to_string(&self.path)?;
        let env: VaultDiskEnvelope =
            serde_json::from_str(&raw).map_err(|_| NetError::VaultCryptoFailed)?;
        if env.protection != VaultProtection::MasterPassphrase {
            return Ok(());
        }

        let salt = B64
            .decode(env.key_material_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;
        let nonce_bytes = B64
            .decode(env.nonce_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;
        let ciphertext = B64
            .decode(env.ciphertext_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;

        let key = derive_argon2id_key(passphrase.as_bytes(), &salt)?;
        let payload = aead_decrypt(&key, &nonce_bytes, VAULT_AAD_MASTER, &ciphertext)?;

        self.protection = VaultProtection::MasterPassphrase;
        self.unlocked_key = Some(key);
        self.sites = payload.sites;
        self.locked = false;
        self.last_activity = Instant::now();
        Ok(())
    }

    /// Opt in (or rotate) a Master Passphrase, re-encrypting the vault with Argon2id + AES-256-GCM.
    pub fn enable_master_passphrase(&mut self, new_passphrase: &str) -> NetResult<()> {
        if self.locked {
            return Err(NetError::VaultLocked);
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let key = derive_argon2id_key(new_passphrase.as_bytes(), &salt)?;

        self.protection = VaultProtection::MasterPassphrase;
        self.unlocked_key = Some(key);
        self.locked = false;
        self.last_activity = Instant::now();
        self.persist_with_master_salt(Some(&salt))
    }

    /// Switch vault protection back to automatic Windows DPAPI user-bound encryption.
    pub fn switch_to_dpapi(&mut self) -> NetResult<()> {
        if self.locked {
            return Err(NetError::VaultLocked);
        }
        let mut fresh_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *fresh_key);

        self.protection = VaultProtection::Dpapi;
        self.unlocked_key = Some(fresh_key);
        self.locked = false;
        self.last_activity = Instant::now();
        if self.sites.is_empty() && self.path.exists() {
            let _ = fs::remove_file(&self.path);
            return Ok(());
        }
        self.persist()
    }

    pub fn sites(&self) -> &[SiteProfile] {
        if self.locked { &[] } else { &self.sites }
    }

    pub fn find_matching_site(
        &self,
        protocol: crate::types::ProtocolKind,
        host: &str,
        port: u16,
        username: Option<&str>,
    ) -> Option<SiteProfile> {
        if self.locked {
            return None;
        }
        self.sites
            .iter()
            .find(|s| {
                s.protocol == protocol
                    && s.host.eq_ignore_ascii_case(host)
                    && s.port == port
                    && username.is_none_or(|u| s.username == u)
            })
            .cloned()
    }

    pub fn upsert_site(&mut self, mut site: SiteProfile) -> NetResult<()> {
        if self.locked {
            return Err(NetError::VaultLocked);
        }
        if site.id.is_empty() {
            site.id = crate::types::new_random_id();
        }
        self.last_activity = Instant::now();
        if let Some(existing) = self.sites.iter_mut().find(|s| s.id == site.id) {
            *existing = site;
        } else {
            self.sites.push(site);
        }
        self.persist()
    }

    pub fn remove_site(&mut self, site_id: &str) -> NetResult<()> {
        if self.locked {
            return Err(NetError::VaultLocked);
        }
        self.last_activity = Instant::now();
        self.sites.retain(|s| s.id != site_id);
        if self.sites.is_empty()
            && self.protection == VaultProtection::Dpapi
            && self.path.exists()
        {
            let _ = fs::remove_file(&self.path);
            return Ok(());
        }
        self.persist()
    }

    fn persist(&mut self) -> NetResult<()> {
        self.persist_with_master_salt(None)
    }

    fn persist_with_master_salt(&mut self, explicit_salt: Option<&[u8]>) -> NetResult<()> {
        let payload = VaultPayload {
            sites: self.sites.clone(),
        };
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let env = match self.protection {
            VaultProtection::Dpapi => {
                // Rotate random 256-bit master key on every write and seal via Win32 DPAPI
                let mut key = Zeroizing::new([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(&mut *key);
                let sealed_key = zipcat_sys::dpapi_seal(&*key, VAULT_DPAPI_ENTROPY)?;
                let ciphertext = aead_encrypt(&key, &nonce, VAULT_AAD_DPAPI, &payload)?;
                self.unlocked_key = Some(key);
                VaultDiskEnvelope {
                    version: 1,
                    protection: VaultProtection::Dpapi,
                    key_material_b64: B64.encode(sealed_key),
                    nonce_b64: B64.encode(nonce),
                    ciphertext_b64: B64.encode(ciphertext),
                }
            }
            VaultProtection::MasterPassphrase => {
                let key = self
                    .unlocked_key
                    .as_ref()
                    .ok_or(NetError::VaultLocked)?
                    .clone();
                let salt_b64 = if let Some(s) = explicit_salt {
                    B64.encode(s)
                } else if let Ok(existing_raw) = fs::read_to_string(&self.path)
                    && let Ok(old_env) = serde_json::from_str::<VaultDiskEnvelope>(&existing_raw)
                    && old_env.protection == VaultProtection::MasterPassphrase
                {
                    old_env.key_material_b64
                } else {
                    return Err(NetError::VaultCryptoFailed);
                };
                let ciphertext = aead_encrypt(&key, &nonce, VAULT_AAD_MASTER, &payload)?;
                VaultDiskEnvelope {
                    version: 1,
                    protection: VaultProtection::MasterPassphrase,
                    key_material_b64: salt_b64,
                    nonce_b64: B64.encode(nonce),
                    ciphertext_b64: B64.encode(ciphertext),
                }
            }
        };

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("zc.tmp");
        let serialized =
            serde_json::to_string_pretty(&env).map_err(|e| std::io::Error::other(e.to_string()))?;
        fs::write(&tmp, serialized)?;
        let mut last_err = None;
        for attempt in 0..6 {
            match fs::rename(&tmp, &self.path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 5 => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(15 * (1 << attempt)));
                }
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(e) = last_err {
            return Err(e.into());
        }
        Ok(())
    }

    fn decrypt_dpapi_envelope(
        env: &VaultDiskEnvelope,
    ) -> NetResult<(Zeroizing<[u8; 32]>, VaultPayload)> {
        let sealed = B64
            .decode(env.key_material_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;
        let nonce_bytes = B64
            .decode(env.nonce_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;
        let ciphertext = B64
            .decode(env.ciphertext_b64.trim())
            .map_err(|_| NetError::VaultCryptoFailed)?;

        let unsealed =
            zipcat_sys::dpapi_unseal(&sealed, VAULT_DPAPI_ENTROPY).map_err(|_| NetError::VaultCryptoFailed)?;
        if unsealed.len() != 32 {
            return Err(NetError::VaultCryptoFailed);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&unsealed);

        let payload = aead_decrypt(&key, &nonce_bytes, VAULT_AAD_DPAPI, &ciphertext)?;
        Ok((key, payload))
    }
}

fn derive_argon2id_key(passphrase: &[u8], salt: &[u8]) -> NetResult<Zeroizing<[u8; 32]>> {
    // 64 MiB memory, 3 iterations, 4 lanes (OWASP high-security recommendation)
    let params = Params::new(65_536, 3, 4, Some(32)).map_err(|_| NetError::VaultCryptoFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| NetError::VaultCryptoFailed)?;
    Ok(out)
}

fn aead_encrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    payload: &VaultPayload,
) -> NetResult<Vec<u8>> {
    let plain = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|_| NetError::VaultCryptoFailed)?,
    );
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| NetError::VaultCryptoFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad,
            },
        )
        .map_err(|_| NetError::VaultCryptoFailed)
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> NetResult<VaultPayload> {
    if nonce_bytes.len() != 12 {
        return Err(NetError::VaultCryptoFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| NetError::VaultCryptoFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| NetError::VaultCryptoFailed)?,
    );
    serde_json::from_slice(&plain).map_err(|_| NetError::VaultCryptoFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuthConfig, ProtocolKind, SecretText};

    #[test]
    fn vault_dpapi_and_master_passphrase_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "zipcat_vault_test_{}",
            crate::types::new_random_id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let vault_file = tmp_dir.join("vault.zc");

        let mut vault = CredentialVault::load_from_path(vault_file.clone());
        assert_eq!(vault.protection(), VaultProtection::Dpapi);
        assert!(!vault.is_locked());

        let mut site = SiteProfile {
            label: "Prod Backup".into(),
            protocol: ProtocolKind::Sftp,
            host: "10.20.30.40".into(),
            port: 2222,
            username: "deploy".into(),
            auth: AuthConfig::Password,
            secret: SecretText::new("super-secret-pw-99!"),
            ..Default::default()
        };
        let site_id = site.id.clone();
        vault.upsert_site(site.clone()).expect("save dpapi site");

        // Verify zero plaintext leakage on disk
        let raw_disk = fs::read_to_string(&vault_file).expect("read vault.zc");
        assert!(!raw_disk.contains("10.20.30.40"));
        assert!(!raw_disk.contains("Prod Backup"));
        assert!(!raw_disk.contains("super-secret-pw-99!"));

        // Reload via DPAPI automatically
        let mut reloaded = CredentialVault::load_from_path(vault_file.clone());
        assert!(!reloaded.is_locked());
        assert_eq!(reloaded.sites().len(), 1);
        assert_eq!(reloaded.sites()[0].secret.expose(), "super-secret-pw-99!");

        // Opt-in to Master Passphrase mode
        reloaded
            .enable_master_passphrase("correct-horse-battery-staple")
            .expect("switch to master passphrase");
        assert_eq!(reloaded.protection(), VaultProtection::MasterPassphrase);

        // Next cold load starts locked
        let mut locked_vault = CredentialVault::load_from_path(vault_file.clone());
        assert!(locked_vault.is_locked());
        assert!(locked_vault.sites().is_empty());

        // Wrong passphrase must fail
        assert!(locked_vault.unlock_with_passphrase("wrong-pass").is_err());
        assert!(locked_vault.is_locked());

        // Right passphrase unlocks
        locked_vault
            .unlock_with_passphrase("correct-horse-battery-staple")
            .expect("unlock with master passphrase");
        assert!(!locked_vault.is_locked());
        assert_eq!(locked_vault.sites()[0].id, site_id);

        // Switch back to DPAPI
        site.label = "Updated".into();
        locked_vault.switch_to_dpapi().expect("back to dpapi");
        let dpapi_again = CredentialVault::load_from_path(vault_file);
        assert_eq!(dpapi_again.protection(), VaultProtection::Dpapi);
        assert!(!dpapi_again.is_locked());
        assert_eq!(dpapi_again.sites().len(), 1);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
