//! Privacy-preserving SSH `known_hosts` store (`known_hosts.zc`).
//!
//! Host identifiers (`host:port`) are keyed strictly by `HMAC-SHA256(install_salt, "host:port")`
//! (equivalent to OpenSSH `HashKnownHosts yes`) so inspecting disk never leaks which servers
//! a user has connected to, while still providing full TOFU & MITM changed-key detection.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerdict {
    /// Fingerprint matches the previously trusted host key.
    Trusted,
    /// First time seeing this `host:port` + key algorithm (prompt user via TOFU modal).
    Unknown,
    /// WARNING: Host key changed from a previously trusted fingerprint (potential MITM!).
    Mismatch { previous_fingerprint: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownHostsDisk {
    version: u32,
    salt_b64: String,
    /// Map of `HMAC-SHA256(salt, "host:port")` (hex) -> `(algorithm, sha256_fingerprint)`
    records: BTreeMap<String, StoredHostKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHostKey {
    algorithm: String,
    fingerprint_sha256: String,
}

pub struct KnownHostsStore {
    path: PathBuf,
    inner: Mutex<KnownHostsDisk>,
}

impl KnownHostsStore {
    pub fn load_default() -> Self {
        let path = Self::default_path();
        Self::load_from_path(path)
    }

    pub fn default_path() -> PathBuf {
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let portable = dir.join("known_hosts.zc");
            if dir.join("portable.txt").exists() || portable.exists() {
                return portable;
            }
        }
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("ZipCat");
        let _ = fs::create_dir_all(&dir);
        dir.join("known_hosts.zc")
    }

    pub fn load_from_path(path: PathBuf) -> Self {
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(disk) = serde_json::from_str::<KnownHostsDisk>(&raw)
        {
            return Self {
                path,
                inner: Mutex::new(disk),
            };
        }

        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self {
            path,
            inner: Mutex::new(KnownHostsDisk {
                version: 1,
                salt_b64: B64.encode(salt),
                records: BTreeMap::new(),
            }),
        }
    }

    pub fn verify(&self, host: &str, port: u16, fingerprint_sha256: &str) -> HostKeyVerdict {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(blind_key) = compute_blind_host_id(&guard.salt_b64, host, port) else {
            return HostKeyVerdict::Unknown;
        };
        match guard.records.get(&blind_key) {
            None => HostKeyVerdict::Unknown,
            Some(rec) if rec.fingerprint_sha256 == fingerprint_sha256 => HostKeyVerdict::Trusted,
            Some(rec) => HostKeyVerdict::Mismatch {
                previous_fingerprint: rec.fingerprint_sha256.clone(),
            },
        }
    }

    pub fn trust_host(
        &self,
        host: &str,
        port: u16,
        algorithm: &str,
        fingerprint_sha256: &str,
    ) -> std::io::Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(blind_key) = compute_blind_host_id(&guard.salt_b64, host, port) else {
            return Err(std::io::Error::other("invalid HMAC salt"));
        };
        guard.records.insert(
            blind_key,
            StoredHostKey {
                algorithm: algorithm.to_owned(),
                fingerprint_sha256: fingerprint_sha256.to_owned(),
            },
        );
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&*guard)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let tmp = self.path.with_extension("zc.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &self.path)
    }
}

fn compute_blind_host_id(salt_b64: &str, host: &str, port: u16) -> Option<String> {
    let salt = B64.decode(salt_b64.trim()).ok()?;
    let mut mac = HmacSha256::new_from_slice(&salt).ok()?;
    let canonical = format!("{}:{}", host.trim().to_ascii_lowercase(), port);
    mac.update(canonical.as_bytes());
    let digest = mac.finalize().into_bytes();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blinded_known_hosts_tofu_and_mitm_detection() {
        let path = std::env::temp_dir().join(format!(
            "zipcat_kh_{}.zc",
            crate::types::new_random_id()
        ));
        let store = KnownHostsStore::load_from_path(path.clone());

        assert_eq!(
            store.verify("prod.example.com", 22, "SHA256:aaaa"),
            HostKeyVerdict::Unknown
        );
        store
            .trust_host("prod.example.com", 22, "ssh-ed25519", "SHA256:aaaa")
            .expect("trust host");

        // Verify hostname does not appear anywhere on disk
        let raw = fs::read_to_string(&path).expect("read known_hosts.zc");
        assert!(!raw.contains("prod.example.com"));

        assert_eq!(
            store.verify("PROD.example.com", 22, "SHA256:aaaa"),
            HostKeyVerdict::Trusted
        );
        assert_eq!(
            store.verify("prod.example.com", 22, "SHA256:bbbb"),
            HostKeyVerdict::Mismatch {
                previous_fingerprint: "SHA256:aaaa".into()
            }
        );

        let _ = fs::remove_file(path);
    }
}
