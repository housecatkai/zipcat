//! Pure-Rust VeraCrypt `1.26+` encrypted file container and raw partition engine for ZipCat.
//!
//! Capabilities:
//! - **All 15 official VeraCrypt XTS cipher suites** (`AES-256`, `Serpent-256`, `Twofish-256`,
//!   `Camellia-256`, `Kuznyechik-256`, 5 two-way cascades, and 5 three-way cascades) with
//!   `rayon` multi-core data-unit parallelism and live CPU benchmarking.
//! - **All 6 official VeraCrypt KDFs** (`Argon2id` memory-hard KDF + `PBKDF2-HMAC` over `SHA-512`,
//!   `SHA-256`, `BLAKE2s-256`, `Whirlpool`, and `Streebog-512`) plus custom **PIM** and opt-in
//!   read-only **Legacy TrueCrypt (`TRUE`)** compatibility.
//! - **64-byte CRC-32 feedback Keyfile pool** + CSPRNG Keyfile generator.
//! - **Standard & Plausible-Deniability Hidden Volumes** (`Primary`, `Hidden`, and `Backup`
//!   `64 KiB` headers, Hidden Volume Protection write guards, instant Header Re-Keying, and
//!   external `128 KiB` `.vhb` Header Backup & Restore).
//! - **Pure-Rust Inner Filesystems**: `FAT16/FAT32` (Read/Write/Format), `exFAT` (Read/Write/Format),
//!   and `NTFS` (Read/Browse/Extract existing VeraCrypt volumes).
//! - **Dual-Mode Mounting**: Zero-Driver In-App Vault Mode AND real Windows Drive-Letter (`V:`..`Z:`)
//!   mounting via dynamically loaded WinFsp (`winfsp-x64.dll`).

pub mod ciphers;
pub mod exfat;
pub mod header;
pub mod kdf;
pub mod keyfile;
pub mod manager;
pub mod types;
pub mod volume_io;

pub use ciphers::{VcXtsEngine, benchmark_all_cipher_suites};
pub use header::{DecryptedVolumeHeader, decrypt_volume_header, encode_volume_header};
pub use keyfile::{apply_keyfiles, generate_random_keyfile};
pub use manager::{
    MountedVcVolume, VcManager, VcMountId, VcMountOptions, VcMountSummary,
};
pub use types::{
    CipherBenchRow, SingleCipher, VC_DATA_UNIT_BYTES, VC_DEFAULT_DATA_OFFSET, VC_HEADER_SIZE,
    VcCipherSuite, VcCredentials, VcEntry, VcError, VcFilesystemKind, VcKdf, VcResult,
};
pub use volume_io::{
    CreateContainerOptions, EncryptedSectorStream, HiddenVolumeCreateSpec, VcFsBackend,
    backup_volume_header, create_veracrypt_container, rekey_volume_header, restore_volume_header,
};

/// Returns `true` if `path` has a known VeraCrypt / TrueCrypt file extension (`.hc`, `.tc`).
pub fn is_veracrypt_extension(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("hc") || ext.eq_ignore_ascii_case("tc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_fat_container_create_mount_crud_and_rekey() {
        let dir = std::env::temp_dir().join(format!("zipcat_vc_fat_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let hc_path = dir.join("vault_fat.hc");
        let kf_path = dir.join("secret.keyfile");
        generate_random_keyfile(&kf_path, b"extra-mouse-entropy").unwrap();

        create_veracrypt_container(
            &CreateContainerOptions {
                target_path: hc_path.clone(),
                total_size_bytes: 8 * 1024 * 1024, // 8 MiB
                cipher: VcCipherSuite::SerpentTwofishAes,
                kdf: VcKdf::Blake2s,
                password: "AlphaBravoCharlie!2027".into(),
                keyfiles: vec![kf_path.clone()],
                pim: Some(1), // fast unit test PIM (20,000 PBKDF2 iters)
                filesystem: VcFilesystemKind::Fat32,
                volume_label: "FATVAULT".into(),
                quick_format: true,
                hidden: None,
            },
            None,
        )
        .unwrap();

        let mgr = VcManager::new();
        let summary = mgr
            .mount(&VcMountOptions {
                target_path: hc_path.clone(),
                credentials: VcCredentials {
                    password: "AlphaBravoCharlie!2027".into(),
                    keyfiles: vec![kf_path.clone()],
                    pim: Some(1),
                    kdf: None,    // auto-detect KDF!
                    cipher: None, // auto-detect 3-cipher cascade!
                    truecrypt_legacy: false,
                },
                protect_hidden_credentials: None,
                read_only: false,
                use_backup_header: false,
                drive_letter: None,
            })
            .unwrap();

        assert_eq!(summary.cipher, VcCipherSuite::SerpentTwofishAes);
        assert_eq!(summary.kdf, VcKdf::Blake2s);
        assert_eq!(summary.filesystem, VcFilesystemKind::Fat32);

        let vol = mgr.get_volume(summary.id).unwrap();
        vol.mkdir_all("docs/reports").unwrap();
        let payload = b"Top-secret Housecat ZipCat VeraCrypt payload!\nLine 2.";
        vol.write_bytes("docs/reports/q1.txt", payload).unwrap();

        let listed = vol.list_entries("docs/reports").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "q1.txt");
        assert_eq!(listed[0].size, payload.len() as u64);

        let preview = vol.read_preview_bytes("docs/reports/q1.txt", 4096).unwrap();
        assert_eq!(preview, payload);

        vol.rename_entry("docs/reports/q1.txt", "docs/reports/q1_final.txt")
            .unwrap();
        assert_eq!(
            vol.read_preview_bytes("docs/reports/q1_final.txt", 4096)
                .unwrap(),
            payload
        );

        mgr.dismount(summary.id);

        // Re-key container header to a brand-new password & SHA-512 KDF without re-encrypting data!
        let old_creds = VcCredentials {
            password: "AlphaBravoCharlie!2027".into(),
            keyfiles: vec![kf_path],
            pim: Some(1),
            kdf: Some(VcKdf::Blake2s),
            cipher: Some(VcCipherSuite::SerpentTwofishAes),
            truecrypt_legacy: false,
        };
        let new_creds = VcCredentials {
            password: "RekeyedPassword#99".into(),
            keyfiles: Vec::new(),
            pim: Some(1),
            kdf: Some(VcKdf::Sha512),
            cipher: Some(VcCipherSuite::SerpentTwofishAes),
            truecrypt_legacy: false,
        };
        rekey_volume_header(&hc_path, &old_creds, &new_creds).unwrap();

        // Remount using new credentials and verify file data survived intact!
        let summary2 = mgr
            .mount(&VcMountOptions {
                target_path: hc_path,
                credentials: VcCredentials::with_password("RekeyedPassword#99").with_pim(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(summary2.kdf, VcKdf::Sha512);
        let vol2 = mgr.get_volume(summary2.id).unwrap();
        assert_eq!(
            vol2.read_preview_bytes("docs/reports/q1_final.txt", 4096)
                .unwrap(),
            payload
        );
        mgr.dismount_all();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn end_to_end_exfat_and_hidden_volume_protection() {
        let dir =
            std::env::temp_dir().join(format!("zipcat_vc_exfat_hid_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let hc_path = dir.join("dual_vault.hc");
        create_veracrypt_container(
            &CreateContainerOptions {
                target_path: hc_path.clone(),
                total_size_bytes: 8 * 1024 * 1024, // 8 MiB total
                cipher: VcCipherSuite::Aes,
                kdf: VcKdf::Sha256,
                password: "outer-decoy-password".into(),
                keyfiles: Vec::new(),
                pim: Some(1),
                filesystem: VcFilesystemKind::ExFat,
                volume_label: "OUTEREXFAT".into(),
                quick_format: false,
                hidden: Some(HiddenVolumeCreateSpec {
                    size_bytes: 3 * 1024 * 1024, // 3 MiB hidden vault
                    cipher: VcCipherSuite::CamelliaKuznyechik,
                    kdf: VcKdf::Whirlpool,
                    password: "inner-plausible-deniability-secret".into(),
                    keyfiles: Vec::new(),
                    pim: Some(1),
                    filesystem: VcFilesystemKind::ExFat,
                    volume_label: "HIDDENVAULT".into(),
                }),
            },
            None,
        )
        .unwrap();

        let mgr = VcManager::new();

        // 1. Mount Hidden Volume directly using only the Hidden password!
        let hid_sum = mgr
            .mount(&VcMountOptions {
                target_path: hc_path.clone(),
                credentials: VcCredentials::with_password("inner-plausible-deniability-secret")
                    .with_pim(1),
                ..Default::default()
            })
            .unwrap();
        assert!(hid_sum.is_hidden_volume);
        assert_eq!(hid_sum.cipher, VcCipherSuite::CamelliaKuznyechik);
        assert_eq!(hid_sum.kdf, VcKdf::Whirlpool);
        assert_eq!(hid_sum.filesystem, VcFilesystemKind::ExFat);

        let hid_vol = mgr.get_volume(hid_sum.id).unwrap();
        let big_secret = vec![0xA5u8; 45_000]; // Spans > 11 x 4 KiB exFAT clusters
        hid_vol.mkdir_all("classified/2027").unwrap();
        hid_vol
            .write_bytes("classified/2027/blueprint.bin", &big_secret)
            .unwrap();
        assert_eq!(
            hid_vol
                .read_preview_bytes("classified/2027/blueprint.bin", 60_000)
                .unwrap(),
            big_secret
        );
        mgr.dismount(hid_sum.id);

        // 2. Mount Outer Volume WITH Hidden Volume Protection enabled!
        let out_sum = mgr
            .mount(&VcMountOptions {
                target_path: hc_path.clone(),
                credentials: VcCredentials::with_password("outer-decoy-password").with_pim(1),
                protect_hidden_credentials: Some(
                    VcCredentials::with_password("inner-plausible-deniability-secret").with_pim(1),
                ),
                ..Default::default()
            })
            .unwrap();
        assert!(!out_sum.is_hidden_volume);
        assert!(out_sum.hidden_volume_protected);

        let out_vol = mgr.get_volume(out_sum.id).unwrap();
        // Small decoy file in outer exFAT front clusters succeeds:
        out_vol
            .write_bytes("tax_receipt_decoy.txt", b"Nothing sensitive here.")
            .unwrap();
        // Oversized 6 MiB write into outer volume MUST be blocked by Hidden Volume Protection!
        let huge = vec![0x77u8; 6 * 1024 * 1024];
        assert!(out_vol.write_bytes("overflow.bin", &huge).is_err());
        mgr.dismount(out_sum.id);

        // 3. Re-open Hidden Volume and verify `blueprint.bin` was 100% protected!
        let hid_sum2 = mgr
            .mount(&VcMountOptions {
                target_path: hc_path,
                credentials: VcCredentials::with_password("inner-plausible-deniability-secret")
                    .with_pim(1),
                ..Default::default()
            })
            .unwrap();
        let hid_vol2 = mgr.get_volume(hid_sum2.id).unwrap();
        assert_eq!(
            hid_vol2
                .read_preview_bytes("classified/2027/blueprint.bin", 60_000)
                .unwrap(),
            big_secret
        );
        mgr.dismount_all();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_winfsp_windows_drive_letter_mount_if_installed() {
        if !zipcat_sys::is_winfsp_available() {
            return;
        }
        let Some(&letter) = zipcat_sys::available_drive_letters().first() else {
            return;
        };

        let dir =
            std::env::temp_dir().join(format!("zipcat_vc_winfsp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let hc_path = dir.join("drive_mount.hc");
        create_veracrypt_container(
            &CreateContainerOptions {
                target_path: hc_path.clone(),
                total_size_bytes: 8 * 1024 * 1024,
                cipher: VcCipherSuite::AesTwofish,
                kdf: VcKdf::Sha512,
                password: "winfsp-live-drive-test".into(),
                keyfiles: Vec::new(),
                pim: Some(1),
                filesystem: VcFilesystemKind::ExFat,
                volume_label: "ZCVAULT".into(),
                quick_format: true,
                hidden: None,
            },
            None,
        )
        .unwrap();

        let mgr = VcManager::new();
        let sum = mgr
            .mount(&VcMountOptions {
                target_path: hc_path.clone(),
                credentials: VcCredentials::with_password("winfsp-live-drive-test").with_pim(1),
                drive_letter: Some(letter),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(sum.drive_letter, Some(letter));

        // Perform real Windows kernel VFS I/O against `<letter>:\`!
        let drive_root = std::path::PathBuf::from(format!("{letter}:\\"));
        let sub_dir = drive_root.join("HousecatVault");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let live_file = sub_dir.join("mounted_via_winfsp.txt");
        let msg = b"Real Windows drive letter backed by ZipCat XTS-AES-Twofish + exFAT!";
        std::fs::write(&live_file, msg).unwrap();

        let read_back = std::fs::read(&live_file).unwrap();
        assert_eq!(read_back, msg);

        // Also verify Zero-Driver In-App view sees the exact file written through Windows Explorer/Win32!
        let vol = mgr.get_volume(sum.id).unwrap();
        let in_app_entries = vol.list_entries("HousecatVault").unwrap();
        assert_eq!(in_app_entries.len(), 1);
        assert_eq!(in_app_entries[0].name, "mounted_via_winfsp.txt");

        mgr.dismount_all();
        assert!(!drive_root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
