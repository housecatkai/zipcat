//! Thin, audited Windows integration layer for ZipCat:
//! - NTFS `Zone.Identifier` (Mark-of-the-Web) propagation
//! - Per-user (`HKCU\Software\Classes`) Windows Explorer Shell Extension (`zipcat_shell.dll`)
//! - One-click Default Archive Handler registration (`ZipCat.Archive`, custom zipped-folder
//!   `DefaultIcon` at `"zipcat.exe",1`, `RegisteredApplications`, and `Capabilities\FileAssociations`).

use std::path::Path;

pub mod drag_out;
pub mod magnet_ipc;
pub mod tray;
pub mod updater_os;
pub mod vpn;
pub mod winfsp_dyn;
pub use drag_out::{
    DragOutcome, OutboundDragSource, VirtualDragItem, cleanup_stale_drag_temp_dirs,
    create_ephemeral_drag_dir, is_primary_mouse_down, start_outbound_drag,
};
pub use magnet_ipc::{
    SINGLE_INSTANCE_MUTEX_NAME, SingleInstanceGuard, acquire_single_instance_lock,
    ensure_magnet_handler_synced, ensure_magnet_handler_synced_for_exe,
    forward_to_running_instance_with_retry, is_download_ipc_argument,
    is_magnet_handler_registered, register_magnet_handler, register_magnet_handler_silent,
    single_instance_pipe_name, spawn_ipc_listener, try_forward_to_running_instance,
    unregister_magnet_handler,
};
pub use tray::{
    SystemTrayController, TrayEvent, hide_window_to_tray, restore_window_from_tray,
};
pub use updater_os::{
    UpdaterInstanceLock, acquire_updater_mutex, apply_dwm_rounded_frame,
    has_active_other_foreground_app, is_current_process_elevated, launch_as_desktop_user,
    live_process_pids, open_read_locked, place_window_behind_foreground,
    request_close_process_windows, shell_launch, system_directory, verified_msi_install_dir,
    wait_or_terminate_pid,
};
pub use vpn::{
    NetworkInterfaceInfo, VpnProtectionState, VpnStatusReport, classify_is_vpn_adapter,
    detect_vpn_status, evaluate_vpn_routing, list_network_interfaces,
};
pub use winfsp_dyn::{
    MountedWinFspDrive, PartitionCandidate, VfsErr, VfsStat, VirtualDriveCallbacks,
    available_drive_letters, enumerate_candidate_partitions, is_winfsp_available,
    lock_secret_memory, mount_winfsp_drive, query_file_or_partition_len, unlock_secret_memory,
};

/// CLSID of the classic ZipCat `IContextMenu` Shell Extension (`zipcat_shell.dll`).
pub const SHELL_EXT_CLSID: &str = "{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A73}";

/// CLSID of the modern Windows 11 `IExplorerCommand` top-level `"Open with ZipCat"` button.
pub const SHELL_OPEN_CMD_CLSID: &str = "{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A74}";

/// CLSID of the modern Windows 11 `IExplorerCommand` top-level `"ZipCat ▸"` cascading submenu.
pub const SHELL_MODERN_MENU_CLSID: &str = "{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A75}";

/// All archive file extensions ZipCat can register as default handler for.
pub const SUPPORTED_EXTENSIONS: [&str; 10] = [
    ".7z", ".zip", ".tar", ".gz", ".tgz", ".zst", ".tzst", ".jar", ".apk", ".epub",
];

/// Encrypted container extensions supported by the ZipCat Encryption System.
pub const CONTAINER_EXTENSIONS: [&str; 2] = [".hc", ".tc"];

/// Result of registering ZipCat as the default archive/container/magnet handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultHandlerResult {
    /// `true` if Windows had a pre-existing `UserChoice` lock on one or more extensions (like `.zip`)
    /// and Windows Settings (`ms-settings:defaultapps?registeredAppUser=ZipCat`) was opened directly
    /// (via `ShellExecuteW`, never spawning File Explorer) so the user can confirm.
    pub opened_system_default_apps: bool,
    /// Specific extensions/protocols currently held by another app's `UserChoice` lock (empty when
    /// 100% of associations took effect immediately in one click).
    pub locked_extensions: Vec<&'static str>,
}

/// Launch the Windows Settings app (`SystemSettings.exe`) directly to **Apps → Default apps → ZipCat**
/// using `ShellExecuteW("open", "ms-settings:defaultapps?...")` so `explorer.exe` is never spawned.
#[cfg(windows)]
pub fn open_windows_default_apps_for_zipcat() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let uri = if read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\RegisteredApplications",
        Some("ZipCat"),
    )
    .is_some()
    {
        "ms-settings:defaultapps?registeredAppUser=ZipCat"
    } else if read_reg_sz(
        HKEY_LOCAL_MACHINE,
        "Software\\RegisteredApplications",
        Some("ZipCat"),
    )
    .is_some()
    {
        "ms-settings:defaultapps?registeredAppMachine=ZipCat"
    } else {
        "ms-settings:defaultapps"
    };

    let verb_w = wide_null("open");
    let uri_w = wide_null(uri);
    // SAFETY: `verb_w` and `uri_w` are NUL-terminated UTF-16 strings; `ShellExecuteW` dispatches
    // the `ms-settings:` protocol directly to `SystemSettings.exe` without opening File Explorer.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            uri_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    rc > 32
}

#[cfg(not(windows))]
pub fn open_windows_default_apps_for_zipcat() -> bool {
    false
}

/// Returns the list of ZipCat archive/container/downloader extensions or protocols currently held
/// by a foreign Windows `UserChoice` lock (e.g. `.zip` locked to `CompressedFolder`).
#[cfg(windows)]
pub fn locked_default_associations() -> Vec<&'static str> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let mut locked = Vec::new();
    for ext in SUPPORTED_EXTENSIONS {
        if let Some(prog_id) = read_reg_sz(
            HKEY_CURRENT_USER,
            &format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{ext}\\UserChoice"
            ),
            Some("ProgId"),
        ) && prog_id != "ZipCat.Archive"
        {
            locked.push(ext);
        }
    }
    for ext in CONTAINER_EXTENSIONS {
        if let Some(prog_id) = read_reg_sz(
            HKEY_CURRENT_USER,
            &format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{ext}\\UserChoice"
            ),
            Some("ProgId"),
        ) && prog_id != "ZipCat.Container"
        {
            locked.push(ext);
        }
    }
    if let Some(prog_id) = read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.torrent\\UserChoice",
        Some("ProgId"),
    ) && prog_id != "ZipCat.Torrent"
    {
        locked.push(".torrent");
    }
    if let Some(prog_id) = read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\magnet\\UserChoice",
        Some("ProgId"),
    ) && prog_id != "ZipCat.Magnet"
    {
        locked.push("magnet");
    }
    locked
}

#[cfg(not(windows))]
pub fn locked_default_associations() -> Vec<&'static str> {
    Vec::new()
}

/// Reads the NTFS `Zone.Identifier` Alternate Data Stream from `source` (if present)
/// and copies it to `target` so Windows preserves Mark-of-the-Web security metadata
/// on extracted files.
#[cfg(windows)]
pub fn propagate_zone_identifier(source: &Path, target: &Path) -> std::io::Result<bool> {
    let mut src_ads = source.as_os_str().to_os_string();
    src_ads.push(":Zone.Identifier");
    let data = match std::fs::read(&src_ads) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut dst_ads = target.as_os_str().to_os_string();
    dst_ads.push(":Zone.Identifier");
    std::fs::write(&dst_ads, data)?;
    Ok(true)
}

#[cfg(not(windows))]
pub fn propagate_zone_identifier(_source: &Path, _target: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Tag a newly downloaded network file with the NTFS `Zone.Identifier` (`ZoneId=3`, Internet)
/// Alternate Data Stream when Mark-of-the-Web preservation is enabled.
#[cfg(windows)]
pub fn write_internet_zone_identifier(target: &Path) -> std::io::Result<()> {
    let mut dst_ads = target.as_os_str().to_os_string();
    dst_ads.push(":Zone.Identifier");
    std::fs::write(&dst_ads, b"[ZoneTransfer]\r\nZoneId=3\r\n")
}

#[cfg(not(windows))]
pub fn write_internet_zone_identifier(_target: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Returns the Win32 `GetLogicalDrives()` 26-bit drive letter bitmask instantaneously
/// from kernel memory without probing sleeping floppy (`A:\`) or disconnected SMB network drives.
#[cfg(windows)]
pub fn logical_drive_bits() -> u32 {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: `GetLogicalDrives` takes no arguments and reads the process drive bitmask.
    unsafe { GetLogicalDrives() }
}

#[cfg(not(windows))]
pub fn logical_drive_bits() -> u32 {
    0
}

/// Windows OpenSSH Agent named pipe path (`\\.\pipe\openssh-ssh-agent`).
pub const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Returns `true` if the Windows OpenSSH Authentication Agent named pipe is active.
#[cfg(windows)]
pub fn is_openssh_agent_available() -> bool {
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    let pipe_w = wide_null(OPENSSH_AGENT_PIPE);
    // SAFETY: `pipe_w` is a NUL-terminated UTF-16 named-pipe path.
    unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 25) != 0 }
}

#[cfg(not(windows))]
pub fn is_openssh_agent_available() -> bool {
    std::env::var_os("SSH_AUTH_SOCK").is_some()
}

#[cfg(windows)]
const ZIPCAT_SUBCLASS_ID: usize = 0x5A43_4154; // "ZCAT"

#[cfg(windows)]
unsafe extern "system" fn zipcat_window_subclass_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    umsg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
    uidsubclass: usize,
    _dwrefdata: usize,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, MA_ACTIVATE, MNC_CLOSE, SetForegroundWindow, WM_LBUTTONDOWN,
        WM_MBUTTONDOWN, WM_MENUCHAR, WM_MOUSEACTIVATE, WM_NCDESTROY, WM_NCLBUTTONDOWN,
        WM_RBUTTONDOWN, WM_XBUTTONDOWN,
    };

    match umsg {
        // Custom-chrome Win32 windows without a native menu bar otherwise fall through
        // `DefWindowProcW` returning `MNC_IGNORE (0)`, causing Windows to play `MessageBeep`
        // (the system chime) on typed characters whenever `Alt` or menu state was active.
        WM_MENUCHAR => (MNC_CLOSE as isize) << 16,
        WM_MOUSEACTIVATE => MA_ACTIVATE as isize,
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN | WM_NCLBUTTONDOWN => {
            // Ensure clicking anywhere inside our borderless window immediately activates
            // and restores Win32 keyboard focus (`WM_SETFOCUS`) on the very first click.
            // SAFETY: `hwnd` is the live window handle delivered to its own subclass procedure.
            unsafe {
                if GetForegroundWindow() != hwnd {
                    let _ = SetForegroundWindow(hwnd);
                }
                if GetFocus() != hwnd {
                    let _ = SetFocus(hwnd);
                }
                DefSubclassProc(hwnd, umsg, wparam, lparam)
            }
        }
        WM_NCDESTROY => {
            // SAFETY: Removing our own subclass during `WM_NCDESTROY` before chaining to `DefSubclassProc`.
            unsafe {
                let _ = RemoveWindowSubclass(hwnd, Some(zipcat_window_subclass_proc), uidsubclass);
                DefSubclassProc(hwnd, umsg, wparam, lparam)
            }
        }
        _ => {
            // SAFETY: Forwarding unhandled messages to the previous `winit` window procedure.
            unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
        }
    }
}

/// Install a lightweight Win32 window subclass on ZipCat's top-level `HWND` that:
/// 1. Silences `WM_MENUCHAR` (`MNC_CLOSE`) so Windows never plays the system chime on text input.
/// 2. Guarantees click-to-activate (`WM_MOUSEACTIVATE`) and immediate Win32 keyboard focus
///    (`SetForegroundWindow` + `SetFocus`) when clicking anywhere on the borderless window.
#[cfg(windows)]
pub fn install_window_subclass(raw_hwnd: isize) {
    use windows_sys::Win32::UI::Shell::SetWindowSubclass;
    if raw_hwnd == 0 {
        return;
    }
    let hwnd = raw_hwnd as windows_sys::Win32::Foundation::HWND;
    // SAFETY: `hwnd` is a valid top-level window handle created on the current UI thread by `eframe`/`winit`.
    unsafe {
        let _ = SetWindowSubclass(hwnd, Some(zipcat_window_subclass_proc), ZIPCAT_SUBCLASS_ID, 0);
    }
}

#[cfg(not(windows))]
pub fn install_window_subclass(_raw_hwnd: isize) {}

/// Encrypt (`seal`) secret bytes using Windows DPAPI (`CryptProtectData`) bound to the
/// current signed-in Windows user account (`CRYPTPROTECT_UI_FORBIDDEN`) plus optional `entropy`.
#[cfg(windows)]
pub fn dpapi_seal(plaintext: &[u8], entropy: &[u8]) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let mut in_copy = zeroize::Zeroizing::new(plaintext.to_vec());
    let mut ent_copy = zeroize::Zeroizing::new(entropy.to_vec());

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_copy.len() as u32,
        pbData: if in_copy.is_empty() {
            std::ptr::null_mut()
        } else {
            in_copy.as_mut_ptr()
        },
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_copy.len() as u32,
        pbData: if ent_copy.is_empty() {
            std::ptr::null_mut()
        } else {
            ent_copy.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let desc_w = wide_null("ZipCat Credential Vault Key");

    // SAFETY: Input blobs reference valid live buffers for the duration of the call;
    // `out_blob.pbData` is allocated by Windows and freed below via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc_w.as_ptr(),
            if entropy.is_empty() {
                std::ptr::null()
            } else {
                &ent_blob
            },
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `out_blob.pbData` points to `out_blob.cbData` initialized bytes from `CryptProtectData`.
    let sealed =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec() };
    // SAFETY: `out_blob.pbData` was allocated by `CryptProtectData` with `LocalAlloc`.
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    Ok(sealed)
}

#[cfg(not(windows))]
pub fn dpapi_seal(_plaintext: &[u8], _entropy: &[u8]) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows DPAPI is only available on Windows",
    ))
}

/// Decrypt (`unseal`) secret bytes protected by [`dpapi_seal`], returning a zeroizing buffer.
#[cfg(windows)]
pub fn dpapi_unseal(
    ciphertext: &[u8],
    entropy: &[u8],
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let mut in_copy = ciphertext.to_vec();
    let mut ent_copy = zeroize::Zeroizing::new(entropy.to_vec());

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_copy.len() as u32,
        pbData: if in_copy.is_empty() {
            std::ptr::null_mut()
        } else {
            in_copy.as_mut_ptr()
        },
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_copy.len() as u32,
        pbData: if ent_copy.is_empty() {
            std::ptr::null_mut()
        } else {
            ent_copy.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: `in_blob` and `ent_blob` point to valid mutable slices; `out_blob.pbData` is
    // zeroized and freed via `LocalFree` immediately after copying.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            if entropy.is_empty() {
                std::ptr::null()
            } else {
                &ent_blob
            },
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `out_blob.pbData` holds `out_blob.cbData` plaintext bytes allocated by Windows.
    let plain = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let vec = ZeroizingVec::from_slice_and_wipe(slice);
        LocalFree(out_blob.pbData.cast());
        vec
    };
    Ok(plain)
}

#[cfg(windows)]
struct ZeroizingVec;

#[cfg(windows)]
impl ZeroizingVec {
    fn from_slice_and_wipe(slice: &mut [u8]) -> zeroize::Zeroizing<Vec<u8>> {
        use zeroize::Zeroize;
        let out = zeroize::Zeroizing::new(slice.to_vec());
        slice.zeroize();
        out
    }
}

#[cfg(not(windows))]
pub fn dpapi_unseal(
    _ciphertext: &[u8],
    _entropy: &[u8],
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows DPAPI is only available on Windows",
    ))
}

/// Load all DER-encoded X.509 Root CA certificates from the Windows System `"ROOT"` Trust Store
/// so HTTPS connections trust enterprise, local-CA, and OS-installed root certificates in addition
/// to bundled Mozilla `webpki-roots`.
#[cfg(windows)]
pub fn load_windows_root_ca_ders() -> Vec<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
        X509_ASN_ENCODING,
    };

    let store_name = wide_null("ROOT");
    // SAFETY: `store_name` is a NUL-terminated UTF-16 string (`"ROOT\0"`), and `0` selects the default provider.
    let store = unsafe { CertOpenSystemStoreW(0, store_name.as_ptr()) };
    if store.is_null() {
        return Vec::new();
    }

    let mut certs = Vec::new();
    let mut ctx: *const CERT_CONTEXT = std::ptr::null();
    loop {
        // SAFETY: `store` is a valid `HCERTSTORE`; `CertEnumCertificatesInStore` frees the previous `ctx`
        // and returns either a valid `CERT_CONTEXT` pointer or null when enumeration completes.
        ctx = unsafe { CertEnumCertificatesInStore(store, ctx) };
        if ctx.is_null() {
            break;
        }
        // SAFETY: `ctx` was just returned non-null by `CertEnumCertificatesInStore`.
        let cert_ref = unsafe { &*ctx };
        if (cert_ref.dwCertEncodingType & X509_ASN_ENCODING) != 0
            && !cert_ref.pbCertEncoded.is_null()
            && cert_ref.cbCertEncoded > 0
        {
            // SAFETY: `pbCertEncoded` points to `cbCertEncoded` valid DER-encoded bytes for the lifetime of `ctx`.
            let der = unsafe {
                std::slice::from_raw_parts(cert_ref.pbCertEncoded, cert_ref.cbCertEncoded as usize)
            };
            certs.push(der.to_vec());
        }
    }

    // SAFETY: `store` was opened by `CertOpenSystemStoreW` and all enumerated contexts were released by the final loop iteration.
    unsafe {
        CertCloseStore(store, 0);
    }
    certs
}

#[cfg(not(windows))]
pub fn load_windows_root_ca_ders() -> Vec<Vec<u8>> {
    Vec::new()
}

/// Check whether the ZipCat Explorer context-menu handler is registered (in HKCU or HKLM)
/// and not explicitly disabled by the user in Settings.
#[cfg(windows)]
pub fn is_shell_extension_registered() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    if read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("ExplorerMenuDisabled"),
    )
    .as_deref()
        == Some("1")
    {
        return false;
    }

    let subkey = "Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat";
    key_exists(HKEY_CURRENT_USER, subkey) || key_exists(HKEY_LOCAL_MACHINE, subkey)
}

#[cfg(not(windows))]
pub fn is_shell_extension_registered() -> bool {
    false
}

/// Check whether ZipCat is already registered as the user's default archive handler for primary formats (`.7z` & `.zip`).
#[cfg(windows)]
pub fn is_default_archive_handler() -> bool {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let registered = read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\RegisteredApplications",
        Some("ZipCat"),
    )
    .is_some();
    if !registered {
        return false;
    }

    for primary_ext in [".7z", ".zip"] {
        if let Some(choice) = read_reg_sz(
            HKEY_CURRENT_USER,
            &format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{primary_ext}\\UserChoice"
            ),
            Some("ProgId"),
        ) {
            if choice != "ZipCat.Archive" {
                return false;
            }
        } else if read_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{primary_ext}"),
            None,
        )
        .as_deref()
            != Some("ZipCat.Archive")
        {
            return false;
        }
    }
    true
}

#[cfg(not(windows))]
pub fn is_default_archive_handler() -> bool {
    true
}

/// One-click registration of ZipCat as the default handler for all supported archive formats,
/// encrypted containers (`.hc`, `.tc`), `.torrent` files, and `magnet:` links, assigning the
/// custom **Zipped Folder** filetype icon (`"zipcat.exe",1`) and opening Windows Settings
/// (`SystemSettings.exe`, never File Explorer) directly to ZipCat's Default Apps page if any
/// format is currently locked by Windows `UserChoice`.
#[cfg(windows)]
pub fn set_default_archive_handler(exe_path: &Path) -> std::io::Result<DefaultHandlerResult> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    register_prog_id_and_capabilities(exe_path)?;
    let _ = register_magnet_handler_silent(exe_path);

    for ext in SUPPORTED_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}"),
            None,
            "ZipCat.Archive",
        )?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}\\OpenWithProgids"),
            Some("ZipCat.Archive"),
            "",
        )?;
        let _ = set_reg_sz(
            HKEY_CURRENT_USER,
            &format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{ext}\\OpenWithProgids"
            ),
            Some("ZipCat.Archive"),
            "",
        );
    }

    for ext in CONTAINER_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}"),
            None,
            "ZipCat.Container",
        )?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}\\OpenWithProgids"),
            Some("ZipCat.Container"),
            "",
        )?;
        let _ = set_reg_sz(
            HKEY_CURRENT_USER,
            &format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{ext}\\OpenWithProgids"
            ),
            Some("ZipCat.Container"),
            "",
        );
    }

    notify_shell_assoc_changed();

    let locked = locked_default_associations();
    let opened = if !locked.is_empty() {
        open_windows_default_apps_for_zipcat()
    } else {
        false
    };

    Ok(DefaultHandlerResult {
        opened_system_default_apps: opened,
        locked_extensions: locked,
    })
}

#[cfg(not(windows))]
pub fn set_default_archive_handler(_exe_path: &Path) -> std::io::Result<DefaultHandlerResult> {
    Ok(DefaultHandlerResult {
        opened_system_default_apps: false,
        locked_extensions: Vec::new(),
    })
}

#[cfg(windows)]
fn register_prog_id_and_capabilities(exe_path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    // Prefer `"zipcat.exe",1` (embedded custom Zipped Folder archive icon), and `"zipcat.exe",0` for app icon.
    let archive_icon_spec = format!("\"{}\",1", exe_path.display());
    let app_icon_spec = format!("\"{}\",0", exe_path.display());
    let open_cmd = format!("\"{}\" \"%1\"", exe_path.display());

    // 1. ProgID `ZipCat.Archive` with custom Zipped Folder `DefaultIcon`
    let prog_id = "Software\\Classes\\ZipCat.Archive";
    set_reg_sz(HKEY_CURRENT_USER, prog_id, None, "ZipCat Archive")?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        prog_id,
        Some("FriendlyTypeName"),
        "ZipCat Archive",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\DefaultIcon"),
        None,
        &archive_icon_spec,
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\shell\\open"),
        None,
        "Open with ZipCat",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\shell\\open"),
        Some("Icon"),
        &app_icon_spec,
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;

    // 1b. ProgID `ZipCat.Container` for `.hc` / `.tc` encrypted containers
    let container_prog = "Software\\Classes\\ZipCat.Container";
    set_reg_sz(
        HKEY_CURRENT_USER,
        container_prog,
        None,
        "ZipCat Encrypted Container",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        container_prog,
        Some("FriendlyTypeName"),
        "ZipCat Encrypted Container",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{container_prog}\\DefaultIcon"),
        None,
        &archive_icon_spec,
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{container_prog}\\shell\\open"),
        None,
        "Open with ZipCat",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{container_prog}\\shell\\open"),
        Some("Icon"),
        &app_icon_spec,
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{container_prog}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;

    // 2. `Applications\zipcat.exe` registration
    let app_key = "Software\\Classes\\Applications\\zipcat.exe";
    set_reg_sz(
        HKEY_CURRENT_USER,
        app_key,
        Some("FriendlyAppName"),
        "ZipCat",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{app_key}\\DefaultIcon"),
        None,
        &archive_icon_spec,
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{app_key}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;
    for ext in SUPPORTED_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{app_key}\\SupportedTypes"),
            Some(ext),
            "",
        )?;
    }
    for ext in CONTAINER_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{app_key}\\SupportedTypes"),
            Some(ext),
            "",
        )?;
    }
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{app_key}\\SupportedTypes"),
        Some(".torrent"),
        "",
    )?;

    // 3. Windows Default Apps `Capabilities` & `RegisteredApplications`
    let cap_key = "Software\\Housecat\\ZipCat\\Capabilities";
    set_reg_sz(
        HKEY_CURRENT_USER,
        cap_key,
        Some("ApplicationName"),
        "ZipCat",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        cap_key,
        Some("ApplicationDescription"),
        "Fast, multi-threaded Rust archive, encrypted container, and torrent/web download manager.",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        cap_key,
        Some("ApplicationIcon"),
        &app_icon_spec,
    )?;
    for ext in SUPPORTED_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{cap_key}\\FileAssociations"),
            Some(ext),
            "ZipCat.Archive",
        )?;
    }
    for ext in CONTAINER_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{cap_key}\\FileAssociations"),
            Some(ext),
            "ZipCat.Container",
        )?;
    }
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{cap_key}\\FileAssociations"),
        Some(".torrent"),
        "ZipCat.Torrent",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{cap_key}\\URLAssociations"),
        Some("magnet"),
        "ZipCat.Magnet",
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\RegisteredApplications",
        Some("ZipCat"),
        cap_key,
    )?;

    Ok(())
}

/// Register `zipcat_shell.dll` (both classic `IContextMenu` and modern Windows 11 `IExplorerCommand`
/// + top-level `"Open with ZipCat"` verbs + Sparse MSIX package when present) under `HKCU`.
#[cfg(windows)]
pub fn register_shell_extension(dll_path: &Path, exe_path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    if !dll_path.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("zipcat_shell.dll not found at {}", dll_path.display()),
        ));
    }

    let _ = set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("ExplorerMenuDisabled"),
        "0",
    );

    for (clsid, title) in [
        (SHELL_EXT_CLSID, "ZipCat Shell Extension"),
        (SHELL_OPEN_CMD_CLSID, "Open with ZipCat Command"),
        (SHELL_MODERN_MENU_CLSID, "ZipCat Modern Explorer Menu"),
    ] {
        let clsid_key = format!("Software\\Classes\\CLSID\\{clsid}");
        set_reg_sz(HKEY_CURRENT_USER, &clsid_key, None, title)?;

        let inproc_key = format!("{clsid_key}\\InprocServer32");
        set_reg_sz(
            HKEY_CURRENT_USER,
            &inproc_key,
            None,
            &dll_path.display().to_string(),
        )?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            &inproc_key,
            Some("ThreadingModel"),
            "Apartment",
        )?;

        set_reg_sz(
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved",
            Some(clsid),
            title,
        )?;
    }

    for handler_root in [
        "Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat",
        "Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\ZipCat",
        "Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\ZipCat",
    ] {
        set_reg_sz(HKEY_CURRENT_USER, handler_root, None, SHELL_EXT_CLSID)?;
    }

    // Top-level "Open with ZipCat" verbs on files, folders, and folder backgrounds
    let app_icon_spec = format!("\"{}\",0", exe_path.display());
    let open_item_cmd = format!("\"{}\" \"%1\"", exe_path.display());
    let open_bg_cmd = format!("\"{}\" \"%V\"", exe_path.display());

    for (verb_key, cmd_str) in [
        ("Software\\Classes\\*\\shell\\OpenWithZipCat", &open_item_cmd),
        (
            "Software\\Classes\\Directory\\shell\\OpenWithZipCat",
            &open_item_cmd,
        ),
        (
            "Software\\Classes\\Directory\\Background\\shell\\OpenWithZipCat",
            &open_bg_cmd,
        ),
    ] {
        set_reg_sz(HKEY_CURRENT_USER, verb_key, None, "Open with ZipCat")?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            verb_key,
            Some("MUIVerb"),
            "Open with ZipCat",
        )?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            verb_key,
            Some("Icon"),
            &app_icon_spec,
        )?;
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{verb_key}\\command"),
            None,
            cmd_str,
        )?;
    }

    register_prog_id_and_capabilities(exe_path)?;
    for ext in SUPPORTED_EXTENSIONS {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}\\OpenWithProgids"),
            Some("ZipCat.Archive"),
            "",
        )?;
    }

    // Register Windows 11 Sparse MSIX package (`ZipCatSparse.msix`) in the background if bundled
    spawn_sparse_msix_registration(exe_path, None);

    notify_shell_assoc_changed();
    Ok(())
}

#[cfg(not(windows))]
pub fn register_shell_extension(_dll_path: &Path, _exe_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Remove per-user `HKCU\Software\Classes` ZipCat shell extension keys and unregister
/// the Windows 11 `Housecat.ZipCat` Sparse MSIX context-menu package for the current user.
#[cfg(windows)]
pub fn unregister_shell_extension() -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};

    let _ = set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("ExplorerMenuDisabled"),
        "1",
    );
    let _ = set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("SparseMenuVersion"),
        "",
    );

    for key in [
        format!("Software\\Classes\\CLSID\\{SHELL_EXT_CLSID}"),
        format!("Software\\Classes\\CLSID\\{SHELL_OPEN_CMD_CLSID}"),
        format!("Software\\Classes\\CLSID\\{SHELL_MODERN_MENU_CLSID}"),
        "Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\*\\shell\\OpenWithZipCat".to_owned(),
        "Software\\Classes\\Directory\\shell\\OpenWithZipCat".to_owned(),
        "Software\\Classes\\Directory\\Background\\shell\\OpenWithZipCat".to_owned(),
    ] {
        let w = wide_null(&key);
        // SAFETY: `w` is a NUL-terminated UTF-16 registry path under `HKEY_CURRENT_USER`.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    spawn_sparse_msix_unregistration();

    notify_shell_assoc_changed();
    Ok(())
}

#[cfg(not(windows))]
pub fn unregister_shell_extension() -> std::io::Result<()> {
    Ok(())
}

/// Ensure the bundled Windows 11 Sparse MSIX package (`ZipCatSparse.msix`) is registered for the
/// current signed-in Windows user once per version when Explorer integration is enabled.
/// Runs silently on a detached background thread (`CREATE_NO_WINDOW`) with zero startup latency.
#[cfg(windows)]
pub fn ensure_win11_sparse_package_synced(expected_version: &str) {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    if !is_shell_extension_registered() {
        return;
    }
    let Ok(exe_path) = std::env::current_exe() else {
        return;
    };
    let Some(install_dir) = exe_path.parent() else {
        return;
    };
    if !install_dir.join("ZipCatSparse.msix").is_file() {
        return;
    }

    let stamp = format!("{}@{}", expected_version.trim(), install_dir.display());
    let already = read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("SparseMenuVersion"),
    );
    if already.as_deref() == Some(stamp.as_str()) {
        return;
    }

    spawn_sparse_msix_registration(&exe_path, Some(stamp));
}

#[cfg(not(windows))]
pub fn ensure_win11_sparse_package_synced(_expected_version: &str) {}

#[cfg(windows)]
fn spawn_sparse_msix_registration(exe_path: &Path, version_stamp: Option<String>) {
    let Some(install_dir) = exe_path.parent().map(Path::to_path_buf) else {
        return;
    };
    let msix_path = install_dir.join("ZipCatSparse.msix");
    if !msix_path.is_file() {
        return;
    }

    let _ = std::thread::Builder::new()
        .name("zipcat-win11-sparse-reg".into())
        .spawn(move || {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

            let dir_escaped = install_dir.display().to_string().replace('\'', "''");
            let msix_escaped = msix_path.display().to_string().replace('\'', "''");
            let ps_cmd = format!(
                "$ErrorActionPreference = 'Stop'; Add-AppxPackage -Path '{msix_escaped}' -ExternalLocation '{dir_escaped}'"
            );
            let status = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_cmd,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            if status.is_ok_and(|s| s.success()) {
                if let Some(stamp) = version_stamp {
                    let _ = set_reg_sz(
                        HKEY_CURRENT_USER,
                        "Software\\Housecat\\ZipCat",
                        Some("SparseMenuVersion"),
                        &stamp,
                    );
                }
                notify_shell_assoc_changed();
            }
        });
}

#[cfg(windows)]
fn spawn_sparse_msix_unregistration() {
    let _ = std::thread::Builder::new()
        .name("zipcat-win11-sparse-unreg".into())
        .spawn(move || {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

            let ps_cmd = "$ErrorActionPreference = 'SilentlyContinue'; Get-AppxPackage -Name 'Housecat.ZipCat' | Remove-AppxPackage";
            let _ = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_cmd,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            notify_shell_assoc_changed();
        });
}

#[cfg(windows)]
pub(crate) fn wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn key_exists(root: windows_sys::Win32::System::Registry::HKEY, subkey: &str) -> bool {
    use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey, RegOpenKeyExW};
    let sub_w = wide_null(subkey);
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16; `hkey` is closed immediately on success.
    let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == 0 {
        // SAFETY: `hkey` was opened by `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

#[cfg(windows)]
pub(crate) fn query_reg_sz_any(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: &str,
) -> Option<String> {
    read_reg_sz(root, subkey, Some(value_name))
}

#[cfg(windows)]
pub(crate) fn read_reg_sz(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: Option<&str>,
) -> Option<String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Registry::{
        KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };

    let sub_w = wide_null(subkey);
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16.
    if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }

    let name_w = value_name.map(wide_null);
    let mut kind = 0u32;
    let mut byte_len = 0u32;
    // SAFETY: Querying value size with null data pointer.
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            std::ptr::null(),
            &mut kind,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if q1 != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) || byte_len < 2 {
        // SAFETY: Closing valid `hkey`.
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    // SAFETY: `buf` has space for `byte_len` bytes.
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            std::ptr::null(),
            &mut kind,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        )
    };
    // SAFETY: Closing valid `hkey`.
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(std::ffi::OsString::from_wide(&buf[..end]).to_string_lossy().into_owned())
}

#[cfg(windows)]
pub(crate) fn set_reg_sz(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: Option<&str>,
    data: &str,
) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        REG_SZ, RegCloseKey, RegCreateKeyW, RegSetValueExW,
    };

    let sub_w = wide_null(subkey);
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `hkey` receives the opened/created handle.
    let rc = unsafe { RegCreateKeyW(root, sub_w.as_ptr(), &mut hkey) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }

    let name_w = value_name.map(wide_null);
    let data_w = wide_null(data);
    let byte_len = (data_w.len() * 2) as u32;
    // SAFETY: `hkey` is valid, `name_w` (if Some) and `data_w` are NUL-terminated UTF-16 buffers.
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            0,
            REG_SZ,
            data_w.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    // SAFETY: `hkey` was opened above and is not used after closing.
    unsafe {
        RegCloseKey(hkey);
    }

    if set_rc != 0 {
        return Err(std::io::Error::from_raw_os_error(set_rc as i32));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn notify_shell_assoc_changed() {
    use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
    // SAFETY: Passing null item pointers with `SHCNF_IDLIST` is the documented Win32 call for `SHCNE_ASSOCCHANGED`.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_entropy_check() {
        let secret = b"zipcat-vault-master-key-32-bytes!";
        let entropy = b"ZipCat::Vault::v1";
        let sealed = dpapi_seal(secret, entropy).expect("dpapi_seal should succeed");
        assert_ne!(sealed.as_slice(), secret);

        let unsealed = dpapi_unseal(&sealed, entropy).expect("dpapi_unseal should succeed");
        assert_eq!(unsealed.as_slice(), secret);

        // Wrong entropy must fail decryption
        assert!(dpapi_unseal(&sealed, b"wrong-entropy").is_err());
    }

    #[test]
    fn windows_root_ca_store_loads_certificates() {
        let certs = load_windows_root_ca_ders();
        assert!(
            !certs.is_empty(),
            "Windows ROOT store should contain trusted CAs"
        );
    }
}
