//! Thin, audited Windows integration layer for ZipCat:
//! - NTFS `Zone.Identifier` (Mark-of-the-Web) propagation
//! - Per-user (`HKCU\Software\Classes`) Windows Explorer Shell Extension (`zipcat_shell.dll`)
//!   and archive `OpenWithProgids` registration/unregistration.

use std::path::Path;

/// CLSID of the ZipCat `IContextMenu` Shell Extension (`zipcat_shell.dll`).
pub const SHELL_EXT_CLSID: &str = "{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A73}";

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

/// Check whether the ZipCat Explorer context-menu handler is registered (in HKCU or HKLM).
#[cfg(windows)]
pub fn is_shell_extension_registered() -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };

    let subkey = wide_null("Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat");
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut hkey = std::ptr::null_mut();
        // SAFETY: `subkey` is NUL-terminated UTF-16 and `hkey` is closed immediately on success.
        let status = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status == 0 {
            // SAFETY: `hkey` was just opened by `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(hkey);
            }
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
pub fn is_shell_extension_registered() -> bool {
    false
}

/// Register `zipcat_shell.dll` and `ZipCat.Archive` under `HKCU\Software\Classes`
/// (requires no UAC elevation and takes effect immediately in Windows Explorer).
#[cfg(windows)]
pub fn register_shell_extension(dll_path: &Path, exe_path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    if !dll_path.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("zipcat_shell.dll not found at {}", dll_path.display()),
        ));
    }

    let clsid_key = format!("Software\\Classes\\CLSID\\{SHELL_EXT_CLSID}");
    set_reg_sz(HKEY_CURRENT_USER, &clsid_key, None, "ZipCat Shell Extension")?;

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

    for handler_root in [
        "Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat",
        "Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\ZipCat",
        "Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\ZipCat",
    ] {
        set_reg_sz(HKEY_CURRENT_USER, handler_root, None, SHELL_EXT_CLSID)?;
    }

    set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved",
        Some(SHELL_EXT_CLSID),
        "ZipCat Shell Extension",
    )?;

    // Register ProgID for "Open with -> ZipCat"
    let prog_id = "Software\\Classes\\ZipCat.Archive";
    set_reg_sz(HKEY_CURRENT_USER, prog_id, None, "ZipCat Archive")?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\DefaultIcon"),
        None,
        &format!("\"{}\",0", exe_path.display()),
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{prog_id}\\shell\\open\\command"),
        None,
        &format!("\"{}\" \"%1\"", exe_path.display()),
    )?;

    for ext in [".7z", ".zip", ".tar", ".gz", ".tgz", ".zst", ".tzst"] {
        set_reg_sz(
            HKEY_CURRENT_USER,
            &format!("Software\\Classes\\{ext}\\OpenWithProgids"),
            Some("ZipCat.Archive"),
            "",
        )?;
    }

    notify_shell_assoc_changed();
    Ok(())
}

#[cfg(not(windows))]
pub fn register_shell_extension(_dll_path: &Path, _exe_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Remove per-user `HKCU\Software\Classes` ZipCat shell extension keys.
#[cfg(windows)]
pub fn unregister_shell_extension() -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};

    for key in [
        format!("Software\\Classes\\CLSID\\{SHELL_EXT_CLSID}"),
        "Software\\Classes\\*\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\ZipCat".to_owned(),
        "Software\\Classes\\ZipCat.Archive".to_owned(),
    ] {
        let w = wide_null(&key);
        // SAFETY: `w` is a NUL-terminated UTF-16 registry path under `HKEY_CURRENT_USER`.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    notify_shell_assoc_changed();
    Ok(())
}

#[cfg(not(windows))]
pub fn unregister_shell_extension() -> std::io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn set_reg_sz(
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
fn notify_shell_assoc_changed() {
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
