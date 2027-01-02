//! Per-user (`HKCU\Software\Classes`) `magnet:` URL protocol & `.torrent` association,
//! plus single-instance Named Pipe IPC (`\\.\pipe\ZipCat-SingleInstance-<User>`) so clicking
//! `magnet:?` links or `.torrent` files in any browser opens directly inside a running ZipCat window.

use std::path::Path;

use crate::DefaultHandlerResult;

/// Returns the user-scoped Named Pipe endpoint used for single-instance `magnet:` / `.torrent` handoff.
pub fn single_instance_pipe_name() -> String {
    let raw_user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_owned());
    let sanitized: String = raw_user
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(r"\\.\pipe\ZipCat-SingleInstance-{sanitized}")
}

/// Returns `true` if `arg` looks like a `magnet:` URI, `http(s)://` download URL, or `.torrent` file path.
pub fn is_download_ipc_argument(arg: &str) -> bool {
    let trimmed = arg.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("magnet:?")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.ends_with(".torrent")
}

/// Attempt to forward a `magnet:?` URI, download URL, or `.torrent` file path to an already-running
/// ZipCat GUI instance over our per-user Named Pipe.
///
/// Returns `true` if a running ZipCat window received the payload (so the caller can exit immediately).
#[cfg(windows)]
pub fn try_forward_to_running_instance(payload: &str) -> bool {
    use std::io::Write as _;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_path = single_instance_pipe_name();
    let pipe_w = crate::wide_null(&pipe_path);
    // SAFETY: `pipe_w` is a NUL-terminated UTF-16 pipe path.
    let available = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 120) != 0 };
    if !available {
        return false;
    }

    if let Ok(mut client) = std::fs::OpenOptions::new().write(true).open(&pipe_path) {
        let mut msg = payload.replace(['\r', '\n'], "");
        msg.push('\n');
        if client.write_all(msg.as_bytes()).is_ok() && client.flush().is_ok() {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
pub fn try_forward_to_running_instance(_payload: &str) -> bool {
    false
}

/// Spawn a lightweight background Named Pipe server that listens for `magnet:?` URIs, download URLs,
/// or `.torrent` paths forwarded from newly invoked `zipcat.exe` processes.
#[cfg(windows)]
pub fn spawn_ipc_listener<F>(on_payload: F)
where
    F: Fn(String) + Send + 'static,
{
    std::thread::Builder::new()
        .name("zipcat-ipc-pipe".to_owned())
        .spawn(move || {
            use windows_sys::Win32::Foundation::{
                CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
            };
            use windows_sys::Win32::Storage::FileSystem::{PIPE_ACCESS_INBOUND, ReadFile};
            use windows_sys::Win32::System::Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
            };

            let pipe_path = single_instance_pipe_name();
            let pipe_w = crate::wide_null(&pipe_path);

            // SAFETY: `pipe_w` is a NUL-terminated UTF-16 local pipe path; `PIPE_REJECT_REMOTE_CLIENTS`
            // ensures remote SMB network clients can never connect to this IPC pipe.
            let handle: HANDLE = unsafe {
                CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    4,
                    0,
                    32 * 1024,
                    150,
                    std::ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return;
            }

            let mut buf = vec![0u8; 16 * 1024];
            loop {
                // SAFETY: `handle` is a valid inbound named-pipe handle owned exclusively by this thread.
                let connected = unsafe {
                    ConnectNamedPipe(handle, std::ptr::null_mut()) != 0
                        || GetLastError() == ERROR_PIPE_CONNECTED
                };
                if !connected {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }

                let mut collected = Vec::new();
                loop {
                    let mut read_n: u32 = 0;
                    // SAFETY: `buf` is a live `16 KiB` byte slice and `read_n` receives bytes read.
                    let ok = unsafe {
                        ReadFile(
                            handle,
                            buf.as_mut_ptr().cast(),
                            buf.len() as u32,
                            &mut read_n,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read_n == 0 {
                        break;
                    }
                    collected.extend_from_slice(&buf[..read_n as usize]);
                    if collected.len() >= 64 * 1024 {
                        break;
                    }
                }

                // SAFETY: Disconnecting the completed client session so the pipe can accept the next handoff.
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                }

                if let Ok(text) = String::from_utf8(collected) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            on_payload(trimmed.to_owned());
                        }
                    }
                }
            }

            #[allow(unreachable_code)]
            // SAFETY: Closing our pipe handle if the loop ever exits.
            unsafe {
                let _ = CloseHandle(handle);
            }
        })
        .ok();
}

#[cfg(not(windows))]
pub fn spawn_ipc_listener<F>(_on_payload: F)
where
    F: Fn(String) + Send + 'static,
{
}

/// Check whether ZipCat is currently registered as the user's `magnet:` URL protocol handler.
#[cfg(windows)]
pub fn is_magnet_handler_registered() -> bool {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    if let Some(choice) = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\magnet\\UserChoice",
        Some("ProgId"),
    ) {
        return choice == "ZipCat.Magnet";
    }

    if let Some(cmd) = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Classes\\magnet\\shell\\open\\command",
        None,
    ) {
        return cmd.to_ascii_lowercase().contains("zipcat");
    }

    false
}

#[cfg(not(windows))]
pub fn is_magnet_handler_registered() -> bool {
    false
}

/// Register ZipCat per-user (`HKCU\Software\Classes`) as the handler for `magnet:` links and `.torrent` files.
#[cfg(windows)]
pub fn register_magnet_handler(exe_path: &Path) -> std::io::Result<DefaultHandlerResult> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let app_icon = format!("\"{}\",0", exe_path.display());
    let open_cmd = format!("\"{}\" \"%1\"", exe_path.display());

    // 1. Direct `HKCU\Software\Classes\magnet` URL protocol key
    let magnet_cls = "Software\\Classes\\magnet";
    crate::set_reg_sz(HKEY_CURRENT_USER, magnet_cls, None, "URL:Magnet Protocol")?;
    crate::set_reg_sz(HKEY_CURRENT_USER, magnet_cls, Some("URL Protocol"), "")?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{magnet_cls}\\DefaultIcon"),
        None,
        &app_icon,
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{magnet_cls}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;

    // 2. `ZipCat.Magnet` ProgID for Windows 10/11 Default Apps `URLAssociations`
    let magnet_prog = "Software\\Classes\\ZipCat.Magnet";
    crate::set_reg_sz(HKEY_CURRENT_USER, magnet_prog, None, "ZipCat Magnet Link")?;
    crate::set_reg_sz(HKEY_CURRENT_USER, magnet_prog, Some("URL Protocol"), "")?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{magnet_prog}\\DefaultIcon"),
        None,
        &app_icon,
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{magnet_prog}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;

    // 3. `ZipCat.Torrent` ProgID + `.torrent` association
    let torrent_prog = "Software\\Classes\\ZipCat.Torrent";
    crate::set_reg_sz(HKEY_CURRENT_USER, torrent_prog, None, "BitTorrent Metainfo File")?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{torrent_prog}\\DefaultIcon"),
        None,
        &app_icon,
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{torrent_prog}\\shell\\open\\command"),
        None,
        &open_cmd,
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Classes\\.torrent",
        None,
        "ZipCat.Torrent",
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Classes\\.torrent\\OpenWithProgids",
        Some("ZipCat.Torrent"),
        "",
    )?;

    // 4. Register under `Software\Housecat\ZipCat\Capabilities` & `RegisteredApplications`
    let cap_key = "Software\\Housecat\\ZipCat\\Capabilities";
    crate::set_reg_sz(HKEY_CURRENT_USER, cap_key, Some("ApplicationName"), "ZipCat")?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        cap_key,
        Some("ApplicationIcon"),
        &app_icon,
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{cap_key}\\URLAssociations"),
        Some("magnet"),
        "ZipCat.Magnet",
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        &format!("{cap_key}\\FileAssociations"),
        Some(".torrent"),
        "ZipCat.Torrent",
    )?;
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\RegisteredApplications",
        Some("ZipCat"),
        cap_key,
    )?;

    crate::notify_shell_assoc_changed();

    // If Windows `UserChoice` hash guard already locks `magnet` to a different browser/client,
    // open Windows Default Apps filtered to `ZipCat` for one-click confirmation.
    let foreign_choice = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\magnet\\UserChoice",
        Some("ProgId"),
    )
    .is_some_and(|prog| prog != "ZipCat.Magnet");

    if foreign_choice {
        let _ = std::process::Command::new("explorer.exe")
            .arg("ms-settings:defaultapps?registeredAppUser=ZipCat")
            .spawn();
    }

    Ok(DefaultHandlerResult {
        opened_system_default_apps: foreign_choice,
    })
}

#[cfg(not(windows))]
pub fn register_magnet_handler(_exe_path: &Path) -> std::io::Result<DefaultHandlerResult> {
    Ok(DefaultHandlerResult {
        opened_system_default_apps: false,
    })
}

/// Remove ZipCat's per-user `magnet:` and `.torrent` associations from `HKCU\Software\Classes`.
#[cfg(windows)]
pub fn unregister_magnet_handler() -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, RegCloseKey, RegDeleteTreeW, RegDeleteValueW,
        RegOpenKeyExW,
    };

    // Only delete `Software\Classes\magnet` if it currently points to ZipCat
    let owns_magnet = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Classes\\magnet\\shell\\open\\command",
        None,
    )
    .is_some_and(|cmd| cmd.to_ascii_lowercase().contains("zipcat"));

    let mut trees = vec![
        "Software\\Classes\\ZipCat.Magnet",
        "Software\\Classes\\ZipCat.Torrent",
    ];
    if owns_magnet {
        trees.push("Software\\Classes\\magnet");
    }

    for sub in trees {
        let w = crate::wide_null(sub);
        // SAFETY: `w` is a NUL-terminated UTF-16 registry subkey under `HKEY_CURRENT_USER`.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    for (key_path, val_name) in [
        (
            "Software\\Housecat\\ZipCat\\Capabilities\\URLAssociations",
            "magnet",
        ),
        (
            "Software\\Housecat\\ZipCat\\Capabilities\\FileAssociations",
            ".torrent",
        ),
    ] {
        let sub_w = crate::wide_null(key_path);
        let mut hkey = std::ptr::null_mut();
        // SAFETY: `sub_w` is NUL-terminated UTF-16; `hkey` is closed immediately below.
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) }
            == 0
        {
            let val_w = crate::wide_null(val_name);
            // SAFETY: `hkey` is valid and `val_w` is NUL-terminated UTF-16.
            unsafe {
                RegDeleteValueW(hkey, val_w.as_ptr());
                RegCloseKey(hkey);
            }
        }
    }

    crate::notify_shell_assoc_changed();
    Ok(())
}

#[cfg(not(windows))]
pub fn unregister_magnet_handler() -> std::io::Result<()> {
    Ok(())
}
