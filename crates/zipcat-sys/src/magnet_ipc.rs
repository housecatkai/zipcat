//! Per-user (`HKCU\Software\Classes`) `magnet:` URL protocol & `.torrent` association,
//! plus single-instance Named Pipe IPC (`\\.\pipe\ZipCat-SingleInstance-<User>`) so clicking
//! `magnet:?` links or `.torrent` files in any browser opens directly inside a running ZipCat window.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::DefaultHandlerResult;

/// Session-local Win32 mutex name guaranteeing at most one ZipCat GUI + System Tray instance per desktop user.
pub const SINGLE_INSTANCE_MUTEX_NAME: &str = r"Local\HousecatZipCatSingleInstance_v1";

/// RAII guard holding the per-session single-instance mutex for the running ZipCat GUI process.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    raw_handle: isize,
}

impl SingleInstanceGuard {
    /// Explicitly release the single-instance mutex (e.g. right before exiting for an update).
    pub fn release(&mut self) {
        #[cfg(windows)]
        if self.raw_handle != 0 {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            use windows_sys::Win32::System::Threading::ReleaseMutex;
            let h = self.raw_handle as HANDLE;
            self.raw_handle = 0;
            // SAFETY: `h` is a valid mutex handle owned by this process.
            unsafe {
                let _ = ReleaseMutex(h);
                let _ = CloseHandle(h);
            }
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Attempt to acquire the session-local single-instance mutex.
///
/// Returns `Some(SingleInstanceGuard)` if this process is the primary ZipCat instance, or `None`
/// if another live `zipcat.exe` instance (windowed or in the System Tray) already owns the lock.
#[cfg(windows)]
pub fn acquire_single_instance_lock() -> Option<SingleInstanceGuard> {
    acquire_named_single_instance_lock(SINGLE_INSTANCE_MUTEX_NAME)
}

#[cfg(windows)]
fn acquire_named_single_instance_lock(mutex_name: &str) -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};

    let name_w = crate::wide_null(mutex_name);
    // SAFETY: `name_w` is a NUL-terminated UTF-16 local mutex name.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name_w.as_ptr()) };
    if handle.is_null() {
        // Fail-open if the OS refused mutex creation so the app can still start.
        return Some(SingleInstanceGuard { raw_handle: 0 });
    }

    // SAFETY: `0` timeout polls mutex ownership non-blockingly and reclaims abandoned mutexes if a prior process crashed.
    let wait_rc = unsafe { WaitForSingleObject(handle, 0) };
    if wait_rc == WAIT_OBJECT_0 || wait_rc == WAIT_ABANDONED {
        Some(SingleInstanceGuard {
            raw_handle: handle as isize,
        })
    } else {
        // SAFETY: Another running `zipcat.exe` holds the mutex; close our handle without releasing ownership.
        unsafe {
            let _ = CloseHandle(handle);
        }
        None
    }
}

#[cfg(not(windows))]
pub fn acquire_single_instance_lock() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard {})
}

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

/// Attempt to forward a payload (`__SHOW__`, `__OPEN_PATH__:...`, `__SHELL_ACTION__:...`,
/// `magnet:?` URI, download URL, or `.torrent` file path) to an already-running ZipCat GUI
/// instance over our per-user Named Pipe.
///
/// Returns `true` if a running ZipCat window received the payload (so the caller can exit immediately).
#[cfg(windows)]
pub fn try_forward_to_running_instance(payload: &str) -> bool {
    use std::io::Write as _;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    const ASFW_ANY: u32 = u32::MAX;
    // Grant foreground activation permission from this newly invoked process (Start Menu / Explorer)
    // to the existing background/tray ZipCat process so `SetForegroundWindow` succeeds cleanly.
    // SAFETY: `AllowSetForegroundWindow(ASFW_ANY)` is a standard zero-pointer Win32 call.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }

    let pipe_path = single_instance_pipe_name();
    let pipe_w = crate::wide_null(&pipe_path);
    // SAFETY: `pipe_w` is a NUL-terminated UTF-16 pipe path.
    let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 200) };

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

/// Forward `payload` to the active ZipCat instance, retrying up to `timeout` in case the primary
/// instance just acquired the single-instance mutex and is still initializing its IPC pipe.
pub fn forward_to_running_instance_with_retry(payload: &str, timeout: Duration) -> bool {
    if try_forward_to_running_instance(payload) {
        return true;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(35));
        if try_forward_to_running_instance(payload) {
            return true;
        }
    }
    false
}

/// Spawn a lightweight background Named Pipe server that listens for single-instance handoffs
/// (`__SHOW__`, `__OPEN_PATH__:...`, `__SHELL_ACTION__:...`, `magnet:?`, URLs, `.torrent` files,
/// and `__QUIT_FOR_UPDATE__`) with zero listener gap between consecutive connections.
#[cfg(windows)]
pub fn spawn_ipc_listener<F>(on_payload: F)
where
    F: Fn(String) + Send + Sync + 'static,
{
    use std::sync::Arc;
    let on_payload = Arc::new(on_payload);

    std::thread::Builder::new()
        .name("zipcat-ipc-pipe".to_owned())
        .spawn(move || {
            use windows_sys::Win32::Foundation::{
                CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
            };
            use windows_sys::Win32::Storage::FileSystem::{PIPE_ACCESS_INBOUND, ReadFile};
            use windows_sys::Win32::System::Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
            };

            let pipe_path = single_instance_pipe_name();
            let pipe_w = crate::wide_null(&pipe_path);

            let create_pipe_instance = || -> Option<HANDLE> {
                // SAFETY: `pipe_w` is a NUL-terminated UTF-16 local pipe path; `PIPE_REJECT_REMOTE_CLIENTS`
                // blocks remote SMB clients and `PIPE_UNLIMITED_INSTANCES` prevents transient busy gaps.
                let h: HANDLE = unsafe {
                    CreateNamedPipeW(
                        pipe_w.as_ptr(),
                        PIPE_ACCESS_INBOUND,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                        PIPE_UNLIMITED_INSTANCES,
                        0,
                        64 * 1024,
                        150,
                        std::ptr::null(),
                    )
                };
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    None
                } else {
                    Some(h)
                }
            };

            let mut next_handle = create_pipe_instance();
            loop {
                let Some(handle) = next_handle.take().or_else(create_pipe_instance) else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };

                // SAFETY: `handle` is a valid inbound named-pipe handle waiting for a local client.
                let connected = unsafe {
                    ConnectNamedPipe(handle, std::ptr::null_mut()) != 0
                        || GetLastError() == ERROR_PIPE_CONNECTED
                };

                // Immediately pre-create the next listening pipe instance BEFORE reading/dispatching
                // so back-to-back Explorer context-menu or Start Menu invocations never miss the pipe.
                next_handle = create_pipe_instance();

                if !connected {
                    // SAFETY: Closing failed pipe instance before continuing with `next_handle`.
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    std::thread::sleep(Duration::from_millis(40));
                    continue;
                }

                let cb = Arc::clone(&on_payload);
                let handle_raw = handle as isize;
                let _ = std::thread::Builder::new()
                    .name("zipcat-ipc-conn".to_owned())
                    .spawn(move || {
                        let conn_h = handle_raw as HANDLE;
                        let mut buf = vec![0u8; 16 * 1024];
                        let mut collected = Vec::new();
                        loop {
                            let mut read_n: u32 = 0;
                            // SAFETY: `buf` is a live `16 KiB` slice and `conn_h` is owned exclusively by this worker.
                            let ok = unsafe {
                                ReadFile(
                                    conn_h,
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
                            if collected.len() >= 256 * 1024 {
                                break;
                            }
                        }

                        // SAFETY: Disconnecting and closing this completed per-connection pipe instance.
                        unsafe {
                            let _ = DisconnectNamedPipe(conn_h);
                            let _ = CloseHandle(conn_h);
                        }

                        if let Ok(text) = String::from_utf8(collected) {
                            for line in text.lines() {
                                let trimmed = line.trim();
                                if !trimmed.is_empty() {
                                    cb(trimmed.to_owned());
                                }
                            }
                        }
                    });
            }
        })
        .ok();
}

#[cfg(not(windows))]
pub fn spawn_ipc_listener<F>(_on_payload: F)
where
    F: Fn(String) + Send + Sync + 'static,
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
    register_magnet_handler_inner(exe_path, true)
}

/// Silently register/re-register ZipCat per-user (`HKCU\Software\Classes`) as the handler for
/// `magnet:` links and `.torrent` files during install or auto-update without opening Windows Settings.
#[cfg(windows)]
pub fn register_magnet_handler_silent(exe_path: &Path) -> std::io::Result<()> {
    let _ = register_magnet_handler_inner(exe_path, false)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn register_magnet_handler_silent(_exe_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Automatically ensure ZipCat's downloader is registered and re-registered as the default handler
/// for `magnet:` links (and `.torrent` files) on every fresh install and every version update,
/// unless the user explicitly clicked "Unregister" in Settings (`MagnetExplicitlyDisabled = 1`).
#[cfg(windows)]
pub fn ensure_magnet_handler_synced_for_exe(exe_path: &Path, expected_version: &str) {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    if !exe_path.is_file() {
        return;
    }
    if crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("MagnetExplicitlyDisabled"),
    )
    .as_deref()
        == Some("1")
    {
        return;
    }

    let ver = expected_version.trim().trim_start_matches(['v', 'V']);
    let stamp = format!("{ver}@{}", exe_path.display());
    let already_stamped = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("MagnetRegisteredVersion"),
    )
    .as_deref()
        == Some(stamp.as_str());

    let expected_exe_lower = exe_path.display().to_string().to_ascii_lowercase();
    let command_matches = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Classes\\magnet\\shell\\open\\command",
        None,
    )
    .is_some_and(|cmd| cmd.to_ascii_lowercase().contains(&expected_exe_lower));

    if already_stamped && command_matches {
        return;
    }

    if register_magnet_handler_silent(exe_path).is_ok() {
        let _ = crate::set_reg_sz(
            HKEY_CURRENT_USER,
            "Software\\Housecat\\ZipCat",
            Some("MagnetRegisteredVersion"),
            &stamp,
        );
    }
}

#[cfg(not(windows))]
pub fn ensure_magnet_handler_synced_for_exe(_exe_path: &Path, _expected_version: &str) {}

/// Convenience wrapper syncing `magnet:` handler registration for `std::env::current_exe()`.
pub fn ensure_magnet_handler_synced(expected_version: &str) {
    if let Ok(exe_path) = std::env::current_exe() {
        ensure_magnet_handler_synced_for_exe(&exe_path, expected_version);
    }
}

#[cfg(windows)]
fn register_magnet_handler_inner(
    exe_path: &Path,
    open_settings_if_locked: bool,
) -> std::io::Result<DefaultHandlerResult> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let app_icon = format!("\"{}\",0", exe_path.display());
    let open_cmd = format!("\"{}\" \"%1\"", exe_path.display());

    let _ = crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("MagnetExplicitlyDisabled"),
        "0",
    );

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
    crate::set_reg_sz(
        HKEY_CURRENT_USER,
        magnet_prog,
        Some("FriendlyTypeName"),
        "ZipCat Magnet Link",
    )?;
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
        torrent_prog,
        Some("FriendlyTypeName"),
        "BitTorrent Metainfo File",
    )?;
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
        Some("ApplicationDescription"),
        "Fast, multi-threaded Rust archive, encrypted container, and torrent/web download manager.",
    )?;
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

    // If Windows `UserChoice` hash guard already locks `magnet` to a different browser/client
    // and the user explicitly requested setting defaults, launch Windows Settings (`SystemSettings.exe`)
    // directly to ZipCat's Default Apps page (never spawning File Explorer).
    let foreign_choice = crate::read_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\magnet\\UserChoice",
        Some("ProgId"),
    )
    .is_some_and(|prog| prog != "ZipCat.Magnet");

    let opened = if open_settings_if_locked && foreign_choice {
        crate::open_windows_default_apps_for_zipcat()
    } else {
        false
    };

    Ok(DefaultHandlerResult {
        opened_system_default_apps: opened,
        locked_extensions: if foreign_choice {
            vec!["magnet"]
        } else {
            Vec::new()
        },
    })
}

#[cfg(not(windows))]
pub fn register_magnet_handler(_exe_path: &Path) -> std::io::Result<DefaultHandlerResult> {
    Ok(DefaultHandlerResult {
        opened_system_default_apps: false,
        locked_extensions: Vec::new(),
    })
}

/// Remove ZipCat's per-user `magnet:` and `.torrent` associations from `HKCU\Software\Classes`.
#[cfg(windows)]
pub fn unregister_magnet_handler() -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, RegCloseKey, RegDeleteTreeW, RegDeleteValueW,
        RegOpenKeyExW,
    };

    let _ = crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("MagnetExplicitlyDisabled"),
        "1",
    );
    let _ = crate::set_reg_sz(
        HKEY_CURRENT_USER,
        "Software\\Housecat\\ZipCat",
        Some("MagnetRegisteredVersion"),
        "",
    );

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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn single_instance_lock_excludes_concurrent_owner_and_releases_cleanly() {
        let name = format!(r"Local\HousecatZipCatTestSingle_{}", std::process::id());
        let mut primary =
            acquire_named_single_instance_lock(&name).expect("primary lock should succeed");

        let name_bg = name.clone();
        let contended = std::thread::spawn(move || {
            acquire_named_single_instance_lock(&name_bg).is_some()
        })
        .join()
        .expect("join contended thread");
        assert!(
            !contended,
            "Second instance must see lock held and forward via IPC instead of spawning duplicate tray icon"
        );

        primary.release();
        let reacquired = std::thread::spawn(move || {
            acquire_named_single_instance_lock(&name).is_some()
        })
        .join()
        .expect("join reacquire thread");
        assert!(reacquired, "Lock must be re-acquirable after primary exits");
    }
}
