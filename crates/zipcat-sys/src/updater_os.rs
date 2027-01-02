//! Win32 OS helpers for ZipCat's dedicated branded updater (`zipcat-updater.exe`):
//! - Single-instance Named Mutex (`Local\HousecatZipCatUpdaterActive`)
//! - Exclusive write-denying file lock (`FILE_SHARE_READ`) across SHA-256 & `msiexec`
//! - Toolhelp32 process enumeration, `WM_CLOSE` signaling, and termination fallback
//!   to guarantee `zipcat.exe` is completely closed before triggering `msiexec.exe`
//! - UAC elevation (`ShellExecuteExW` `"runas"`) and post-update de-elevated desktop user
//!   relaunch (`CreateProcessWithTokenW` cloned from `explorer.exe`'s Medium-integrity token)
//! - Windows 11 DWM rounded borderless window frame (`DWMWA_WINDOW_CORNER_PREFERENCE`).

use std::path::{Path, PathBuf};

/// RAII Win32 Named Mutex guard ensuring only one `zipcat-updater.exe` instance runs at a time.
#[derive(Debug)]
pub struct UpdaterInstanceLock {
    raw_handle: isize,
}

impl Drop for UpdaterInstanceLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.raw_handle != 0 {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            // SAFETY: `raw_handle` was created by `CreateMutexW` in `acquire_updater_mutex` and is closed once here.
            unsafe {
                let _ = CloseHandle(self.raw_handle as HANDLE);
            }
        }
    }
}

/// Acquire a session-scoped Win32 Named Mutex (e.g. `Local\HousecatZipCatUpdaterActive`).
/// Returns `None` if another updater instance already holds the mutex.
#[cfg(windows)]
pub fn acquire_updater_mutex(name: &str) -> Option<UpdaterInstanceLock> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide = crate::wide_null(name);
    // SAFETY: `wide` is a NUL-terminated UTF-16 mutex name.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    // SAFETY: `GetLastError` reads the calling thread's Win32 error code immediately after `CreateMutexW`.
    let err = unsafe { GetLastError() };
    if handle.is_null() {
        if err == ERROR_ACCESS_DENIED {
            return None;
        }
        return Some(UpdaterInstanceLock { raw_handle: 0 });
    }
    let guard = UpdaterInstanceLock {
        raw_handle: handle as isize,
    };
    if err == ERROR_ALREADY_EXISTS {
        None
    } else {
        Some(guard)
    }
}

#[cfg(not(windows))]
pub fn acquire_updater_mutex(_name: &str) -> Option<UpdaterInstanceLock> {
    Some(UpdaterInstanceLock { raw_handle: 0 })
}

/// Return the trusted Windows System32 directory (`C:\Windows\System32`) via `GetSystemDirectoryW`.
#[cfg(windows)]
pub fn system_directory() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a valid writable 260-`u16` stack buffer.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
}

#[cfg(not(windows))]
pub fn system_directory() -> Option<PathBuf> {
    None
}

/// Returns `true` if the current process holds an elevated (Administrator) token.
#[cfg(windows)]
pub fn is_current_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns the pseudo-handle for this process; `token` is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    // SAFETY: `elev` is properly sized for `TokenElevation`, and `token` is a valid token handle.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elev).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: `token` was opened by `OpenProcessToken`.
    unsafe {
        let _ = CloseHandle(token);
    }
    ok != 0 && elev.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

/// Open a file for reading with `FILE_SHARE_READ` ONLY (denying concurrent writes and deletes)
/// so an installer package cannot be modified or swapped after SHA-256 verification (anti-TOCTOU).
#[cfg(windows)]
pub fn open_read_locked(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ_ONLY: u32 = 0x0000_0001;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_ONLY)
        .open(path)
}

#[cfg(not(windows))]
pub fn open_read_locked(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Read the authoritative MSI installation folder from `HKLM\Software\Housecat\ZipCat\InstallDir`
/// (with `%ProgramFiles%\ZipCat` fallback for upgrades from pre-`v2.1.0` MSI installations).
#[cfg(windows)]
pub fn verified_msi_install_dir() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    if let Some(reg_dir) = crate::read_reg_sz(
        HKEY_LOCAL_MACHINE,
        "Software\\Housecat\\ZipCat",
        Some("InstallDir"),
    ) {
        let p = PathBuf::from(reg_dir.trim());
        if p.join("zipcat.exe").is_file() {
            return Some(p);
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let fallback = PathBuf::from(pf).join("ZipCat");
        if fallback.join("zipcat.exe").is_file() {
            return Some(fallback);
        }
    }
    None
}

#[cfg(not(windows))]
pub fn verified_msi_install_dir() -> Option<PathBuf> {
    None
}

/// Return all currently running PIDs matching `exe_name` (case-insensitive, e.g. `"zipcat.exe"`),
/// excluding the calling process itself.
#[cfg(windows)]
pub fn live_process_pids(exe_name: &str) -> Vec<u32> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: `TH32CS_SNAPPROCESS` takes a point-in-time kernel snapshot of active processes.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let self_pid = std::process::id();
    let mut pids = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0u16; 260],
    };

    // SAFETY: `snap` is a valid snapshot handle and `entry.dwSize` is initialized.
    let mut has_item = unsafe { Process32FirstW(snap, &mut entry) != 0 };
    while has_item {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != self_pid {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = std::ffi::OsString::from_wide(&entry.szExeFile[..end]);
            if name.to_string_lossy().eq_ignore_ascii_case(exe_name) {
                pids.push(pid);
            }
        }
        // SAFETY: Advancing to the next process entry in `snap`.
        has_item = unsafe { Process32NextW(snap, &mut entry) != 0 };
    }

    // SAFETY: Closing the Toolhelp32 snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }
    pids
}

#[cfg(not(windows))]
pub fn live_process_pids(_exe_name: &str) -> Vec<u32> {
    Vec::new()
}

/// Post `WM_CLOSE` to all top-level windows belonging to any PID in `target_pids`.
#[cfg(windows)]
pub fn request_close_process_windows(target_pids: &[u32]) {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to the slice reference stack-allocated in `request_close_process_windows`.
        let pids = unsafe { &*(lparam as *const &[u32]) };
        let mut win_pid = 0u32;
        // SAFETY: `GetWindowThreadProcessId` safely queries the owning PID of `hwnd`.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut win_pid);
        }
        if win_pid != 0 && pids.contains(&win_pid) {
            // SAFETY: Posting asynchronous `WM_CLOSE` never deadlocks on hung windows.
            unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        1
    }

    if target_pids.is_empty() {
        return;
    }
    let slice_ref: &[u32] = target_pids;
    // SAFETY: `enum_cb` runs synchronously before `slice_ref` goes out of scope.
    unsafe {
        let _ = EnumWindows(Some(enum_cb), (&raw const slice_ref) as LPARAM);
    }
}

#[cfg(not(windows))]
pub fn request_close_process_windows(_target_pids: &[u32]) {}

/// Wait up to `wait_ms` for `pid` to exit, or forcefully terminate it when `force_terminate` is `true`.
/// Returns `true` once the process is no longer running.
#[cfg(windows)]
pub fn wait_or_terminate_pid(pid: u32, wait_ms: u32, force_terminate: bool) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };

    if pid == 0 || pid == std::process::id() {
        return true;
    }
    let access = if force_terminate {
        PROCESS_SYNCHRONIZE | PROCESS_TERMINATE
    } else {
        PROCESS_SYNCHRONIZE
    };
    // SAFETY: Opening process handle with minimal synchronization/termination rights.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        // Process already exited (or inaccessible — caller re-checks via `live_process_pids`).
        return !live_process_pids("zipcat.exe").contains(&pid);
    }
    if force_terminate {
        // SAFETY: `h` was opened with `PROCESS_TERMINATE` during updater fallback shutdown.
        unsafe {
            let _ = TerminateProcess(h, 0);
        }
    }
    // SAFETY: Waiting up to `wait_ms` milliseconds on valid process handle `h`.
    let rc = unsafe { WaitForSingleObject(h, wait_ms) };
    // SAFETY: Closing `h`.
    unsafe {
        let _ = CloseHandle(h);
    }
    rc == WAIT_OBJECT_0
}

#[cfg(not(windows))]
pub fn wait_or_terminate_pid(_pid: u32, _wait_ms: u32, _force_terminate: bool) -> bool {
    true
}

/// Launch `exe_path` via `ShellExecuteExW` (requesting UAC `"runas"` administrator elevation
/// when `elevated` is `true`, and `SW_SHOWNOACTIVATE` when `no_activate` is `true`).
#[cfg(windows)]
pub fn shell_launch(
    exe_path: &Path,
    parameters: &str,
    elevated: bool,
    no_activate: bool,
) -> std::io::Result<()> {
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_SHOWNOACTIVATE, SW_SHOWNORMAL};

    let verb_w = crate::wide_null("runas");
    let file_w = crate::wide_null(&exe_path.to_string_lossy());
    let params_w = crate::wide_null(parameters);
    let work_dir = exe_path
        .parent()
        .map(|p| crate::wide_null(&p.to_string_lossy()));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_FLAG_NO_UI,
        hwnd: std::ptr::null_mut(),
        lpVerb: if elevated {
            verb_w.as_ptr()
        } else {
            std::ptr::null()
        },
        lpFile: file_w.as_ptr(),
        lpParameters: params_w.as_ptr(),
        lpDirectory: work_dir
            .as_ref()
            .map_or(std::ptr::null(), |d| d.as_ptr()),
        nShow: if no_activate {
            SW_SHOWNOACTIVATE
        } else {
            SW_SHOWNORMAL
        },
        hInstApp: std::ptr::null_mut(),
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        // SAFETY: `SHELLEXECUTEINFOW_0` is a plain C union of raw handles (`HANDLE`), valid when zero-initialized.
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: std::ptr::null_mut(),
    };

    // SAFETY: All referenced UTF-16 buffers outlive `ShellExecuteExW` and `info.cbSize` is exact.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn shell_launch(
    _exe_path: &Path,
    _parameters: &str,
    _elevated: bool,
    _no_activate: bool,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "ShellExecuteExW is only supported on Windows",
    ))
}

/// Relaunch `exe_path` as the standard (de-elevated Medium-integrity) interactive desktop user
/// even when `zipcat-updater.exe` is running elevated as Administrator—preserving Windows Explorer
/// OLE drag-and-drop into the respawned ZipCat window. Falls back cleanly to direct `Command`
/// spawning if the desktop shell token is unavailable.
#[cfg(windows)]
pub fn launch_as_desktop_user(exe_path: &Path, extra_args: &[&str]) -> std::io::Result<()> {
    if is_current_process_elevated() && try_spawn_via_shell_token(exe_path, extra_args).is_ok() {
        return Ok(());
    }
    let work_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let mut cmd = std::process::Command::new(exe_path);
    cmd.current_dir(work_dir);
    for a in extra_args {
        if !a.is_empty() {
            cmd.arg(a);
        }
    }
    cmd.spawn().map(|_| ())
}

#[cfg(not(windows))]
pub fn launch_as_desktop_user(exe_path: &Path, extra_args: &[&str]) -> std::io::Result<()> {
    std::process::Command::new(exe_path)
        .args(extra_args)
        .spawn()
        .map(|_| ())
}

#[cfg(windows)]
fn try_spawn_via_shell_token(exe_path: &Path, extra_args: &[&str]) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    // SAFETY: `GetShellWindow` returns the desktop Explorer shell `HWND` or null if none is running.
    let shell_hwnd = unsafe { GetShellWindow() };
    if shell_hwnd.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Desktop shell window unavailable",
        ));
    }
    let mut shell_pid = 0u32;
    // SAFETY: Querying the PID of `explorer.exe` owning `shell_hwnd`.
    unsafe {
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
    }
    if shell_pid == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Desktop shell PID unavailable",
        ));
    }

    // SAFETY: Opening `explorer.exe` with `PROCESS_QUERY_LIMITED_INFORMATION` to duplicate its Medium token.
    let shell_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid) };
    if shell_proc.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let mut shell_token: HANDLE = std::ptr::null_mut();
    // SAFETY: Opening `shell_proc`'s process token for duplication.
    let tok_ok = unsafe { OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_token) };
    // SAFETY: Closing `shell_proc` immediately after `OpenProcessToken`.
    unsafe {
        let _ = CloseHandle(shell_proc);
    }
    if tok_ok == 0 || shell_token.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let mut primary_token: HANDLE = std::ptr::null_mut();
    let desired_access = TOKEN_QUERY
        | TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    // SAFETY: Duplicating `shell_token` into a primary user token for `CreateProcessWithTokenW`.
    let dup_ok = unsafe {
        DuplicateTokenEx(
            shell_token,
            desired_access,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        )
    };
    // SAFETY: Closing `shell_token`.
    unsafe {
        let _ = CloseHandle(shell_token);
    }
    if dup_ok == 0 || primary_token.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let mut cmd_str = format!("\"{}\"", exe_path.display());
    for a in extra_args {
        if !a.is_empty() {
            cmd_str.push(' ');
            if a.contains(' ') {
                cmd_str.push('"');
                cmd_str.push_str(a);
                cmd_str.push('"');
            } else {
                cmd_str.push_str(a);
            }
        }
    }
    let app_w = crate::wide_null(&exe_path.to_string_lossy());
    let mut cmd_w = crate::wide_null(&cmd_str);
    let work_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let work_w = crate::wide_null(&work_dir.to_string_lossy());

    // SAFETY: Zero-initialized `STARTUPINFOW` with `cb` set to struct size.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // SAFETY: Zero-initialized `PROCESS_INFORMATION` populated by `CreateProcessWithTokenW`.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: All UTF-16 buffers and structs are valid and live for the duration of `CreateProcessWithTokenW`.
    let spawn_ok = unsafe {
        CreateProcessWithTokenW(
            primary_token,
            0,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            0,
            std::ptr::null(),
            work_w.as_ptr(),
            &si,
            &mut pi,
        )
    };
    let spawn_err = std::io::Error::last_os_error();
    // SAFETY: Closing `primary_token` and any returned process/thread handles.
    unsafe {
        let _ = CloseHandle(primary_token);
        if spawn_ok != 0 {
            if !pi.hThread.is_null() {
                let _ = CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_null() {
                let _ = CloseHandle(pi.hProcess);
            }
        }
    }

    if spawn_ok == 0 {
        Err(spawn_err)
    } else {
        Ok(())
    }
}

/// Apply Windows 11 DWM rounded corners (`DWMWCP_ROUND`) and custom border accent color to
/// a borderless updater window. Harmless no-op on Windows 10.
#[cfg(windows)]
pub fn apply_dwm_rounded_frame(raw_hwnd: isize, border_rgb: (u8, u8, u8)) {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{FreeLibrary, HWND};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type DwmSetWindowAttributeFn =
        unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_ROUND: u32 = 2;

    if raw_hwnd == 0 {
        return;
    }
    let (r, g, b) = border_rgb;
    let colorref: u32 = u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16);
    let dll_w = crate::wide_null("dwmapi.dll");

    // SAFETY: Dynamically loading standard Windows `dwmapi.dll` and setting DWM window attributes on `raw_hwnd`.
    unsafe {
        let module = LoadLibraryW(dll_w.as_ptr());
        if module.is_null() {
            return;
        }
        if let Some(sym) = GetProcAddress(module, c"DwmSetWindowAttribute".as_ptr().cast()) {
            let set_attr: DwmSetWindowAttributeFn = std::mem::transmute(sym);
            let h = raw_hwnd as HWND;
            let corner = DWMWCP_ROUND;
            let _ = set_attr(
                h,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const corner).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            let _ = set_attr(
                h,
                DWMWA_BORDER_COLOR,
                (&raw const colorref).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
        let _ = FreeLibrary(module);
    }
}

#[cfg(not(windows))]
pub fn apply_dwm_rounded_frame(_raw_hwnd: isize, _border_rgb: (u8, u8, u8)) {}

/// Returns `true` if another non-shell, non-ZipCat application currently holds foreground focus.
#[cfg(windows)]
pub fn has_active_other_foreground_app() -> bool {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetForegroundWindow, GetWindowThreadProcessId,
    };

    // SAFETY: `GetForegroundWindow` takes no arguments and returns null if no foreground window exists.
    let fg = unsafe { GetForegroundWindow() };
    if fg.is_null() {
        return false;
    }
    let mut class_buf = [0u16; 64];
    // SAFETY: `class_buf` is a writable 64-`u16` buffer.
    let len = unsafe { GetClassNameW(fg, class_buf.as_mut_ptr(), class_buf.len() as i32) };
    if len > 0 {
        let cls = std::ffi::OsString::from_wide(&class_buf[..len as usize]);
        let cls_s = cls.to_string_lossy();
        if matches!(
            cls_s.as_ref(),
            "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
        ) {
            return false;
        }
    }
    let mut fg_pid = 0u32;
    // SAFETY: Querying owning PID of `fg`.
    unsafe {
        GetWindowThreadProcessId(fg, &mut fg_pid);
    }
    if fg_pid == 0 || fg_pid == std::process::id() {
        return false;
    }
    !live_process_pids("zipcat.exe").contains(&fg_pid)
}

#[cfg(not(windows))]
pub fn has_active_other_foreground_app() -> bool {
    false
}

/// Place `raw_hwnd` directly behind the user's active foreground window without stealing focus.
#[cfg(windows)]
pub fn place_window_behind_foreground(raw_hwnd: isize) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos,
    };

    if raw_hwnd == 0 {
        return;
    }
    // SAFETY: Placing `raw_hwnd` behind the current foreground `HWND` with `SWP_NOACTIVATE`.
    unsafe {
        let fg = GetForegroundWindow();
        if !fg.is_null() && fg != (raw_hwnd as HWND) {
            let _ = SetWindowPos(
                raw_hwnd as HWND,
                fg,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

#[cfg(not(windows))]
pub fn place_window_behind_foreground(_raw_hwnd: isize) {}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn updater_mutex_enforces_single_instance() {
        let name = format!(r"Local\ZipCatUpdaterTestMutex-{}", std::process::id());
        let first = acquire_updater_mutex(&name);
        assert!(first.is_some());
        let second = acquire_updater_mutex(&name);
        assert!(second.is_none(), "second acquisition while held must return None");
        drop(first);
        let third = acquire_updater_mutex(&name);
        assert!(third.is_some(), "re-acquisition after drop must succeed");
    }

    #[test]
    fn system_directory_resolves_msiexec() {
        let sys = system_directory().expect("GetSystemDirectoryW should succeed");
        assert!(sys.join("msiexec.exe").is_file());
    }
}
