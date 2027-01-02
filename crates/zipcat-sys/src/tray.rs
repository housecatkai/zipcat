//! Native Windows System Tray (`Shell_NotifyIconW`) controller for background download persistence.
//!
//! Runs a dedicated lightweight Win32 message-only window (`HWND_MESSAGE`) on a background thread so
//! ZipCat's tray icon, live speed tooltip, and native right-click popup menu remain responsive even
//! while the main `eframe` window is hidden (`SW_HIDE`) in the background.

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

/// User actions triggered from the Windows System Tray icon or its right-click menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    ShowMainWindow,
    OpenDownloads,
    PauseAllDownloads,
    ResumeAllDownloads,
    DismountAllVaults,
    QuitApp,
}

#[cfg(windows)]
const WM_TRAY_CALLBACK: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_USER + 0x41;
#[cfg(windows)]
const WM_TRAY_SET_VISIBLE: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_USER + 0x42;
#[cfg(windows)]
const WM_TRAY_UPDATE_TIP: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_USER + 0x43;
#[cfg(windows)]
const WM_TRAY_SHUTDOWN: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_USER + 0x44;

#[cfg(windows)]
const TRAY_ICON_UID: u32 = 0x5A43_0001;

#[cfg(windows)]
const MENU_ID_OPEN: usize = 1001;
#[cfg(windows)]
const MENU_ID_DOWNLOADS: usize = 1002;
#[cfg(windows)]
const MENU_ID_RESUME_ALL: usize = 1003;
#[cfg(windows)]
const MENU_ID_PAUSE_ALL: usize = 1004;
#[cfg(windows)]
const MENU_ID_DISMOUNT_VC: usize = 1005;
#[cfg(windows)]
const MENU_ID_QUIT: usize = 1006;

struct TrayShared {
    main_hwnd: AtomicIsize,
    tray_hwnd: AtomicIsize,
    quit_requested: AtomicBool,
    tooltip: Mutex<String>,
    event_tx: mpsc::Sender<TrayEvent>,
    wake_cb: Mutex<Option<Box<dyn Fn() + Send + Sync + 'static>>>,
}

impl TrayShared {
    fn emit(&self, ev: TrayEvent) {
        let _ = self.event_tx.send(ev);
        if let Some(ref cb) = *self.wake_cb.lock().unwrap_or_else(|e| e.into_inner()) {
            cb();
        }
    }
}

/// Handle controlling ZipCat's Windows System Tray icon and background window visibility.
pub struct SystemTrayController {
    shared: Arc<TrayShared>,
    last_tip: Mutex<String>,
}

impl SystemTrayController {
    /// Spawn the System Tray controller with a 32x32 unpremultiplied RGBA icon buffer.
    pub fn spawn(
        rgba_32: Vec<u8>,
        initial_visible: bool,
        initial_tooltip: &str,
    ) -> (Self, mpsc::Receiver<TrayEvent>) {
        let (tx, rx) = mpsc::channel();
        let shared = Arc::new(TrayShared {
            main_hwnd: AtomicIsize::new(0),
            tray_hwnd: AtomicIsize::new(0),
            quit_requested: AtomicBool::new(false),
            tooltip: Mutex::new(initial_tooltip.to_owned()),
            event_tx: tx,
            wake_cb: Mutex::new(None),
        });

        #[cfg(windows)]
        {
            let shared_bg = Arc::clone(&shared);
            let _ = std::thread::Builder::new()
                .name("zipcat-tray".to_owned())
                .spawn(move || {
                    run_win32_tray_loop(shared_bg, &rgba_32, initial_visible);
                });
        }
        #[cfg(not(windows))]
        {
            let _ = (rgba_32, initial_visible);
        }

        (
            Self {
                shared,
                last_tip: Mutex::new(initial_tooltip.to_owned()),
            },
            rx,
        )
    }

    pub fn set_main_hwnd(&self, raw_hwnd: isize) {
        self.shared.main_hwnd.store(raw_hwnd, Ordering::Release);
    }

    pub fn set_wake_callback<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.shared.wake_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(cb));
    }

    pub fn is_quit_requested(&self) -> bool {
        self.shared.quit_requested.load(Ordering::Acquire)
    }

    pub fn mark_quit_requested(&self) {
        self.shared.quit_requested.store(true, Ordering::Release);
    }

    /// Dynamically show or remove the System Tray icon when the user toggles background persistence in Settings.
    pub fn set_visible(&self, visible: bool) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;
            let th = self.shared.tray_hwnd.load(Ordering::Acquire);
            if th != 0 {
                // SAFETY: Posting our private command message to the live tray message window.
                unsafe {
                    let _ = PostMessageW(
                        th as windows_sys::Win32::Foundation::HWND,
                        WM_TRAY_SET_VISIBLE,
                        usize::from(visible),
                        0,
                    );
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = visible;
        }
    }

    /// Update the hover tooltip text on the System Tray icon (deduplicated so unchanged text costs zero syscalls).
    pub fn update_tooltip(&self, tip: &str) {
        {
            let mut prev = self.last_tip.lock().unwrap_or_else(|e| e.into_inner());
            if prev.as_str() == tip {
                return;
            }
            prev.clear();
            prev.push_str(tip);
        }
        *self.shared.tooltip.lock().unwrap_or_else(|e| e.into_inner()) = tip.to_owned();

        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;
            let th = self.shared.tray_hwnd.load(Ordering::Acquire);
            if th != 0 {
                // SAFETY: Posting private tooltip refresh message to our tray window.
                unsafe {
                    let _ = PostMessageW(
                        th as windows_sys::Win32::Foundation::HWND,
                        WM_TRAY_UPDATE_TIP,
                        0,
                        0,
                    );
                }
            }
        }
    }

    /// Remove the tray icon and terminate the background tray message loop cleanly on application exit.
    pub fn shutdown(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;
            let th = self.shared.tray_hwnd.swap(0, Ordering::AcqRel);
            if th != 0 {
                // SAFETY: Posting shutdown signal to our tray window.
                unsafe {
                    let _ = PostMessageW(
                        th as windows_sys::Win32::Foundation::HWND,
                        WM_TRAY_SHUTDOWN,
                        0,
                        0,
                    );
                }
            }
        }
    }
}

impl Drop for SystemTrayController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Hide ZipCat's main window to the background so downloads continue silently in the System Tray.
#[cfg(windows)]
pub fn hide_window_to_tray(raw_hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, ShowWindow};
    if raw_hwnd != 0 {
        // SAFETY: `raw_hwnd` is ZipCat's valid top-level `HWND`.
        unsafe {
            let _ = ShowWindow(raw_hwnd as windows_sys::Win32::Foundation::HWND, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
pub fn hide_window_to_tray(_raw_hwnd: isize) {}

/// Restore and foreground ZipCat's main window from the System Tray.
#[cfg(windows)]
pub fn restore_window_from_tray(raw_hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, IsIconic, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
    };
    if raw_hwnd != 0 {
        let hwnd = raw_hwnd as windows_sys::Win32::Foundation::HWND;
        // SAFETY: `hwnd` is ZipCat's valid top-level window handle.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            if IsIconic(hwnd) != 0 {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(not(windows))]
pub fn restore_window_from_tray(_raw_hwnd: isize) {}

#[cfg(windows)]
struct Win32TrayWindowState {
    shared: Arc<TrayShared>,
    hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
    added: bool,
}

#[cfg(windows)]
fn run_win32_tray_loop(shared: Arc<TrayShared>, rgba_32: &[u8], initial_visible: bool) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyIcon, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetMessageW,
        HWND_MESSAGE, MSG, RegisterClassW, SetWindowLongPtrW, TranslateMessage, WNDCLASSW,
    };

    let hicon = create_hicon_from_rgba32(rgba_32);
    let class_name = crate::wide_null("ZipCatSystemTrayMsgWnd");
    // SAFETY: `GetModuleHandleW(null)` returns the current executable's `HMODULE`.
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };

    // SAFETY: Plain Win32 POD struct initialized with valid `lpfnWndProc` and NUL-terminated class name.
    let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
    wc.lpfnWndProc = Some(tray_wnd_proc);
    wc.hInstance = hinstance;
    wc.lpszClassName = class_name.as_ptr();
    // SAFETY: Registering our private message-window class on this process.
    unsafe {
        let _ = RegisterClassW(&wc);
    }

    // SAFETY: Creating a hidden message-only window (`HWND_MESSAGE`) owned by this thread.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        if !hicon.is_null() {
            // SAFETY: Destroying icon created by `create_hicon_from_rgba32`.
            unsafe {
                let _ = DestroyIcon(hicon);
            }
        }
        return;
    }

    let mut state = Box::new(Win32TrayWindowState {
        shared: Arc::clone(&shared),
        hicon,
        added: false,
    });

    if initial_visible {
        let tip = shared.tooltip.lock().unwrap_or_else(|e| e.into_inner()).clone();
        state.added = shell_tray_add_or_modify(hwnd, hicon, &tip, false);
    }

    let state_ptr = Box::into_raw(state);
    // SAFETY: Attaching `state_ptr` to `GWLP_USERDATA` before processing messages; reclaimed below after loop exit.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }
    shared.tray_hwnd.store(hwnd as isize, Ordering::Release);

    // SAFETY: Standard Win32 thread message loop for `hwnd`.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let mut reclaimed = Box::from_raw(state_ptr);
        if reclaimed.added {
            shell_tray_delete(hwnd);
            reclaimed.added = false;
        }
        let _ = DestroyWindow(hwnd);
        if !reclaimed.hicon.is_null() {
            let _ = DestroyIcon(reclaimed.hicon);
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn tray_wnd_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    umsg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GWLP_USERDATA, GetWindowLongPtrW, PostMessageW, PostQuitMessage, WM_CLOSE,
        WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP,
    };

    // SAFETY: Reading our `Win32TrayWindowState` pointer stored on this thread's `hwnd`.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Win32TrayWindowState };
    if ptr.is_null() {
        // SAFETY: Default window procedure for pre-init messages.
        return unsafe { DefWindowProcW(hwnd, umsg, wparam, lparam) };
    }
    // SAFETY: `ptr` is valid and accessed exclusively on the `"zipcat-tray"` thread.
    let st = unsafe { &mut *ptr };

    match umsg {
        WM_TRAY_CALLBACK => {
            let mouse_msg = (lparam as u32) & 0xffff;
            if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK {
                let main_h = st.shared.main_hwnd.load(Ordering::Acquire);
                restore_window_from_tray(main_h);
                st.shared.emit(TrayEvent::ShowMainWindow);
            } else if mouse_msg == WM_RBUTTONUP || mouse_msg == WM_CONTEXTMENU {
                let cmd = show_tray_context_menu(hwnd);
                let main_h = st.shared.main_hwnd.load(Ordering::Acquire);
                match cmd {
                    MENU_ID_OPEN => {
                        restore_window_from_tray(main_h);
                        st.shared.emit(TrayEvent::ShowMainWindow);
                    }
                    MENU_ID_DOWNLOADS => {
                        restore_window_from_tray(main_h);
                        st.shared.emit(TrayEvent::OpenDownloads);
                    }
                    MENU_ID_RESUME_ALL => {
                        st.shared.emit(TrayEvent::ResumeAllDownloads);
                    }
                    MENU_ID_PAUSE_ALL => {
                        st.shared.emit(TrayEvent::PauseAllDownloads);
                    }
                    MENU_ID_DISMOUNT_VC => {
                        st.shared.emit(TrayEvent::DismountAllVaults);
                    }
                    MENU_ID_QUIT => {
                        st.shared.quit_requested.store(true, Ordering::Release);
                        st.shared.emit(TrayEvent::QuitApp);
                        if main_h != 0 {
                            // Restore visibility briefly or post `WM_CLOSE` directly so `winit` wakes and exits cleanly
                            // SAFETY: Posting `WM_CLOSE` to ZipCat's main `HWND` to trigger clean shutdown.
                            unsafe {
                                let _ = PostMessageW(
                                    main_h as windows_sys::Win32::Foundation::HWND,
                                    WM_CLOSE,
                                    0,
                                    0,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_TRAY_SET_VISIBLE => {
            let want_vis = wparam != 0;
            if want_vis && !st.added {
                let tip = st
                    .shared
                    .tooltip
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                st.added = shell_tray_add_or_modify(hwnd, st.hicon, &tip, false);
            } else if !want_vis && st.added {
                shell_tray_delete(hwnd);
                st.added = false;
            }
            0
        }
        WM_TRAY_UPDATE_TIP => {
            if st.added {
                let tip = st
                    .shared
                    .tooltip
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let _ = shell_tray_add_or_modify(hwnd, st.hicon, &tip, true);
            }
            0
        }
        WM_TRAY_SHUTDOWN => {
            if st.added {
                shell_tray_delete(hwnd);
                st.added = false;
            }
            // SAFETY: Ends `GetMessageW` on this background tray thread.
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            // SAFETY: Forwarding unhandled messages to `DefWindowProcW`.
            unsafe { DefWindowProcW(hwnd, umsg, wparam, lparam) }
        }
    }
}

#[cfg(windows)]
fn show_tray_context_menu(hwnd: windows_sys::Win32::Foundation::HWND) -> usize {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, MF_SEPARATOR, MF_STRING,
        PostMessageW, SetForegroundWindow, SetMenuDefaultItem, TPM_BOTTOMALIGN, TPM_NONOTIFY,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, WM_NULL,
    };

    // SAFETY: Creating a temporary Win32 popup menu and destroying it before returning.
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return 0;
        }

        let lbl_open = crate::wide_null("Open ZipCat");
        let lbl_dl = crate::wide_null("Open Downloads & Torrents");
        let lbl_resume = crate::wide_null("Resume All Downloads");
        let lbl_pause = crate::wide_null("Pause All Downloads");
        let lbl_dismount = crate::wide_null("Dismount Encrypted Vaults");
        let lbl_quit = crate::wide_null("Quit ZipCat");

        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_OPEN, lbl_open.as_ptr());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_DOWNLOADS, lbl_dl.as_ptr());
        let _ = SetMenuDefaultItem(hmenu, MENU_ID_OPEN as u32, 0);
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_RESUME_ALL, lbl_resume.as_ptr());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_PAUSE_ALL, lbl_pause.as_ptr());
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_DISMOUNT_VC, lbl_dismount.as_ptr());
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_QUIT, lbl_quit.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        let _ = GetCursorPos(&mut pt);
        // Required by Win32 `Shell_NotifyIcon` guidelines so clicking outside dismisses the popup menu
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
        let _ = DestroyMenu(hmenu);
        if cmd > 0 { cmd as usize } else { 0 }
    }
}

#[cfg(windows)]
fn shell_tray_add_or_modify(
    hwnd: windows_sys::Win32::Foundation::HWND,
    hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
    tooltip: &str,
    modify_existing: bool,
) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
    };

    // SAFETY: `NOTIFYICONDATAW` is a plain Win32 C struct; `cbSize` is set explicitly.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_UID;
    nid.uFlags = NIF_MESSAGE | NIF_TIP | if !hicon.is_null() { NIF_ICON } else { 0 };
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.hIcon = hicon;

    let wide_tip: Vec<u16> = std::ffi::OsStr::new(tooltip).encode_wide().collect();
    let max_copy = wide_tip.len().min(nid.szTip.len().saturating_sub(1));
    nid.szTip[..max_copy].copy_from_slice(&wide_tip[..max_copy]);
    nid.szTip[max_copy] = 0;

    let action = if modify_existing { NIM_MODIFY } else { NIM_ADD };
    // SAFETY: `nid` is properly initialized and sized.
    unsafe { Shell_NotifyIconW(action, &nid) != 0 }
}

#[cfg(windows)]
fn shell_tray_delete(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::UI::Shell::{NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW};
    // SAFETY: Zeroed `NOTIFYICONDATAW` identifying `(hwnd, TRAY_ICON_UID)` for `NIM_DELETE`.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_UID;
    // SAFETY: Valid `NIM_DELETE` call.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

/// Build a native 32-bit alpha-blended Win32 `HICON` from a `32x32` RGBA pixel buffer.
#[cfg(windows)]
fn create_hicon_from_rgba32(rgba: &[u8]) -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
        DeleteObject, GetDC, ReleaseDC,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateIconIndirect, ICONINFO, IDI_APPLICATION, LoadIconW,
    };

    if rgba.len() != 32 * 32 * 4 {
        // SAFETY: Loading standard fallback system application icon.
        return unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
    }

    // SAFETY: Creating a top-down 32x32 32bpp BGRA DIB section + 1bpp mask bitmap for `CreateIconIndirect`,
    // then immediately freeing both temporary GDI bitmaps (`DeleteObject`).
    unsafe {
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = 32;
        bmi.bmiHeader.biHeight = -32; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let hdc = GetDC(std::ptr::null_mut());
        let mut bits_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let hbm_color = CreateDIBSection(
            hdc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            std::ptr::null_mut(),
            0,
        );
        ReleaseDC(std::ptr::null_mut(), hdc);

        if hbm_color.is_null() || bits_ptr.is_null() {
            return LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
        }

        let dst = std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), 32 * 32 * 4);
        for (src_px, dst_px) in rgba.as_chunks::<4>().0.iter().zip(dst.as_chunks_mut::<4>().0) {
            // Convert RGBA -> straight BGRA for Win32 32-bit alpha icon
            dst_px[0] = src_px[2];
            dst_px[1] = src_px[1];
            dst_px[2] = src_px[0];
            dst_px[3] = src_px[3];
        }

        let empty_mask = [0u8; 32 * 4];
        let hbm_mask = CreateBitmap(32, 32, 1, 1, empty_mask.as_ptr().cast());

        let icon_info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let hicon = CreateIconIndirect(&icon_info);

        if !hbm_mask.is_null() {
            let _ = DeleteObject(hbm_mask);
        }
        let _ = DeleteObject(hbm_color);

        if hicon.is_null() {
            LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
        } else {
            hicon
        }
    }
}
