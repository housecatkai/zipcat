#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;
mod downloads_ui;
mod inspector_ui;
mod logo;
mod modals_ui;
mod net_modals_ui;
mod pane_ui;
mod state;
mod theme;
mod transfer_ui;
mod vc_modals_ui;

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use eframe::egui;
use raw_window_handle::RawWindowHandle;
use zipcat_core::ArchiveFormat;
use zipcat_net::TransferRequest;

use crate::state::{
    LaunchRequest, PaneLocation, ZipCatApp, encode_launch_request_for_ipc, parse_launch_args,
};

const DEFAULT_WINDOW_SIZE: egui::Vec2 = egui::vec2(1240.0, 760.0);
const MIN_WINDOW_SIZE: egui::Vec2 = egui::vec2(840.0, 520.0);

/// Clamps restored window geometry so corrupted or sub-minimum persisted window bounds
/// can never create an off-screen or zero-sized viewport.
fn restore_window_bounds(viewport: egui::ViewportBuilder) -> egui::ViewportBuilder {
    let saved = viewport.inner_size.unwrap_or(DEFAULT_WINDOW_SIZE);
    let clamp_dim = |value: f32, minimum: f32, fallback: f32| {
        if value.is_finite() {
            value.max(minimum)
        } else {
            fallback
        }
    };
    let mut out = viewport.with_inner_size(egui::vec2(
        clamp_dim(saved.x, MIN_WINDOW_SIZE.x, DEFAULT_WINDOW_SIZE.x),
        clamp_dim(saved.y, MIN_WINDOW_SIZE.y, DEFAULT_WINDOW_SIZE.y),
    ));
    if let Some(pos) = out.position
        && (!pos.x.is_finite()
            || !pos.y.is_finite()
            || pos.x < -3200.0
            || pos.y < -3200.0
            || (pos.x < 0.0 && pos.y < 0.0 && out.maximized != Some(true)))
    {
        out.position = None;
    }
    out
}

/// Stable `eframe` UI state path (`%LOCALAPPDATA%\ZipCat\ui-state.ron`), isolating `eframe 0.37`
/// from any legacy `eframe 0.31` `%APPDATA%\ZipCat\data\app.ron` geometry.
fn persistence_path() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let dir = PathBuf::from(local).join("ZipCat");
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join("ui-state.ron"))
}

/// Privacy-clean panic hook: logs only Rust source location (`file:line:col`), never user paths
/// or formatted payload strings, to `%LOCALAPPDATA%\ZipCat\crash.log` for diagnostics.
fn install_panic_diagnostic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let dir = PathBuf::from(local).join("ZipCat");
            let _ = std::fs::create_dir_all(&dir);
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("crash.log"))
            {
                if let Some(loc) = info.location() {
                    let _ = writeln!(
                        file,
                        "[v{}] panic at {}:{}:{}",
                        env!("CARGO_PKG_VERSION"),
                        loc.file(),
                        loc.line(),
                        loc.column()
                    );
                } else {
                    let _ = writeln!(file, "[v{}] panic at <unknown>", env!("CARGO_PKG_VERSION"));
                }
            }
        }
        prev(info);
    }));
}

fn try_install_hwnd_subclass(handle_src: &impl raw_window_handle::HasWindowHandle) -> Option<isize> {
    if let Ok(wh) = handle_src.window_handle()
        && let RawWindowHandle::Win32(h) = wh.as_raw()
    {
        let raw = h.hwnd.get();
        zipcat_sys::install_window_subclass(raw);
        return Some(raw);
    }
    None
}

fn main() -> eframe::Result {
    install_panic_diagnostic_hook();
    let launch = parse_launch_args();

    // Session-local single-instance lock: guarantees at most ONE ZipCat process & System Tray icon.
    // If ZipCat is already open (on the desktop or hidden in the System Tray), forward ANY launch
    // request — Start Menu wakeup, Explorer context-menu actions (`--shell-action`), archive paths,
    // or `magnet:?` / `.torrent` links — directly to the running instance and exit immediately.
    let Some(instance_guard) = zipcat_sys::acquire_single_instance_lock() else {
        if let Some(ipc_msg) = encode_launch_request_for_ipc(&launch) {
            let _ = zipcat_sys::forward_to_running_instance_with_retry(
                &ipc_msg,
                Duration::from_millis(3000),
            );
        }
        return Ok(());
    };

    // Start the single-instance Named Pipe IPC listener BEFORE `eframe` OpenGL/window creation so
    // back-to-back Explorer context-menu or Start Menu invocations never hit a startup blind spot.
    let (ipc_tx, ipc_rx) = mpsc::channel::<String>();
    let ipc_wake_ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));
    let ipc_main_hwnd = Arc::new(AtomicIsize::new(0));
    let ipc_quit_flag = Arc::new(AtomicBool::new(false));
    {
        let wake_bg = Arc::clone(&ipc_wake_ctx);
        let hwnd_bg = Arc::clone(&ipc_main_hwnd);
        let quit_bg = Arc::clone(&ipc_quit_flag);
        zipcat_sys::spawn_ipc_listener(move |payload| {
            let is_quit = payload == "__QUIT_FOR_UPDATE__";
            let _ = ipc_tx.send(payload);
            let raw_hwnd = hwnd_bg.load(Ordering::Acquire);
            if is_quit {
                quit_bg.store(true, Ordering::Release);
                zipcat_sys::request_close_process_windows(&[std::process::id()]);
            } else if raw_hwnd != 0 {
                // Directly restore `SW_HIDE` tray window on Win32 so `winit` resumes pumping frames immediately.
                zipcat_sys::restore_window_from_tray(raw_hwnd);
            }
            if let Ok(guard) = wake_bg.lock()
                && let Some(ref c) = *guard
            {
                c.request_repaint();
            }
        });
    }

    let start_in_background = matches!(launch, LaunchRequest::Background);
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        persistence_path: persistence_path(),
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("ZipCat v{}", env!("CARGO_PKG_VERSION")))
            .with_decorations(false)
            .with_visible(!start_in_background)
            .with_inner_size(DEFAULT_WINDOW_SIZE)
            .with_min_inner_size(MIN_WINDOW_SIZE)
            .with_icon(std::sync::Arc::new(egui::IconData {
                rgba: logo::rgba(64),
                width: 64,
                height: 64,
            })),
        window_builder: Some(Box::new(restore_window_bounds)),
        ..Default::default()
    };

    eframe::run_native(
        "ZipCat",
        options,
        Box::new(move |cc| {
            theme::install_windows_fonts(&cc.egui_ctx);
            if let Ok(mut guard) = ipc_wake_ctx.lock() {
                *guard = Some(cc.egui_ctx.clone());
            }
            let mut app = ZipCatApp::new(
                launch,
                instance_guard,
                ipc_rx,
                Arc::clone(&ipc_main_hwnd),
                Arc::clone(&ipc_quit_flag),
            );
            let ctx_wake = cc.egui_ctx.clone();
            app.tray.set_wake_callback(move || {
                ctx_wake.request_repaint();
            });
            if let Some(raw) = try_install_hwnd_subclass(cc) {
                app.hwnd = raw;
                app.hwnd_subclassed = true;
                app.tray.set_main_hwnd(raw);
                ipc_main_hwnd.store(raw, Ordering::Release);
                if start_in_background {
                    zipcat_sys::hide_window_to_tray(raw);
                }
            }
            app.prefs.theme.apply(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}

impl eframe::App for ZipCatApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        if !self.hwnd_subclassed
            && let Some(raw) = try_install_hwnd_subclass(frame)
        {
            self.hwnd = raw;
            self.hwnd_subclassed = true;
            self.tray.set_main_hwnd(raw);
            self.ipc_main_hwnd
                .store(raw, std::sync::atomic::Ordering::Release);
        }

        let ctx = ui.ctx().clone();
        self.poll_background_tasks(&ctx);

        // System Tray background persistence: intercept OS window close (`Alt+F4` / taskbar close)
        // when `close_to_tray` is enabled unless the user explicitly chose "Quit ZipCat" or an update requested exit.
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested
            && self.prefs.close_to_tray
            && !self.tray.is_quit_requested()
            && !self
                .ipc_quit_flag
                .load(std::sync::atomic::Ordering::Acquire)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_system_tray(&ctx);
            return;
        }

        // Native window minimization/creation can momentarily yield a 0x0 client area;
        // defer layout until positive room is available so grid/table math never underflows.
        let available = ui.available_size();
        if available.x <= 0.0 || available.y <= 0.0 {
            ctx.request_repaint_after(Duration::from_millis(50));
            return;
        }

        // Ensure clicking anywhere inside an unfocused borderless viewport requests OS focus.
        let needs_refocus = ctx.input(|i| !i.focused && i.pointer.any_pressed());
        if needs_refocus {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        let palette = self.prefs.theme.palette();

        // Global Emergency Dismount All shortcut (`Ctrl+Shift+D`) works anytime
        let mut emergency_dismount = false;
        ctx.input_mut(|i| {
            if i.consume_key(
                egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
                egui::Key::D,
            ) {
                emergency_dismount = true;
            }
        });
        if emergency_dismount {
            self.emergency_dismount_all_vc();
        }

        // Keyboard shortcuts when no modal dialog is open
        let modal_open = self.compress_modal.open
            || self.extract_modal.open
            || self.encrypt_modal.open
            || self.unlock_modal.is_some()
            || self.settings_open
            || self.site_modal.open
            || self.host_key_modal.is_some()
            || self.vault_modal.open
            || self.remote_mkdir_modal.is_some()
            || self.vc_modal.open
            || self.vc_mkdir_modal.is_some()
            || self.dl_ui.any_modal_open();

        // Query `egui_wants_keyboard_input()` OUTSIDE `ctx.input_mut(...)`.
        let wants_kb = ctx.egui_wants_keyboard_input();

        if !modal_open {
            // Global `Ctrl+J` toggles the Downloads & BitTorrent workspace section
            let mut toggle_downloads = false;
            ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::J) {
                    toggle_downloads = true;
                }
            });
            if toggle_downloads {
                self.downloads_view_active = !self.downloads_view_active;
            }
        }

        if !modal_open && !self.downloads_view_active {
            // Windows File Explorer address bar shortcuts (`Ctrl+L`, `Alt+D`, `F4`)
            let mut focus_addr = false;
            ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::L)
                    || i.consume_key(egui::Modifiers::ALT, egui::Key::D)
                    || (!wants_kb && i.consume_key(egui::Modifiers::NONE, egui::Key::F4))
                {
                    focus_addr = true;
                }
            });
            if focus_addr {
                self.active_pane_mut().begin_address_edit();
            }
        }

        if !modal_open && !wants_kb && !self.downloads_view_active {
            let mut nav_up = false;
            let mut refresh = false;
            let mut dual_move = false;
            let mut new_tab = false;
            let mut close_tab = false;
            let mut new_arch = false;
            let mut open_remote = false;
            let mut open_vc = false;
            let mut select_all = false;
            let mut del_sel = false;

            ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::NONE, egui::Key::Backspace) {
                    nav_up = true;
                }
                if i.consume_key(egui::Modifiers::NONE, egui::Key::F5) {
                    refresh = true;
                }
                if i.consume_key(egui::Modifiers::NONE, egui::Key::F6) {
                    dual_move = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::T) {
                    new_tab = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::W) {
                    close_tab = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::N) {
                    new_arch = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::K) {
                    open_remote = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::M) {
                    open_vc = true;
                }
                if i.consume_key(egui::Modifiers::COMMAND, egui::Key::A) {
                    select_all = true;
                }
                if i.consume_key(egui::Modifiers::NONE, egui::Key::Delete) {
                    del_sel = true;
                }
            });

            let is_sec = self.prefs.dual_pane && self.secondary_focused;
            if nav_up {
                self.navigate_pane_up(is_sec);
            }
            if refresh {
                self.refresh_pane(is_sec);
                self.sync_inspector();
            }
            if dual_move && self.prefs.dual_pane {
                self.execute_dual_pane_transfer(is_sec, true);
            }
            if new_tab {
                self.add_new_tab();
            }
            if close_tab {
                let idx = self.active_tab_index();
                self.close_tab(idx);
            }
            if new_arch {
                self.open_compress_dialog_for_selection(false);
            }
            if open_remote {
                self.open_site_manager();
            }
            if open_vc {
                self.open_vc_manager(vc_modals_ui::VcModalTab::Mount, None, is_sec);
            }
            if select_all {
                self.select_all_in_active_pane();
            }
            if del_sel {
                self.delete_selected_in_active_pane();
            }
        }

        // Drag-and-drop files/archives from Windows Explorer into Local, Archive, or Remote pane
        // (ignoring self-drops immediately after an outbound OLE drag from ZipCat).
        let self_drop_suppressed = self
            .suppress_self_drop_until
            .is_some_and(|until| Instant::now() < until);
        let dropped: Vec<PathBuf> = if self_drop_suppressed {
            Vec::new()
        } else {
            ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| {
                        let p = f.path();
                        (!p.as_os_str().is_empty()).then(|| p.to_path_buf())
                    })
                    .collect()
            })
        };
        if !dropped.is_empty() {
            if dropped.len() == 1
                && dropped[0]
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("torrent"))
            {
                self.handle_incoming_download_arg(dropped[0].display().to_string());
            } else if let PaneLocation::Remote {
                session_id,
                remote_dir,
                ..
            } = &self.active_pane().location
            {
                if let Some(conn) = self.net.get_connection(*session_id) {
                    let dst = remote_dir.clone();
                    self.prefs.show_transfer_drawer = true;
                    self.net.transfers.enqueue(TransferRequest::Upload {
                        conn,
                        local_paths: dropped,
                        remote_dest_dir: dst,
                        conflict: self.prefs.transfer_conflict_policy,
                    });
                }
            } else if let PaneLocation::VeraCrypt {
                mount_id, vc_dir, ..
            } = &self.active_pane().location
            {
                let mid = *mount_id;
                let dst = vc_dir.clone();
                if dropped.len() == 1 && zipcat_vc::is_veracrypt_extension(&dropped[0]) {
                    let is_sec = self.prefs.dual_pane && self.secondary_focused;
                    self.open_vc_manager(
                        vc_modals_ui::VcModalTab::Mount,
                        Some(dropped[0].clone()),
                        is_sec,
                    );
                } else {
                    self.transfer_local_into_vc(dropped, mid, dst, false);
                }
            } else if dropped.len() == 1 && dropped[0].is_dir() {
                self.active_pane_mut()
                    .navigate_local(dropped[0].clone(), true);
                self.sync_inspector();
            } else if dropped.len() == 1 && ArchiveFormat::from_path(&dropped[0]).is_some() {
                let is_sec = self.prefs.dual_pane && self.secondary_focused;
                self.try_enter_archive(dropped[0].clone(), None, is_sec);
            } else if dropped.len() == 1 && zipcat_vc::is_veracrypt_extension(&dropped[0]) {
                let is_sec = self.prefs.dual_pane && self.secondary_focused;
                self.open_vc_manager(
                    vc_modals_ui::VcModalTab::Mount,
                    Some(dropped[0].clone()),
                    is_sec,
                );
            } else if let PaneLocation::Archive {
                archive_path,
                subpath,
                passphrase,
                ..
            } = &self.active_pane().location
            {
                let arch = archive_path.clone();
                let sub = subpath.clone();
                let pw = passphrase.clone();
                self.transfer_local_into_archive(dropped, arch, sub, pw);
            } else {
                self.open_compress_dialog_for_selection(false);
                self.compress_modal.inputs = dropped;
            }
        }

        // Chrome & Panels (Order matters in egui: Top/Bottom -> Left/Right -> Central)
        chrome::render_titlebar(ui, &ctx, self, &palette);
        chrome::render_action_ribbon(ui, &ctx, self, &palette);
        chrome::render_statusbar(ui, self, &palette);
        transfer_ui::render_transfer_drawer(ui, self, &palette);
        chrome::render_sidebar(ui, self, &palette);
        if self.downloads_view_active {
            downloads_ui::render_downloads_workspace(ui, self, &palette);
        } else {
            inspector_ui::render_inspector(ui, &ctx, self, &palette);
            pane_ui::render_workspace(ui, self, &palette);
        }
        modals_ui::render_modals_and_toast(&ctx, self, &palette);
        chrome::window_border_and_resize(&ctx, &palette);

        // Trigger any deferred Win32 OLE outbound drag cleanly outside egui layout borrows
        self.run_pending_outbound_drag(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.tray.shutdown();
        self.vc.dismount_all();
        zipcat_sys::cleanup_stale_drag_temp_dirs();
        if let Some(mut guard) = self.single_instance_guard.take() {
            guard.release();
        }
    }
}
