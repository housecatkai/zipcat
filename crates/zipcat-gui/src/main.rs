#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;
mod inspector_ui;
mod logo;
mod modals_ui;
mod net_modals_ui;
mod pane_ui;
mod state;
mod theme;
mod transfer_ui;

use std::path::PathBuf;

use eframe::egui;
use zipcat_core::ArchiveFormat;
use zipcat_net::TransferRequest;

use crate::state::{PaneLocation, ZipCatApp, parse_launch_args};

const DEFAULT_WINDOW_SIZE: egui::Vec2 = egui::vec2(1240.0, 760.0);
const MIN_WINDOW_SIZE: egui::Vec2 = egui::vec2(840.0, 520.0);

fn main() -> eframe::Result {
    let launch = parse_launch_args();
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("ZipCat v{}", env!("CARGO_PKG_VERSION")))
            .with_decorations(false)
            .with_inner_size(DEFAULT_WINDOW_SIZE)
            .with_min_inner_size(MIN_WINDOW_SIZE)
            .with_icon(std::sync::Arc::new(egui::IconData {
                rgba: logo::rgba(64),
                width: 64,
                height: 64,
            })),
        ..Default::default()
    };

    eframe::run_native(
        "ZipCat",
        options,
        Box::new(move |cc| {
            theme::install_windows_fonts(&cc.egui_ctx);
            let app = ZipCatApp::new(launch);
            app.prefs.theme.apply(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}

impl eframe::App for ZipCatApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_tasks(ctx);

        let palette = self.prefs.theme.palette();

        // Keyboard shortcuts when no modal text box is actively capturing keys
        let modal_open = self.compress_modal.open
            || self.extract_modal.open
            || self.encrypt_modal.open
            || self.unlock_modal.is_some()
            || self.settings_open
            || self.site_modal.open
            || self.host_key_modal.is_some()
            || self.vault_modal.open
            || self.remote_mkdir_modal.is_some();

        // Query `wants_keyboard_input()` OUTSIDE `ctx.input_mut(...)` — calling `ctx.*`
        // inside `ctx.input_mut` re-enters `egui::Context`'s internal RwLock and deadlocks!
        let wants_kb = ctx.wants_keyboard_input();

        if !modal_open {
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

        if !modal_open && !wants_kb {
            let mut nav_up = false;
            let mut refresh = false;
            let mut dual_move = false;
            let mut new_tab = false;
            let mut close_tab = false;
            let mut new_arch = false;
            let mut open_remote = false;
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
                let idx = self.active_tab;
                self.close_tab(idx);
            }
            if new_arch {
                self.open_compress_dialog_for_selection(false);
            }
            if open_remote {
                self.open_site_manager();
            }
            if del_sel {
                self.delete_selected_in_active_pane();
            }
        }

        // Drag-and-drop files/archives from Windows Explorer into Local, Archive, or Remote pane
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            if let PaneLocation::Remote {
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
            } else if dropped.len() == 1 && dropped[0].is_dir() {
                self.active_pane_mut()
                    .navigate_local(dropped[0].clone(), true);
                self.sync_inspector();
            } else if dropped.len() == 1 && ArchiveFormat::from_path(&dropped[0]).is_some() {
                let is_sec = self.prefs.dual_pane && self.secondary_focused;
                self.try_enter_archive(dropped[0].clone(), None, is_sec);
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
        chrome::render_titlebar(ctx, self, &palette);
        chrome::render_action_ribbon(ctx, self, &palette);
        chrome::render_statusbar(ctx, self, &palette);
        transfer_ui::render_transfer_drawer(ctx, self, &palette);
        chrome::render_sidebar(ctx, self, &palette);
        inspector_ui::render_inspector(ctx, self, &palette);
        pane_ui::render_workspace(ctx, self, &palette);
        modals_ui::render_modals_and_toast(ctx, self, &palette);
        chrome::window_border_and_resize(ctx, &palette);
    }
}
