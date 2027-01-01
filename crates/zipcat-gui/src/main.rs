#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;
mod inspector_ui;
mod logo;
mod modals_ui;
mod pane_ui;
mod state;
mod theme;

use std::path::PathBuf;

use eframe::egui;
use zipcat_core::{ArchiveFormat, RELEASE_CHANNEL};

use crate::state::{PaneLocation, ZipCatApp};

const DEFAULT_WINDOW_SIZE: egui::Vec2 = egui::vec2(1220.0, 740.0);
const MIN_WINDOW_SIZE: egui::Vec2 = egui::vec2(820.0, 500.0);

fn main() -> eframe::Result {
    let initial_path = std::env::args_os().nth(1).map(PathBuf::from);
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "ZipCat v{} ({RELEASE_CHANNEL})",
                env!("CARGO_PKG_VERSION")
            ))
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
            let app = ZipCatApp::new(initial_path);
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
            || self.settings_open;

        if !modal_open && !ctx.wants_keyboard_input() {
            let mut nav_up = false;
            let mut refresh = false;
            let mut new_tab = false;
            let mut close_tab = false;
            let mut new_arch = false;
            let mut del_sel = false;

            ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::NONE, egui::Key::Backspace) {
                    nav_up = true;
                }
                if i.consume_key(egui::Modifiers::NONE, egui::Key::F5) {
                    refresh = true;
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
                if i.consume_key(egui::Modifiers::NONE, egui::Key::Delete) {
                    del_sel = true;
                }
            });

            if nav_up {
                self.active_pane_mut().navigate_up();
                self.sync_inspector();
            }
            if refresh {
                self.active_pane_mut().refresh();
                self.sync_inspector();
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
            if del_sel {
                self.delete_selected_in_active_pane();
            }
        }

        // Bonus convenience: dropping files/archives from Windows Explorer still works!
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            if dropped.len() == 1 && dropped[0].is_dir() {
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
        chrome::render_sidebar(ctx, self, &palette);
        inspector_ui::render_inspector(ctx, self, &palette);
        pane_ui::render_workspace(ctx, self, &palette);
        modals_ui::render_modals_and_toast(ctx, self, &palette);
        chrome::window_border_and_resize(ctx, &palette);
    }
}
