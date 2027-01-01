#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;

use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};
use zipcat_core::archive::{extract_archive, list_archive, num_threads, test_archive};
use zipcat_core::crypto::Passphrase;
use zipcat_core::updater::{UpdateEvent, spawn_auto_update};
use zipcat_core::{ArchiveSummary, RELEASE_CHANNEL};

use crate::theme::AppTheme;

fn main() -> eframe::Result {
    let initial_archive = std::env::args_os().nth(1).map(PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "ZipCat v{} ({RELEASE_CHANNEL})",
                env!("CARGO_PKG_VERSION")
            ))
            .with_inner_size([1120.0, 700.0])
            .with_min_inner_size([720.0, 460.0]),
        ..Default::default()
    };

    eframe::run_native(
        "ZipCat",
        options,
        Box::new(move |cc| {
            theme::install_windows_fonts(&cc.egui_ctx);
            let mut app = ZipCatApp::default();
            app.theme.apply(&cc.egui_ctx);
            if let Some(path) = initial_archive {
                app.open_archive(path);
            }
            Ok(Box::new(app))
        }),
    )
}

struct ZipCatApp {
    theme: AppTheme,
    archive_path: Option<PathBuf>,
    summary: Option<ArchiveSummary>,
    filter: String,
    password_input: String,
    selected_index: Option<usize>,
    show_inspector: bool,
    status_message: String,
    update_rx: Option<Receiver<UpdateEvent>>,
    update_banner: Option<String>,
}

impl Default for ZipCatApp {
    fn default() -> Self {
        Self {
            theme: AppTheme::Dark,
            archive_path: None,
            summary: None,
            filter: String::new(),
            password_input: String::new(),
            selected_index: None,
            show_inspector: true,
            status_message: format!(
                "Drop any .7z, .zip, .tar, .tar.gz, or .tar.zst archive onto this window · {} threads ready",
                num_threads()
            ),
            update_rx: Some(spawn_auto_update(env!("CARGO_PKG_VERSION"))),
            update_banner: None,
        }
    }
}

impl ZipCatApp {
    fn open_archive(&mut self, path: PathBuf) {
        let pw = if self.password_input.is_empty() {
            None
        } else {
            Some(Passphrase::new(self.password_input.clone()))
        };
        match list_archive(&path, pw.as_ref()) {
            Ok(summary) => {
                self.status_message = format!(
                    "Opened {} ({} entries)",
                    path.display(),
                    summary.entries.len()
                );
                self.archive_path = Some(path);
                self.selected_index = (!summary.entries.is_empty()).then_some(0);
                self.summary = Some(summary);
            }
            Err(err) => {
                self.status_message = format!("Failed to open {}: {err}", path.display());
            }
        }
    }
}

impl eframe::App for ZipCatApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Poll silent background auto-updater without blocking the UI
        if let Some(rx) = &self.update_rx {
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UpdateEvent::Checking => {}
                    UpdateEvent::UpToDate | UpdateEvent::Failed(_) => {
                        finished = true;
                    }
                    UpdateEvent::Downloading { version } => {
                        self.update_banner =
                            Some(format!("Downloading ZipCat {version} update…"));
                        ctx.request_repaint();
                    }
                    UpdateEvent::Installing { version } => {
                        self.update_banner = Some(format!(
                            "Installing ZipCat {version} — restarting automatically…"
                        ));
                        finished = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
            if finished {
                self.update_rx = None;
            }
        }

        // Handle drag-and-drop archive opening
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(path) = dropped.into_iter().next() {
            self.open_archive(path);
        }

        // Top Action Ribbon
        egui::TopBottomPanel::top("ribbon").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("ZipCat").size(15.0).strong());
                egui::Frame::new()
                    .fill(theme::ACCENT.gamma_multiply(0.18))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(egui::Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "v{} {RELEASE_CHANNEL}",
                                env!("CARGO_PKG_VERSION")
                            ))
                            .size(11.0)
                            .strong()
                            .color(theme::ACCENT),
                        );
                    });

                ui.separator();

                if theme::primary_button(ui, "Extract").clicked() {
                    if let Some(path) = &self.archive_path {
                        let dest = path.with_extension("");
                        let pw = (!self.password_input.is_empty())
                            .then(|| Passphrase::new(self.password_input.clone()));
                        match extract_archive(path, &dest, pw.as_ref()) {
                            Ok(n) => {
                                self.status_message =
                                    format!("Extracted {n} file(s) to {}", dest.display());
                            }
                            Err(e) => {
                                self.status_message = format!("Extract failed: {e}");
                            }
                        }
                    } else {
                        self.status_message = "Open or drop an archive first.".to_owned();
                    }
                }

                if ui.button("Test Integrity").clicked()
                    && let Some(path) = &self.archive_path
                {
                    let pw = (!self.password_input.is_empty())
                        .then(|| Passphrase::new(self.password_input.clone()));
                    match test_archive(path, pw.as_ref()) {
                        Ok(n) => {
                            self.status_message = format!("Integrity OK — verified {n} entries.");
                        }
                        Err(e) => {
                            self.status_message = format!("Integrity check failed: {e}");
                        }
                    }
                }

                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Filter files…")
                        .desired_width(180.0),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(format!("Theme: {}", self.theme.label()))
                        .clicked()
                    {
                        self.theme = self.theme.next();
                        self.theme.apply(ctx);
                    }
                    if ui.button("Inspector").clicked() {
                        self.show_inspector = !self.show_inspector;
                    }
                });
            });
            ui.add_space(4.0);
        });

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("statusbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(banner) = &self.update_banner {
                    ui.label(RichText::new(banner).strong().color(theme::ACCENT));
                } else {
                    ui.weak(&self.status_message);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak(format!("{} threads", num_threads()));
                });
            });
        });

        // Right Inspector
        if self.show_inspector {
            egui::SidePanel::right("inspector")
                .default_width(270.0)
                .show(ctx, |ui| {
                    ui.add_space(6.0);
                    ui.heading("Inspector");
                    ui.separator();
                    if let (Some(summary), Some(idx)) = (&self.summary, self.selected_index) {
                        if let Some(entry) = summary.entries.get(idx) {
                            ui.strong(&entry.path);
                            ui.add_space(4.0);
                            ui.label(format!("Size: {} bytes", entry.size));
                            ui.label(format!("Packed: {} bytes", entry.packed_size));
                            ui.label(format!("Method: {}", entry.method));
                            ui.label(format!(
                                "Encrypted: {}",
                                if entry.encrypted { "AES-256" } else { "No" }
                            ));
                            if let Some(crc) = entry.crc32 {
                                ui.label(format!("CRC32: {crc:08X}"));
                            }
                        }
                    } else {
                        ui.weak("Select an entry to view properties and checksums.");
                    }
                });
        }

        // Central Archive File Table
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(summary) = &self.summary {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(summary.format.display_name())
                            .strong()
                            .color(theme::ACCENT),
                    );
                    ui.separator();
                    ui.label(format!(
                        "{} entries · {:.1}% ratio",
                        summary.entries.len(),
                        summary.ratio_percent()
                    ));
                    if summary.encrypted {
                        ui.separator();
                        ui.label(
                            RichText::new(if summary.headers_encrypted {
                                "AES-256 · Filenames Encrypted"
                            } else {
                                "AES-256 Encrypted"
                            })
                            .color(theme::PURPLE),
                        );
                    }
                });
                ui.separator();

                let filter = self.filter.to_lowercase();
                let filtered: Vec<(usize, &_)> = summary
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| filter.is_empty() || e.path.to_lowercase().contains(&filter))
                    .collect();

                TableBuilder::new(ui)
                    .striped(true)
                    .column(Column::remainder().at_least(220.0))
                    .column(Column::auto().at_least(90.0))
                    .column(Column::auto().at_least(90.0))
                    .column(Column::auto().at_least(80.0))
                    .header(24.0, |mut header| {
                        header.col(|ui| {
                            ui.strong("Name");
                        });
                        header.col(|ui| {
                            ui.strong("Size");
                        });
                        header.col(|ui| {
                            ui.strong("Packed");
                        });
                        header.col(|ui| {
                            ui.strong("Method");
                        });
                    })
                    .body(|mut body| {
                        for (orig_idx, entry) in filtered {
                            body.row(24.0, |mut row| {
                                row.col(|ui| {
                                    let selected = self.selected_index == Some(orig_idx);
                                    if ui.selectable_label(selected, &entry.path).clicked() {
                                        self.selected_index = Some(orig_idx);
                                    }
                                });
                                row.col(|ui| {
                                    ui.label(entry.size.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(entry.packed_size.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(&entry.method);
                                });
                            });
                        }
                    });
            } else {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(120.0);
                        ui.heading("Drop an archive here to open");
                        ui.add_space(6.0);
                        ui.weak("Supports .7z, .zip, .tar, .tar.gz, and .tar.zst");
                    });
                });
            }
        });
    }
}
