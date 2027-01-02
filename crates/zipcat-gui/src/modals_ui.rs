//! Modals matching `mockup/zipcat-mockup.html`:
//! - Compress / Create Archive Modal
//! - Extract Archive Modal
//! - Archive Encryption Settings Modal
//! - Unlock Encrypted Archive Modal
//! - Settings Modal
//! - Bottom-right floating Toast notification.

use eframe::egui::{self, Align, Color32, Id, Layout, Margin, Order, RichText, Stroke, Ui, Vec2};
use zipcat_core::archive::num_threads;
use zipcat_core::crypto::Passphrase;
use zipcat_core::{ArchiveFormat, CompressionLevel, OverwriteMode};

use crate::logo;
use crate::state::{UnlockFollowUp, ZipCatApp};
use crate::theme::{self, ACCENT, GREEN, Palette, WARN, icon};

pub fn render_modals_and_toast(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    // Render AT MOST ONE `egui::Modal` per frame in strict priority order so two modal
    // backdrops never stack and fight over `egui` keyboard focus layer ownership.
    if crate::net_modals_ui::render_top_priority_network_modal(ctx, app, p) {
        render_toast(ctx, app, p);
        return;
    }
    if crate::vc_modals_ui::render_top_priority_vc_modal(ctx, app, p) {
        render_toast(ctx, app, p);
        return;
    }
    if crate::downloads_ui::render_top_priority_downloads_modal(ctx, app, p) {
        render_toast(ctx, app, p);
        return;
    }
    if app.unlock_modal.is_some() {
        render_unlock_modal(ctx, app, p);
    } else if app.vc_modal.open {
        crate::vc_modals_ui::render_vc_manager_modal(ctx, app, p);
    } else if app.site_modal.open {
        crate::net_modals_ui::render_site_manager_modal(ctx, app, p);
    } else if app.compress_modal.open {
        render_compress_modal(ctx, app, p);
    } else if app.extract_modal.open {
        render_extract_modal(ctx, app, p);
    } else if app.encrypt_modal.open {
        render_encrypt_modal(ctx, app, p);
    } else if app.settings_open {
        render_settings_modal(ctx, app, p);
    }
    render_toast(ctx, app, p);
}

fn modal_frame(p: &Palette) -> egui::Frame {
    theme::modal_frame(p)
}

fn modal_header(ui: &mut Ui, leading_icon: Option<(char, Color32)>, title: &str, p: &Palette) -> bool {
    theme::modal_header(ui, leading_icon, title, p)
}

// ============================================================================
// 1. Compress / Create Archive Modal
// ============================================================================

fn render_compress_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut start_compress = false;
    let max_threads = num_threads().max(1);
    let modal_w = theme::modal_width(ctx, 510.0);
    let label_w = (modal_w * 0.24).clamp(96.0, 122.0);
    let field_w = (modal_w - label_w - 14.0).max(170.0);

    let modal = egui::Modal::new(Id::unique("compress_modal"))
        .frame(modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if modal_header(ui, Some((icon::ARCHIVE, ACCENT)), "Compress / Create Archive", p) {
                app.compress_modal.open = false;
            }

            // Selected input files summary + Add Files button
            egui::Frame::new()
                .fill(p.faint_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let summary = if app.compress_modal.inputs.is_empty() {
                            "No files selected yet — pick files or a folder:".to_owned()
                        } else if app.compress_modal.inputs.len() == 1 {
                            format!("Source: {}", app.compress_modal.inputs[0].display())
                        } else {
                            format!("Source: {} items selected", app.compress_modal.inputs.len())
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(summary).size(12.0).color(p.text_secondary),
                            )
                            .truncate(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("+ Folder").clicked()
                                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                            {
                                app.compress_modal.inputs.push(dir);
                            }
                            if ui.small_button("+ Files").clicked()
                                && let Some(files) = rfd::FileDialog::new().pick_files()
                            {
                                app.compress_modal.inputs.extend(files);
                            }
                        });
                    });
                });

            egui::ScrollArea::vertical()
                .id_salt("compress_modal_scroll")
                .max_height(theme::modal_max_body_height(ctx, 180.0))
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 10.0;

                    egui::Grid::new("compress_form_grid")
                        .num_columns(2)
                        .spacing([12.0, 9.0])
                        .min_col_width(label_w)
                        .show(ui, |ui| {
                            ui.label(RichText::new("Archive Name").color(p.text_secondary));
                            ui.horizontal(|ui| {
                                let name_w = (field_w - 78.0).max(110.0);
                                ui.add_sized(
                                    [name_w, 28.0],
                                    egui::TextEdit::singleline(
                                        &mut app.compress_modal.archive_name,
                                    )
                                    .id(Id::unique("compress_archive_name_input")),
                                );
                                if ui.add_sized([72.0, 28.0], egui::Button::new("Folder…")).clicked()
                                    && let Some(dir) = rfd::FileDialog::new()
                                        .set_directory(&app.compress_modal.dest_dir)
                                        .pick_folder()
                                {
                                    app.compress_modal.dest_dir = dir;
                                }
                            });
                            ui.end_row();

                            ui.label(RichText::new("Format").color(p.text_secondary));
                            let prev_fmt = app.compress_modal.format;
                            egui::ComboBox::from_id_salt("comp_format_combo")
                                .width(field_w)
                                .selected_text(app.compress_modal.format.display_name())
                                .show_ui(ui, |ui| {
                                    for fmt in ArchiveFormat::ALL {
                                        ui.selectable_value(
                                            &mut app.compress_modal.format,
                                            fmt,
                                            fmt.display_name(),
                                        );
                                    }
                                });
                            if app.compress_modal.format != prev_fmt {
                                update_archive_extension(
                                    &mut app.compress_modal.archive_name,
                                    app.compress_modal.format,
                                );
                                app.compress_modal.encrypt_filenames =
                                    app.compress_modal.format.supports_filename_encryption();
                            }
                            ui.end_row();

                            ui.label(RichText::new("Compression").color(p.text_secondary));
                            ui.horizontal(|ui| {
                                ui.spacing_mut().slider_width = (field_w - 78.0).max(95.0);
                                ui.add(
                                    egui::Slider::new(&mut app.compress_modal.level_idx, 0..=4)
                                        .show_value(false),
                                );
                                let lvl = CompressionLevel::ALL
                                    .get(app.compress_modal.level_idx)
                                    .copied()
                                    .unwrap_or_default();
                                ui.label(RichText::new(lvl.label()).strong().color(p.text_primary));
                            });
                            ui.end_row();

                            ui.label(RichText::new("CPU Threads").color(p.text_secondary));
                            ui.horizontal(|ui| {
                                ui.spacing_mut().slider_width = (field_w - 78.0).max(95.0);
                                ui.add(
                                    egui::Slider::new(
                                        &mut app.compress_modal.threads,
                                        1..=max_threads,
                                    )
                                    .show_value(false),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} threads",
                                        app.compress_modal.threads
                                    ))
                                    .strong()
                                    .color(p.text_primary),
                                );
                            });
                            ui.end_row();

                            ui.label(RichText::new("Split Volumes").color(p.text_secondary));
                            let split_labels = [
                                "Single file (no split)",
                                "100 MiB parts (.001, .002…)",
                                "700 MiB parts (CD)",
                                "4 GiB parts (FAT32)",
                            ];
                            egui::ComboBox::from_id_salt("comp_split_combo")
                                .width(field_w)
                                .selected_text(split_labels[app.compress_modal.split_choice])
                                .show_ui(ui, |ui| {
                                    for (idx, lbl) in split_labels.iter().enumerate() {
                                        ui.selectable_value(
                                            &mut app.compress_modal.split_choice,
                                            idx,
                                            *lbl,
                                        );
                                    }
                                });
                            ui.end_row();
                        });

                    // AES-256 Encryption Box
                    let fmt = app.compress_modal.format;
                    egui::Frame::new()
                        .fill(p.faint_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_surf))
                        .corner_radius(theme::SURFACE_RADIUS)
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 7.0;

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("AES-256 Encryption")
                                        .size(12.5)
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let (hint, col) = if fmt.supports_filename_encryption() {
                                        ("Content + filenames", GREEN)
                                    } else if fmt.supports_encryption() {
                                        ("File data only (use .7z for names)", WARN)
                                    } else {
                                        ("Switch to .7z or .zip", WARN)
                                    };
                                    ui.label(RichText::new(hint).size(11.0).color(col));
                                });
                            });

                            ui.add_enabled_ui(fmt.supports_encryption(), |ui| {
                                ui.horizontal(|ui| {
                                    let pw_w = (ui.available_width() - 62.0).max(120.0);
                                    let pw_edit = ui.add_sized(
                                        [pw_w, 28.0],
                                        egui::TextEdit::singleline(
                                            &mut app.compress_modal.password,
                                        )
                                        .id(Id::unique("compress_pw_input"))
                                        .password(!app.compress_modal.show_password)
                                        .hint_text(
                                            "Passphrase (optional — leave blank for unencrypted)…",
                                        ),
                                    );
                                    if app.compress_modal.focus_password {
                                        pw_edit.request_focus();
                                        app.compress_modal.focus_password = false;
                                    }
                                    let toggle_lbl = if app.compress_modal.show_password {
                                        "Hide"
                                    } else {
                                        "Show"
                                    };
                                    if ui
                                        .add_sized([54.0, 28.0], egui::Button::new(toggle_lbl))
                                        .clicked()
                                    {
                                        app.compress_modal.show_password =
                                            !app.compress_modal.show_password;
                                    }
                                });

                                ui.add_enabled(
                                    fmt.supports_filename_encryption(),
                                    egui::Checkbox::new(
                                        &mut app.compress_modal.encrypt_filenames,
                                        "Encrypt file names (headers) — hides file list without password",
                                    ),
                                );
                            });
                        });
                });

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, true, Some(icon::ARCHIVE), "Create Archive").clicked()
                {
                    start_compress = true;
                }
                if ui.button("Cancel").clicked() {
                    app.compress_modal.open = false;
                }
            });
        });

    if modal.should_close() {
        app.compress_modal.open = false;
    }
    if start_compress {
        app.spawn_compress_job();
    }
}

fn update_archive_extension(name: &mut String, fmt: ArchiveFormat) {
    let base = name
        .trim_end_matches(".tar.zst")
        .trim_end_matches(".tar.gz")
        .trim_end_matches(".tzst")
        .trim_end_matches(".tgz")
        .trim_end_matches(".7z")
        .trim_end_matches(".zip")
        .trim_end_matches(".tar")
        .to_owned();
    let stem = if base.is_empty() { "archive" } else { &base };
    *name = format!("{stem}.{}", fmt.extension());
}

// ============================================================================
// 2. Extract Archive Modal
// ============================================================================

fn render_extract_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut start_extract = false;
    let modal_w = theme::modal_width(ctx, 500.0);
    let label_w = (modal_w * 0.22).clamp(92.0, 114.0);
    let field_w = (modal_w - label_w - 14.0).max(170.0);

    let modal = egui::Modal::new(Id::unique("extract_modal"))
        .frame(modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if modal_header(ui, Some((icon::EXTRACT, ACCENT)), "Extract Archive", p) {
                app.extract_modal.open = false;
            }

            egui::Grid::new("extract_form_grid")
                .num_columns(2)
                .spacing([12.0, 9.0])
                .min_col_width(label_w)
                .show(ui, |ui| {
                    ui.label(RichText::new("Destination").color(p.text_secondary));
                    ui.horizontal(|ui| {
                        let dest_w = (field_w - 78.0).max(110.0);
                        ui.add_sized(
                            [dest_w, 28.0],
                            egui::TextEdit::singleline(&mut app.extract_modal.dest_dir)
                                .id(Id::unique("extract_dest_dir_input")),
                        );
                        if ui.add_sized([72.0, 28.0], egui::Button::new("Browse…")).clicked()
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            app.extract_modal.dest_dir = dir.display().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Overwrite").color(p.text_secondary));
                    egui::ComboBox::from_id_salt("ext_overwrite_combo")
                        .width(field_w)
                        .selected_text(app.extract_modal.overwrite.label())
                        .show_ui(ui, |ui| {
                            for mode in OverwriteMode::ALL {
                                ui.selectable_value(
                                    &mut app.extract_modal.overwrite,
                                    mode,
                                    mode.label(),
                                );
                            }
                        });
                    ui.end_row();

                    ui.label(RichText::new("Passphrase").color(p.text_secondary));
                    ui.add_sized(
                        [field_w, 28.0],
                        egui::TextEdit::singleline(&mut app.extract_modal.password)
                            .id(Id::unique("extract_pw_input"))
                            .password(true)
                            .hint_text("Required only if archive is encrypted"),
                    );
                    ui.end_row();
                });

            egui::Frame::new()
                .fill(p.faint_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::SURFACE_RADIUS)
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 6.0;

                    if !app.extract_modal.selected_paths.is_empty() {
                        ui.checkbox(
                            &mut app.extract_modal.selected_only,
                            format!(
                                "Extract only checked items ({} selected)",
                                app.extract_modal.selected_paths.len()
                            ),
                        );
                    }
                    ui.checkbox(
                        &mut app.extract_modal.open_folder_after,
                        "Open destination folder after extraction",
                    );
                    ui.checkbox(
                        &mut app.extract_modal.preserve_motw,
                        "Preserve Windows Mark-of-the-Web (Zone.Identifier)",
                    );
                });

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, true, Some(icon::EXTRACT), "Extract").clicked() {
                    start_extract = true;
                }
                if ui.button("Cancel").clicked() {
                    app.extract_modal.open = false;
                }
            });
        });

    if modal.should_close() {
        app.extract_modal.open = false;
    }
    if start_extract {
        app.spawn_extract_job();
    }
}

// ============================================================================
// 3. Archive Encryption Settings Modal
// ============================================================================

fn render_encrypt_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut apply_clicked = false;
    let modal_w = theme::modal_width(ctx, 490.0);
    let label_w = (modal_w * 0.25).clamp(100.0, 122.0);
    let field_w = (modal_w - label_w - 14.0).max(170.0);

    let modal = egui::Modal::new(Id::unique("encrypt_modal"))
        .frame(modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if modal_header(ui, Some((icon::LOCK, theme::PURPLE)), "Archive Encryption Settings", p) {
                app.encrypt_modal.open = false;
            }

            egui::Frame::new()
                .fill(p.faint_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::SURFACE_RADIUS)
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(
                            "Protect both file data and directory filenames with AES-256. Without the passphrase, even the list of files inside this archive cannot be read.",
                        )
                        .size(12.0)
                        .color(p.text_secondary),
                    );
                });

            egui::Grid::new("encrypt_form_grid")
                .num_columns(2)
                .spacing([12.0, 9.0])
                .min_col_width(label_w)
                .show(ui, |ui| {
                    ui.label(RichText::new("Cipher").color(p.text_secondary));
                    let cipher_lbl = if app.encrypt_modal.use_7z_format {
                        "AES-256-CBC + SHA-256 KDF (7-Zip Standard)"
                    } else {
                        "WinZip AES-256 (ZIP Compatible)"
                    };
                    egui::ComboBox::from_id_salt("enc_cipher_combo")
                        .width(field_w)
                        .selected_text(cipher_lbl)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut app.encrypt_modal.use_7z_format,
                                true,
                                "AES-256-CBC + SHA-256 KDF (7-Zip Standard)",
                            );
                            ui.selectable_value(
                                &mut app.encrypt_modal.use_7z_format,
                                false,
                                "WinZip AES-256 (ZIP Compatible)",
                            );
                        });
                    ui.end_row();

                    ui.label(RichText::new("New Passphrase").color(p.text_secondary));
                    ui.add_sized(
                        [field_w, 28.0],
                        egui::TextEdit::singleline(&mut app.encrypt_modal.new_password)
                            .id(Id::unique("encrypt_new_pw_input"))
                            .password(true)
                            .hint_text("Enter strong passphrase…"),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Confirm").color(p.text_secondary));
                    ui.add_sized(
                        [field_w, 28.0],
                        egui::TextEdit::singleline(&mut app.encrypt_modal.confirm_password)
                            .id(Id::unique("encrypt_confirm_pw_input"))
                            .password(true)
                            .hint_text("Re-enter passphrase…"),
                    );
                    ui.end_row();
                });

            if !app.encrypt_modal.use_7z_format {
                app.encrypt_modal.encrypt_filenames = false;
            }
            ui.add_enabled(
                app.encrypt_modal.use_7z_format,
                egui::Checkbox::new(
                    &mut app.encrypt_modal.encrypt_filenames,
                    "Encrypt filenames & directory headers",
                ),
            );

            if let Some(err) = &app.encrypt_modal.error {
                ui.label(RichText::new(err).size(12.0).color(theme::BAD));
            }

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, true, Some(icon::LOCK), "Apply Encryption").clicked()
                {
                    apply_clicked = true;
                }
                if ui.button("Cancel").clicked() {
                    app.encrypt_modal.open = false;
                }
            });
        });

    if modal.should_close() {
        app.encrypt_modal.open = false;
    }
    if apply_clicked {
        app.spawn_reencrypt_job();
    }
}

// ============================================================================
// 4. Unlock Encrypted Archive Modal
// ============================================================================

fn render_unlock_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut submit = false;
    let mut cancel = false;
    let modal_w = theme::modal_width(ctx, 430.0);

    let modal = egui::Modal::new(Id::unique("unlock_modal"))
        .frame(modal_frame(p))
        .show(ctx, |ui| {
            let Some(state) = &mut app.unlock_modal else {
                return;
            };
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if modal_header(ui, Some((icon::UNLOCK, theme::PURPLE)), "Unlock Encrypted Archive", p) {
                cancel = true;
            }

            let file_name = state
                .archive_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| state.archive_path.display().to_string());
            ui.label(
                RichText::new(format!(
                    "\"{file_name}\" has encrypted headers. Enter its passphrase to view or extract its contents:"
                ))
                .size(12.3)
                .color(p.text_secondary),
            );

            let edit = ui.add_sized(
                [ui.available_width(), 30.0],
                egui::TextEdit::singleline(&mut state.password)
                    .id(Id::unique("unlock_archive_pw_input"))
                    .password(true)
                    .hint_text("Passphrase…"),
            );
            if state.focus_input {
                edit.request_focus();
                state.focus_input = false;
            }
            if ui.input(|i| i.key_pressed(egui::Key::Enter)) && !state.password.is_empty() {
                submit = true;
            }

            if let Some(err) = &state.error {
                ui.label(RichText::new(err).size(12.0).color(theme::BAD));
            }

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, true, Some(icon::UNLOCK), "Unlock").clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if cancel || modal.should_close() {
        app.unlock_modal = None;
        return;
    }

    if submit && let Some(state) = app.unlock_modal.take() {
        let pw = Passphrase::new(state.password.clone());
        match zipcat_core::archive::list_archive(&state.archive_path, Some(&pw)) {
            Ok(_) => match state.follow_up {
                UnlockFollowUp::BrowseArchive { pane_is_secondary } => {
                    app.try_enter_archive(state.archive_path, Some(pw), pane_is_secondary);
                }
                UnlockFollowUp::OpenExtractModal => {
                    let is_sec = app.prefs.dual_pane && app.secondary_focused;
                    app.try_enter_archive(state.archive_path, Some(pw), is_sec);
                    app.open_extract_dialog();
                }
                UnlockFollowUp::QuickExtractTo { dest_dir } => {
                    app.quick_extract_archive(state.archive_path, dest_dir, Some(pw));
                }
                UnlockFollowUp::RunTest => {
                    app.spawn_test_job(state.archive_path, Some(pw));
                }
            },
            Err(_) => {
                app.unlock_modal = Some(crate::state::UnlockModalState {
                    archive_path: state.archive_path,
                    password: String::new(),
                    error: Some("Incorrect passphrase — unable to decrypt archive headers.".into()),
                    follow_up: state.follow_up,
                    focus_input: true,
                });
            }
        }
    }
}

// ============================================================================
// 5. Settings Modal — Dynamically Scaled to Main Window with Non-Overlapping Rows
// ============================================================================

/// Lay out a two-column Settings row by allocating the right-side control(s) FIRST in
/// `Layout::right_to_left(Align::Center)` and constraining the left-side title + description
/// strictly to the remaining width so text never wraps or runs underneath its button/control.
fn render_settings_row(
    ui: &mut Ui,
    row_width: f32,
    right_controls: impl FnOnce(&mut Ui),
    left_content: impl FnOnce(&mut Ui),
) {
    ui.allocate_ui_with_layout(
        Vec2::new(row_width, 0.0),
        Layout::right_to_left(Align::Center),
        |ui| {
            ui.set_width(row_width);
            ui.spacing_mut().item_spacing.x = 8.0;
            right_controls(ui);

            let text_w = (ui.available_width() - 16.0).max(140.0);
            ui.allocate_ui_with_layout(
                Vec2::new(text_w, 0.0),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_width(text_w);
                    ui.spacing_mut().item_spacing.y = 2.5;
                    left_content(ui);
                },
            );
        },
    );
}

fn render_settings_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let max_threads = num_threads().max(1);
    let mut check_updates = false;

    // Dynamically scale width & scroll height to the live main window viewport
    let win_rect = ctx.content_rect();
    let avail_w = (win_rect.width() - 48.0).max(360.0);
    let modal_w = (win_rect.width() * 0.64).clamp(620.0, 820.0).min(avail_w);
    let max_body_h = (win_rect.height() - 138.0).clamp(220.0, 740.0);
    let row_w = (modal_w - 8.0).max(320.0);

    let modal = egui::Modal::new(Id::unique("settings_modal"))
        .frame(modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if modal_header(ui, Some((icon::SETTINGS, ACCENT)), "ZipCat Settings", p) {
                app.settings_open = false;
            }

            egui::ScrollArea::vertical()
                .id_salt("settings_modal_body_scroll")
                .max_height(max_body_h)
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 10.0;

                    // Row 1: Theme
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            egui::Frame::new()
                                .fill(p.extreme_bg)
                                .stroke(Stroke::new(1.0_f32, p.border_surf))
                                .corner_radius(theme::CONTROL_RADIUS)
                                .inner_margin(Margin::same(2))
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    for mode in [
                                        theme::AppTheme::Oled,
                                        theme::AppTheme::Dark,
                                        theme::AppTheme::Light,
                                    ] {
                                        if theme::segmented_option(
                                            ui,
                                            app.prefs.theme == mode,
                                            mode.label(),
                                            p,
                                        )
                                        .clicked()
                                        {
                                            app.prefs.theme = mode;
                                            app.prefs.theme.apply(ctx);
                                            app.prefs.save();
                                        }
                                    }
                                });
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Theme")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new("Choose Light, Dark, or True-Black OLED appearance.")
                                    .size(11.6)
                                    .color(p.text_weak),
                            );
                        },
                    );
                    ui.separator();

                    // Row 2: Default Archive Handler (One-Click Association + Zipped Folder Icon)
                    let mut apply_defaults = false;
                    let is_def = app.is_default_handler;
                    let mut open_win_defaults = false;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            if ui
                                .button("Windows Default Apps…")
                                .on_hover_text(
                                    "Open Windows Settings directly on ZipCat's Default Apps page",
                                )
                                .clicked()
                            {
                                open_win_defaults = true;
                            }
                            if is_def {
                                if ui.button("Re-apply All").clicked() {
                                    apply_defaults = true;
                                }
                            } else if theme::primary_button(
                                ui,
                                true,
                                Some(icon::CHECK),
                                "Make Default",
                            )
                            .clicked()
                            {
                                apply_defaults = true;
                            }
                        },
                        |ui| {
                            let inner_w = ui.available_width();
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                let arch_ico_id = Id::unique("zipcat-archive-filetype-tex");
                                let arch_tex = ui
                                    .data(|d| d.get_temp::<egui::TextureHandle>(arch_ico_id))
                                    .unwrap_or_else(|| {
                                        let tex = ui.ctx().load_texture(
                                            "zipcat-archive-32",
                                            egui::ColorImage::from_rgba_unmultiplied(
                                                [32, 32],
                                                &logo::archive_rgba(32),
                                            ),
                                            egui::TextureOptions::LINEAR,
                                        );
                                        ui.data_mut(|d| d.insert_temp(arch_ico_id, tex.clone()));
                                        tex
                                    });
                                ui.add(
                                    egui::Image::new(&arch_tex)
                                        .fit_to_exact_size(Vec2::new(22.0, 22.0)),
                                );
                                let sub_w = (inner_w - 34.0).max(100.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(sub_w, 0.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_width(sub_w);
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.label(
                                            RichText::new("Default Filetype & Archive Associations")
                                                .size(13.2)
                                                .strong()
                                                .color(p.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "One-click associate .7z, .zip, .tar, .gz, .zst, .hc, .torrent & magnet: and open Windows Default Apps if any format is OS-locked.",
                                            )
                                            .size(11.6)
                                            .color(p.text_weak),
                                        );
                                    },
                                );
                            });
                        },
                    );
                    if apply_defaults {
                        app.apply_default_archive_handler();
                    }
                    if open_win_defaults {
                        app.open_system_default_apps_settings();
                    }
                    ui.separator();

                    // Row 2b: Default Magnet Link & .torrent File Handler
                    let mut set_magnet_default = false;
                    let mut remove_magnet_default = false;
                    let mag_reg = app.dl_ui.magnet_registered;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            if mag_reg {
                                if ui.button("Unregister").clicked() {
                                    remove_magnet_default = true;
                                }
                                if ui.button("Re-apply").clicked() {
                                    set_magnet_default = true;
                                }
                            } else if theme::primary_button(
                                ui,
                                true,
                                Some(icon::CHECK),
                                "Set as Default",
                            )
                            .clicked()
                            {
                                set_magnet_default = true;
                            }
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Default Magnet Link & .torrent Handler")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(if mag_reg {
                                    "Registered — clicking magnet:? links or .torrent files opens ZipCat Downloads."
                                } else {
                                    "Associate magnet:? URIs and .torrent files with ZipCat's downloader."
                                })
                                .size(11.6)
                                .color(if mag_reg { GREEN } else { p.text_weak }),
                            );
                        },
                    );
                    if set_magnet_default {
                        app.toggle_magnet_handler(true);
                    } else if remove_magnet_default {
                        app.toggle_magnet_handler(false);
                    }
                    ui.separator();

                    // Row 2c: System Tray Background Persistence (Enabled by Default)
                    let mut tray_toggled = false;
                    let mut cur_tray = app.prefs.close_to_tray;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            if theme::toggle_switch(ui, &mut cur_tray, p).changed() {
                                tray_toggled = true;
                            }
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Keep ZipCat Running in System Tray")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(
                                    "Continue active downloads and torrents in the background when the window is closed.",
                                )
                                .size(11.6)
                                .color(p.text_weak),
                            );
                        },
                    );
                    if tray_toggled {
                        app.prefs.close_to_tray = cur_tray;
                        app.tray.set_visible(app.prefs.close_to_tray);
                        app.prefs.save();
                        app.show_toast(if app.prefs.close_to_tray {
                            "Enabled System Tray background persistence"
                        } else {
                            "Disabled System Tray persistence — closing the window will exit ZipCat"
                        });
                    }
                    ui.separator();

                    // Row 3: Default Thread Count
                    let mut cur_threads = app.prefs.default_threads;
                    let mut threads_changed = false;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            egui::ComboBox::from_id_salt("settings_threads_combo")
                                .width(152.0)
                                .selected_text(format!("{cur_threads} threads"))
                                .show_ui(ui, |ui| {
                                    let mut options = vec![1, 2, 4, 8, 12, 16, 24, 32, max_threads];
                                    options.retain(|&n| n <= max_threads);
                                    options.sort_unstable();
                                    options.dedup();
                                    for n in options.into_iter().rev() {
                                        let label = if n == max_threads {
                                            format!("Auto ({n} threads)")
                                        } else {
                                            format!("{n} threads")
                                        };
                                        if ui
                                            .selectable_value(&mut cur_threads, n, label)
                                            .changed()
                                        {
                                            threads_changed = true;
                                        }
                                    }
                                });
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Default Thread Count")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new("Worker threads used for compression and extraction.")
                                    .size(11.6)
                                    .color(p.text_weak),
                            );
                        },
                    );
                    if threads_changed {
                        app.prefs.default_threads = cur_threads;
                        app.prefs.save();
                    }
                    ui.separator();

                    // Row 3b: Concurrent Network Transfers (`4` default)
                    let mut cur_xfer = app.prefs.concurrent_transfers;
                    let mut xfer_changed = false;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            egui::ComboBox::from_id_salt("settings_net_workers_combo")
                                .width(152.0)
                                .selected_text(format!("{cur_xfer} transfers"))
                                .show_ui(ui, |ui| {
                                    for n in 1..=8usize {
                                        let label = if n == 4 {
                                            "4 transfers (Default)".to_owned()
                                        } else {
                                            format!("{n} transfers")
                                        };
                                        if ui
                                            .selectable_value(&mut cur_xfer, n, label)
                                            .changed()
                                        {
                                            xfer_changed = true;
                                        }
                                    }
                                });
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Concurrent Network Transfers")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(
                                    "Parallel SFTP/FTPS worker channels for real-time download & upload queue.",
                                )
                                .size(11.6)
                                .color(p.text_weak),
                            );
                        },
                    );
                    if xfer_changed {
                        app.prefs.concurrent_transfers = cur_xfer;
                        app.net
                            .transfers
                            .set_max_workers(app.prefs.concurrent_transfers);
                        app.prefs.save();
                    }
                    ui.separator();

                    // Row 3c: Credential Vault Encryption (Windows DPAPI Default vs. Master Passphrase Opt-In)
                    let mut open_master_opt_in = false;
                    let mut switch_dpapi = false;
                    let vault_prot = app.vault.protection();
                    let vault_locked = app.vault.is_locked();
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| match vault_prot {
                            zipcat_net::VaultProtection::Dpapi => {
                                if ui.button("Set Master Passphrase…").clicked() {
                                    open_master_opt_in = true;
                                }
                            }
                            zipcat_net::VaultProtection::MasterPassphrase => {
                                if !vault_locked && ui.button("Use Windows DPAPI").clicked() {
                                    switch_dpapi = true;
                                }
                            }
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Saved Credentials Vault")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(vault_prot.label())
                                    .size(11.6)
                                    .color(p.text_weak),
                            );
                        },
                    );
                    if open_master_opt_in {
                        app.vault_modal = crate::state::VaultPassphraseModalState {
                            open: true,
                            mode: crate::state::VaultModalMode::EnableMasterPassphrase,
                            passphrase: String::new(),
                            confirm: String::new(),
                            error: None,
                        };
                    }
                    if switch_dpapi && app.vault.switch_to_dpapi().is_ok() {
                        app.show_toast(
                            "Switched Credential Vault to Windows DPAPI default encryption",
                        );
                    }
                    ui.separator();

                    // Row 4: Preserve Mark-of-the-Web
                    let mut cur_motw = app.prefs.preserve_motw;
                    let mut motw_changed = false;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            if theme::toggle_switch(ui, &mut cur_motw, p).changed() {
                                motw_changed = true;
                            }
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Propagate Mark-of-the-Web (Zone.Identifier)")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(
                                    "Tag extracted files when an archive came from the internet.",
                                )
                                .size(11.6)
                                .color(p.text_weak),
                            );
                        },
                    );
                    if motw_changed {
                        app.prefs.preserve_motw = cur_motw;
                        app.prefs.save();
                    }
                    ui.separator();

                    // Row 5: Windows Explorer Shell Extension (Windows 11 Modern + Classic Menu)
                    let mut desired_shell = app.shell_registered;
                    let mut toggle_shell = false;
                    render_settings_row(
                        ui,
                        row_w,
                        |ui| {
                            if theme::toggle_switch(ui, &mut desired_shell, p).changed() {
                                toggle_shell = true;
                            }
                        },
                        |ui| {
                            ui.label(
                                RichText::new("Windows Explorer Context Menu")
                                    .size(13.2)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(
                                    "Show 'Open with ZipCat' and ZipCat Extract, Compress, Encrypt, and Test actions on right-click.",
                                )
                                .size(11.6)
                                .color(p.text_weak),
                            );
                        },
                    );
                    if toggle_shell {
                        app.toggle_shell_extension(desired_shell);
                    }
                }); // end settings ScrollArea
            ui.separator();

            // Row 6: Version & Auto-Updater
            render_settings_row(
                ui,
                modal_w,
                |ui| {
                    if theme::primary_button(ui, true, None, "Done").clicked() {
                        app.settings_open = false;
                    }
                    if ui.button("Check for Updates").clicked() {
                        check_updates = true;
                    }
                },
                |ui| {
                    ui.label(
                        RichText::new(format!(
                            "ZipCat v{} · Dedicated Auto-Updater enabled",
                            env!("CARGO_PKG_VERSION")
                        ))
                        .size(11.8)
                        .color(p.text_weak),
                    );
                },
            );
        });

    if modal.should_close() {
        app.settings_open = false;
    }
    if check_updates {
        app.trigger_manual_update_check();
    }
}

// ============================================================================
// Floating Bottom-Right Toast Notification
// ============================================================================

fn render_toast(ctx: &egui::Context, app: &ZipCatApp, p: &Palette) {
    let Some(toast) = &app.toast else {
        return;
    };
    let screen = ctx.content_rect();
    egui::Area::new(Id::unique("zipcat_toast_overlay"))
        .order(Order::Tooltip)
        .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -36.0))
        .constrain_to(screen)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.window_bg)
                .stroke(Stroke::new(1.0_f32, ACCENT))
                .corner_radius(theme::SURFACE_RADIUS)
                .inner_margin(Margin::symmetric(14, 9))
                .shadow(egui::Shadow {
                    offset: [0, 6],
                    blur: 18,
                    spread: 0,
                    color: Color32::from_black_alpha(110),
                })
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(&toast.message)
                            .size(12.5)
                            .color(p.text_primary),
                    );
                });
        });
}
