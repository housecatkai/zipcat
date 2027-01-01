//! Clean, spacious, dynamically responsive 7-Zip-style File & Archive Explorer workspace:
//! - Contextual Archive Info Strip (shown cleanly only when browsing inside an archive)
//! - Live Multi-Threaded Transfer Progress Banner
//! - Single / Dual-Pane Explorer tables with user-resizable columns, pixel-aligned headers
//!   and cells, comfortable horizontal spacing, and dynamic responsive column adaptation.

use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Id, Layout, Margin, Pos2, Rect, RichText, Sense,
    Stroke, TextureHandle, TextureOptions, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use zipcat_core::ArchiveFormat;
use zipcat_core::fs_nav::format_bytes;

use crate::logo;
use crate::state::{
    ExplorerPane, HistoryEntry, PaneLocation, SortCol, ZipCatApp, reveal_in_explorer,
};
use crate::theme::{self, ACCENT, ACCENT_BTN, BLUE, GREEN, PURPLE, Palette, icon};

/// Uniform horizontal padding applied identically to every header cell and body cell
/// so left-aligned labels and right-aligned tabular numbers line up on exact vertical axes.
const CELL_PAD_X: i8 = 12;
const HEADER_HEIGHT: f32 = 32.0;
const ROW_HEIGHT: f32 = 32.0;

enum PaneAction {
    FocusThisPane,
    EnterLocalDir(PathBuf),
    EnterArchive(PathBuf),
    SetArchiveSubpath(String),
    GoUp,
    GoBack,
    GoForward,
    Refresh,
    OpenExtract,
    OpenCompress(bool),
    OpenEncrypt,
    TestArchive,
    DeleteSelected,
    DualTransferToOther,
    RevealOnDisk(PathBuf),
    CopyText(String),
}

pub fn render_workspace(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    egui::CentralPanel::default()
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(14, 12)),
        )
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            // 0. One-Click Default Archive Handler Prompt Banner (shown until set or dismissed)
            if !app.is_default_handler && !app.prefs.dismissed_default_app_prompt {
                render_default_handler_prompt(ui, app, p);
            }

            // 1. Archive Info Strip — shown only when the active pane is inside an archive
            //    so local folder browsing stays ultra-clean without duplicate path headers.
            if app.active_pane().is_in_archive() {
                render_archive_info_strip(ui, app, p);
            }

            // 2. Live Multi-Threaded Job Progress Banner (when active)
            render_job_banner(ui, app, p);

            // 3. Single-Pane or Dual-Pane File & Archive Explorer
            let avail_h = ui.available_height().max(120.0);
            let show_grid = false;
            let filter = app.filter.trim().to_ascii_lowercase();

            if app.prefs.dual_pane {
                let total_w = ui.available_width();
                let gap = 12.0;
                let left_w = ((total_w - gap) * 0.48).max(260.0);
                let right_w = (total_w - gap - left_w).max(260.0);

                let left_is_arch = app.secondary_pane.is_in_archive();
                let right_is_arch = app.tabs[app.active_tab].is_in_archive();

                let mut left_actions = Vec::new();
                let mut right_actions = Vec::new();

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;

                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, avail_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            let dual_btn = if !left_is_arch && right_is_arch {
                                Some("Add →")
                            } else {
                                None
                            };
                            render_single_pane(
                                ui,
                                "secondary_pane",
                                &mut app.secondary_pane,
                                app.secondary_focused,
                                show_grid,
                                &filter,
                                dual_btn,
                                p,
                                &mut left_actions,
                            );
                        },
                    );

                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, avail_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            let dual_btn = if !right_is_arch && left_is_arch {
                                Some("← Add")
                            } else {
                                None
                            };
                            let active_idx = app.active_tab;
                            render_single_pane(
                                ui,
                                "primary_pane",
                                &mut app.tabs[active_idx],
                                !app.secondary_focused,
                                show_grid,
                                &filter,
                                dual_btn,
                                p,
                                &mut right_actions,
                            );
                        },
                    );
                });

                for act in left_actions {
                    apply_pane_action(app, true, act, ctx);
                }
                for act in right_actions {
                    apply_pane_action(app, false, act, ctx);
                }
            } else {
                let mut actions = Vec::new();
                let active_idx = app.active_tab;
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), avail_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        render_single_pane(
                            ui,
                            "primary_pane",
                            &mut app.tabs[active_idx],
                            true,
                            show_grid,
                            &filter,
                            None,
                            p,
                            &mut actions,
                        );
                    },
                );
                for act in actions {
                    apply_pane_action(app, false, act, ctx);
                }
            }
        });
}

fn render_default_handler_prompt(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let mut set_default = false;
    let mut dismiss = false;

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.65)))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                // Live preview of ZipCat's custom Zipped Folder filetype icon
                let arch_ico_id = Id::new("zipcat-archive-filetype-tex");
                let arch_tex = ui
                    .data(|d| d.get_temp::<TextureHandle>(arch_ico_id))
                    .unwrap_or_else(|| {
                        let tex = ui.ctx().load_texture(
                            "zipcat-archive-32",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [32, 32],
                                &logo::archive_rgba(32),
                            ),
                            TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(arch_ico_id, tex.clone()));
                        tex
                    });
                ui.add(egui::Image::new(&arch_tex).fit_to_exact_size(Vec2::new(24.0, 24.0)));

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new(
                            "Set ZipCat as your default app for .7z, .zip, .tar, .tar.gz, and .tar.zst archives?",
                        )
                        .size(12.5)
                        .strong()
                        .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new(
                            "Applies ZipCat's custom zipped-folder icon to all supported archives in Windows Explorer.",
                        )
                        .size(11.3)
                        .color(p.text_weak),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if ui.button("Not now").clicked() {
                        dismiss = true;
                    }
                    if theme::primary_button(ui, true, Some(icon::CHECK), "Set as Default")
                        .clicked()
                    {
                        set_default = true;
                    }
                });
            });
        });

    if set_default {
        app.apply_default_archive_handler();
    } else if dismiss {
        app.dismiss_default_app_prompt();
    }
}

fn render_archive_info_strip(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let PaneLocation::Archive { summary, .. } = &app.active_pane().location else {
        return;
    };

    let format_badge = summary.format.short_badge();
    let packed_str = format_bytes(summary.total_packed);
    let ratio_str = format!(
        "({:.1}% of {})",
        summary.ratio_percent(),
        format_bytes(summary.total_size)
    );
    let encrypted = summary.encrypted;
    let headers_encrypted = summary.headers_encrypted;

    let mut click_encrypt = false;
    let mut click_exit_archive = false;

    theme::card_frame(p, Margin::symmetric(14, 7)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            theme::status_dot(ui, ACCENT);
            ui.label(
                RichText::new(format_badge)
                    .size(12.3)
                    .strong()
                    .color(p.text_primary),
            );

            ui.label(RichText::new("·").color(p.text_weak));

            ui.label(
                RichText::new(format!("{packed_str} packed"))
                    .size(12.3)
                    .strong()
                    .color(p.text_primary),
            );
            ui.label(RichText::new(ratio_str).size(12.0).color(p.text_weak));

            ui.add_space(6.0);
            let (shield_fill, shield_fg, shield_txt) = if encrypted {
                (
                    PURPLE.gamma_multiply(0.16),
                    PURPLE,
                    if headers_encrypted {
                        "AES-256 · Filenames Encrypted"
                    } else {
                        "AES-256 · Data Encrypted"
                    },
                )
            } else {
                (p.faint_bg, p.text_weak, "Unencrypted · Lock…")
            };

            let shield_resp = egui::Frame::new()
                .fill(shield_fill)
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::symmetric(8, 2))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    let g = if encrypted { icon::LOCK } else { icon::UNLOCK };
                    ui.label(theme::icon_text(ui, g, "🔒", 11.0, shield_fg));
                    ui.label(RichText::new(shield_txt).size(11.5).strong().color(shield_fg));
                })
                .response
                .interact(Sense::click());
            if shield_resp
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text("Configure AES-256 archive & filename encryption")
                .clicked()
            {
                click_encrypt = true;
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .small_button(RichText::new("↑ Exit Archive").size(11.5))
                    .on_hover_text("Step back out to the parent folder on disk")
                    .clicked()
                {
                    click_exit_archive = true;
                }
            });
        });
    });

    if click_encrypt {
        app.open_encrypt_dialog();
    }
    if click_exit_archive
        && let PaneLocation::Archive { archive_path, .. } = &app.active_pane().location
        && let Some(parent) = archive_path.parent().map(Path::to_path_buf)
    {
        let focus_name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let pane = app.active_pane_mut();
        pane.navigate_local(parent, true);
        pane.focused = focus_name;
        app.sync_inspector();
    }
}

fn render_job_banner(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let Some(job) = &app.job else {
        return;
    };
    let snap = job.tracker.snapshot();
    let mut cancel_clicked = false;

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, ACCENT))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(&job.title)
                        .size(12.5)
                        .strong()
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Cancel").clicked() {
                        cancel_clicked = true;
                    }
                    ui.add_space(8.0);
                    let stats = if snap.mib_per_sec > 0.1 {
                        format!("{:.0}% · {:.0} MiB/s", snap.fraction * 100.0, snap.mib_per_sec)
                    } else {
                        format!("{:.0}%", snap.fraction * 100.0)
                    };
                    ui.label(RichText::new(stats).size(12.0).color(p.text_secondary));
                });
            });

            ui.add_space(4.0);
            let (track_rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
            ui.painter()
                .rect_filled(track_rect, CornerRadius::same(3), p.extreme_bg);
            let fill_w = (track_rect.width() * snap.fraction.clamp(0.03, 1.0)).max(6.0);
            let fill_rect = Rect::from_min_size(track_rect.min, Vec2::new(fill_w, 6.0));
            ui.painter()
                .rect_filled(fill_rect, CornerRadius::same(3), ACCENT);
            let inner_grad = Rect::from_min_size(track_rect.min, Vec2::new(fill_w * 0.45, 6.0));
            ui.painter()
                .rect_filled(inner_grad, CornerRadius::same(3), ACCENT_BTN);
        });

    if cancel_clicked && let Some(job) = &app.job {
        job.tracker.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
fn render_single_pane(
    ui: &mut Ui,
    pane_id: &str,
    pane: &mut ExplorerPane,
    is_focused_pane: bool,
    show_grid: bool,
    filter: &str,
    dual_transfer_label: Option<&str>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let border_col = if is_focused_pane {
        p.border_ctrl
    } else {
        p.border_surf
    };

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, border_col))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_height(ui.available_height());
            ui.spacing_mut().item_spacing = Vec2::ZERO;

            // Top Breadcrumb & Address Bar (`faint-bg`)
            render_breadcrumb_bar(ui, pane_id, pane, dual_transfer_label, p, actions);

            // Hairline divider below breadcrumb bar
            let w = ui.available_width();
            let (div, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
            ui.painter().rect_filled(div, 0.0, p.border_surf);

            // File & Archive Table
            ui.push_id(pane_id, |ui| {
                // Configure subtle column resize divider strokes so draggable column borders
                // feel crisp and visible on hover without cluttering the table.
                ui.visuals_mut().widgets.noninteractive.bg_stroke = Stroke::new(
                    1.0_f32,
                    p.border_surf
                        .gamma_multiply(if show_grid { 0.65 } else { 0.28 }),
                );
                ui.visuals_mut().widgets.hovered.bg_stroke =
                    Stroke::new(1.5_f32, ACCENT.gamma_multiply(0.75));
                ui.visuals_mut().widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT);

                match &pane.location {
                    PaneLocation::Local { .. } => {
                        render_local_table(ui, pane, show_grid, filter, p, actions);
                    }
                    PaneLocation::Archive { .. } => {
                        render_archive_table(ui, pane, show_grid, filter, p, actions);
                    }
                }
            });
        });
}

fn render_breadcrumb_bar(
    ui: &mut Ui,
    pane_id: &str,
    pane: &mut ExplorerPane,
    dual_transfer_label: Option<&str>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    egui::Frame::new()
        .fill(p.faint_bg)
        .corner_radius(CornerRadius {
            nw: 8,
            ne: 8,
            sw: 0,
            se: 0,
        })
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;

                if nav_icon_btn(ui, !pane.back_stack.is_empty(), icon::BACK, "←", "Back", p)
                    .clicked()
                {
                    actions.push(PaneAction::GoBack);
                }
                if nav_icon_btn(
                    ui,
                    !pane.forward_stack.is_empty(),
                    icon::FORWARD,
                    "→",
                    "Forward",
                    p,
                )
                .clicked()
                {
                    actions.push(PaneAction::GoForward);
                }
                if nav_icon_btn(
                    ui,
                    true,
                    icon::FOLDER_UP,
                    "↑",
                    "Up one level (Backspace)",
                    p,
                )
                .clicked()
                {
                    actions.push(PaneAction::GoUp);
                }

                ui.add_space(6.0);

                if pane.editing_address {
                    let edit_id = Id::new((pane_id, "addr_edit"));
                    let resp = ui.add_sized(
                        [(ui.available_width() - 95.0).max(120.0), 24.0],
                        egui::TextEdit::singleline(&mut pane.address_input).id(edit_id),
                    );
                    if resp.lost_focus() {
                        if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            let typed = PathBuf::from(pane.address_input.trim());
                            if typed.is_dir() {
                                actions.push(PaneAction::EnterLocalDir(typed));
                            } else if typed.is_file() && ArchiveFormat::from_path(&typed).is_some()
                            {
                                actions.push(PaneAction::EnterArchive(typed));
                            }
                        }
                        pane.editing_address = false;
                    }
                } else {
                    render_breadcrumbs_crumbs(ui, pane, p, actions);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if let Some(lbl) = dual_transfer_label
                        && ui
                            .small_button(RichText::new(lbl).strong().color(p.accent_text))
                            .on_hover_text(
                                "Pack selected local files directly into the other pane's archive",
                            )
                            .clicked()
                    {
                        actions.push(PaneAction::DualTransferToOther);
                    }

                    if nav_icon_btn(ui, true, icon::REFRESH, "↻", "Refresh (F5)", p).clicked() {
                        actions.push(PaneAction::Refresh);
                    }

                    if ui
                        .small_button(RichText::new("Path").size(11.0).color(p.text_weak))
                        .on_hover_text("Edit folder or archive path")
                        .clicked()
                    {
                        pane.editing_address = true;
                    }
                });
            });
        });
}

fn nav_icon_btn(
    ui: &mut Ui,
    enabled: bool,
    glyph: char,
    fallback: &'static str,
    tip: &str,
    p: &Palette,
) -> egui::Response {
    let col = if enabled { p.text_secondary } else { p.text_weak };
    let txt = theme::icon_text(ui, glyph, fallback, 11.5, col);
    ui.add_enabled(
        enabled,
        egui::Button::new(txt)
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .min_size(Vec2::new(24.0, 22.0)),
    )
    .on_hover_text(tip)
}

fn render_breadcrumbs_crumbs(
    ui: &mut Ui,
    pane: &ExplorerPane,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    match &pane.location {
        PaneLocation::Local { dir, .. } => {
            let mut segments: Vec<(String, PathBuf)> = Vec::new();
            let mut cur = Some(dir.as_path());
            while let Some(path) = cur {
                let label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| {
                        path.display().to_string().trim_end_matches('\\').to_owned()
                    });
                segments.push((label, path.to_path_buf()));
                cur = path.parent();
            }
            segments.reverse();

            let max_crumbs = if ui.available_width() < 420.0 { 3 } else { 5 };
            let start = segments.len().saturating_sub(max_crumbs);
            if start > 0 {
                ui.label(RichText::new("… ▸").size(11.5).color(p.text_weak));
            }
            for (idx, (label, target_path)) in segments.iter().enumerate().skip(start) {
                let is_last = idx + 1 == segments.len();
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(12.3)
                        .strong()
                        .color(if is_last {
                            p.text_primary
                        } else {
                            p.text_secondary
                        }),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::NONE);
                if ui.add(btn).clicked() {
                    actions.push(PaneAction::FocusThisPane);
                    if !is_last {
                        actions.push(PaneAction::EnterLocalDir(target_path.clone()));
                    }
                }
                if !is_last {
                    ui.label(RichText::new("▸").size(11.0).color(p.text_weak));
                }
            }
        }
        PaneLocation::Archive {
            archive_path,
            subpath,
            ..
        } => {
            if let Some(parent_dir) = archive_path.parent() {
                let parent_name = parent_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| parent_dir.display().to_string());
                let p_btn =
                    egui::Button::new(RichText::new(parent_name).size(12.0).color(p.text_weak))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE);
                if ui
                    .add(p_btn)
                    .on_hover_text("Return to parent folder on disk")
                    .clicked()
                {
                    actions.push(PaneAction::FocusThisPane);
                    actions.push(PaneAction::EnterLocalDir(parent_dir.to_path_buf()));
                }
                ui.label(RichText::new("▸").size(11.0).color(p.text_weak));
            }

            let arch_name = archive_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Archive".into());
            let at_root = subpath.is_empty();
            let root_btn = egui::Button::new(
                RichText::new(arch_name)
                    .size(12.3)
                    .strong()
                    .color(if at_root { ACCENT } else { p.text_secondary }),
            )
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE);
            if ui.add(root_btn).clicked() {
                actions.push(PaneAction::FocusThisPane);
                if !at_root {
                    actions.push(PaneAction::SetArchiveSubpath(String::new()));
                }
            }

            if !at_root {
                let parts: Vec<&str> = subpath.split('/').collect();
                let mut acc = String::new();
                for (i, part) in parts.iter().enumerate() {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(part);
                    let is_last = i + 1 == parts.len();
                    ui.label(RichText::new("▸").size(11.0).color(p.text_weak));
                    let c_btn = egui::Button::new(
                        RichText::new(*part)
                            .size(12.3)
                            .strong()
                            .color(if is_last {
                                p.text_primary
                            } else {
                                p.text_secondary
                            }),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE);
                    let target = acc.clone();
                    if ui.add(c_btn).clicked() && !is_last {
                        actions.push(PaneAction::FocusThisPane);
                        actions.push(PaneAction::SetArchiveSubpath(target));
                    }
                }
            }
        }
    }
}

// ============================================================================
// Shared Pixel-Aligned Table Cell Helpers
// ============================================================================

/// Draw the bottom border of a header cell and position its label at the exact same
/// `CELL_PAD_X` inset used by body cells.
fn header_cell(
    ui: &mut Ui,
    label: &str,
    right_aligned: bool,
    sortable: Option<(bool, bool)>,
    p: &Palette,
) -> egui::Response {
    let rect = ui.max_rect();
    ui.painter().line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0_f32, p.border_surf),
    );

    let sense = if sortable.is_some() {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = ui.interact(rect, ui.id().with(("hdr", label)), sense);

    let text = match sortable {
        Some((true, true)) => format!("{label} ▴"),
        Some((true, false)) => format!("{label} ▾"),
        _ => label.to_owned(),
    };
    let is_active = sortable.is_some_and(|(a, _)| a);
    let fg = if is_active || (sortable.is_some() && resp.hovered()) {
        p.text_primary
    } else {
        p.text_weak
    };

    let pad = f32::from(CELL_PAD_X);
    let pos = if right_aligned {
        Pos2::new((rect.right() - pad).max(rect.left()), rect.center().y)
    } else {
        Pos2::new((rect.left() + pad).min(rect.right()), rect.center().y)
    };
    let align = if right_aligned {
        egui::Align2::RIGHT_CENTER
    } else {
        egui::Align2::LEFT_CENTER
    };
    ui.painter()
        .text(pos, align, text, FontId::proportional(12.0), fg);

    if sortable.is_some() {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Render a body cell with the exact `CELL_PAD_X` horizontal inset, vertical centering,
/// and optional row separator line.
fn body_cell(
    ui: &mut Ui,
    right_aligned: bool,
    show_grid: bool,
    p: &Palette,
    add: impl FnOnce(&mut Ui),
) {
    let full = ui.max_rect();
    if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }

    egui::Frame::new()
        .inner_margin(Margin::symmetric(CELL_PAD_X, 0))
        .show(ui, |ui| {
            let h = full.height();
            ui.set_min_height(h);
            let layout = if right_aligned {
                Layout::right_to_left(Align::Center)
            } else {
                Layout::left_to_right(Align::Center)
            };
            ui.with_layout(layout, add);
        });
}

fn checkbox_cell(ui: &mut Ui, is_header: bool, show_grid: bool, p: &Palette, checked: &mut bool) -> bool {
    let full = ui.max_rect();
    if is_header {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf),
        );
    } else if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }
    let mut changed = false;
    ui.with_layout(Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
        if ui.checkbox(checked, "").changed() {
            changed = true;
        }
    });
    changed
}

// ============================================================================
// 7-Zip Local Filesystem Explorer Table (Resizable & Dynamic)
// ============================================================================

fn render_local_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::Local { dir, items, error } = &pane.location else {
        return;
    };
    if let Some(err) = error {
        egui::Frame::new()
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("Cannot read folder: {err}")).color(theme::BAD));
            });
        return;
    }

    let has_parent = dir.parent().is_some();
    let mut rows: Vec<_> = items
        .iter()
        .filter(|i| filter.is_empty() || i.name.to_ascii_lowercase().contains(filter))
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Size | SortCol::Packed | SortCol::Ratio => a.size.cmp(&b.size),
                SortCol::Modified => a.modified.cmp(&b.modified),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut clicked_focus = None;
    let mut toggled_check: Option<(String, bool)> = None;

    // Dynamically adapt columns and initial widths to the live pane width
    let avail_w = ui.available_width();
    let avail_h = ui.available_height();
    let show_type = avail_w >= 560.0;
    let show_modified = avail_w >= 430.0;
    let scale = (avail_w / 960.0).clamp(0.88, 1.28);

    ui.push_id(("local_tbl", show_type, show_modified), |ui| {
        let mut builder = TableBuilder::new(ui)
            .striped(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .min_scrolled_height(avail_h)
            .max_scroll_height(avail_h)
            .column(Column::exact(38.0))
            .column(
                Column::remainder()
                    .at_least(180.0)
                    .clip(true)
                    .resizable(true),
            )
            .column(
                Column::initial((114.0 * scale).round())
                    .range(78.0..=260.0)
                    .clip(true)
                    .resizable(true),
            );

        if show_type {
            builder = builder.column(
                Column::initial((142.0 * scale).round())
                    .range(92.0..=280.0)
                    .clip(true)
                    .resizable(true),
            );
        }
        if show_modified {
            builder = builder.column(
                Column::initial((162.0 * scale).round())
                    .range(116.0..=280.0)
                    .clip(true)
                    .resizable(true),
            );
        }

        builder
            .header(HEADER_HEIGHT, |mut header| {
                header.col(|ui| {
                    if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                        pane.checked.clear();
                        if toggle_all {
                            for r in &rows {
                                pane.checked.insert(r.name.clone());
                            }
                        }
                        actions.push(PaneAction::FocusThisPane);
                    }
                });
                header.col(|ui| {
                    if header_cell(
                        ui,
                        "Name",
                        false,
                        Some((sort_col == SortCol::Name, asc)),
                        p,
                    )
                    .clicked()
                    {
                        new_sort = Some(SortCol::Name);
                    }
                });
                header.col(|ui| {
                    if header_cell(ui, "Size", true, Some((sort_col == SortCol::Size, asc)), p)
                        .clicked()
                    {
                        new_sort = Some(SortCol::Size);
                    }
                });
                if show_type {
                    header.col(|ui| {
                        header_cell(ui, "Type", false, None, p);
                    });
                }
                if show_modified {
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Modified",
                            true,
                            Some((sort_col == SortCol::Modified, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Modified);
                        }
                    });
                }
            })
            .body(|mut body| {
                if has_parent {
                    body.row(ROW_HEIGHT, |mut row| {
                        row.col(|ui| {
                            body_cell(ui, false, show_grid, p, |_| {});
                        });
                        row.col(|ui| {
                            let resp = draw_row_name(
                                ui,
                                icon::FOLDER_UP,
                                p.text_weak,
                                "..",
                                false,
                                show_grid,
                                p,
                            );
                            if resp.clicked() || resp.double_clicked() {
                                actions.push(PaneAction::FocusThisPane);
                                actions.push(PaneAction::GoUp);
                            }
                        });
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_type {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_modified {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                    });
                }

                for item in &rows {
                    let is_sel = pane.focused.as_ref() == Some(&item.name)
                        || pane.checked.contains(&item.name);
                    let mut is_chk = pane.checked.contains(&item.name);

                    body.row(ROW_HEIGHT, |mut row| {
                        row.set_selected(is_sel);
                        row.col(|ui| {
                            if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                toggled_check = Some((item.name.clone(), is_chk));
                            }
                        });
                        row.col(|ui| {
                            let (g, col) = local_item_icon(item, p);
                            let resp = draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                            if resp.clicked() {
                                clicked_focus = Some(item.name.clone());
                            }
                            if resp.double_clicked() {
                                clicked_focus = Some(item.name.clone());
                                if item.is_dir {
                                    actions.push(PaneAction::EnterLocalDir(item.path.clone()));
                                } else if item.archive_format.is_some() {
                                    actions.push(PaneAction::EnterArchive(item.path.clone()));
                                } else {
                                    actions.push(PaneAction::RevealOnDisk(item.path.clone()));
                                }
                            }
                            resp.context_menu(|ui| {
                                clicked_focus = Some(item.name.clone());
                                render_local_context_menu(ui, item, actions);
                            });
                        });
                        row.col(|ui| {
                            body_cell(ui, true, show_grid, p, |ui| {
                                let lbl = if item.is_dir {
                                    "—".to_owned()
                                } else {
                                    format_bytes(item.size)
                                };
                                ui.label(RichText::new(lbl).size(12.5).color(p.text_secondary));
                            });
                        });
                        if show_type {
                            row.col(|ui| {
                                body_cell(ui, false, show_grid, p, |ui| {
                                    if let Some(fmt) = item.archive_format {
                                        egui::Frame::new()
                                            .fill(ACCENT.gamma_multiply(0.14))
                                            .corner_radius(CornerRadius::same(3))
                                            .inner_margin(Margin::symmetric(7, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(fmt.short_badge())
                                                        .size(11.0)
                                                        .strong()
                                                        .color(p.accent_text),
                                                );
                                            });
                                    } else {
                                        let kind = if item.is_dir {
                                            "Folder".to_owned()
                                        } else {
                                            item.path
                                                .extension()
                                                .and_then(|e| e.to_str())
                                                .map(|e| format!("{} file", e.to_ascii_uppercase()))
                                                .unwrap_or_else(|| "File".to_owned())
                                        };
                                        ui.label(RichText::new(kind).size(12.0).color(p.text_weak));
                                    }
                                });
                            });
                        }
                        if show_modified {
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(&item.modified)
                                            .size(12.0)
                                            .color(p.text_weak),
                                    );
                                });
                            });
                        }
                    });
                }
            });
    });

    if let Some(col) = new_sort {
        if pane.sort_col == col {
            pane.sort_asc = !pane.sort_asc;
        } else {
            pane.sort_col = col;
            pane.sort_asc = true;
        }
    }
    if let Some((name, on)) = toggled_check {
        if on {
            pane.checked.insert(name.clone());
        } else {
            pane.checked.remove(&name);
        }
        pane.focused = Some(name);
        actions.push(PaneAction::FocusThisPane);
    }
    if let Some(name) = clicked_focus {
        pane.focused = Some(name);
        actions.push(PaneAction::FocusThisPane);
    }
}

fn render_local_context_menu(
    ui: &mut Ui,
    item: &zipcat_core::fs_nav::LocalItem,
    actions: &mut Vec<PaneAction>,
) {
    ui.set_min_width(195.0);
    if item.archive_format.is_some() {
        if ui.button("Open Archive in ZipCat").clicked() {
            actions.push(PaneAction::EnterArchive(item.path.clone()));
            ui.close_menu();
        }
        if ui.button("Extract Archive…").clicked() {
            actions.push(PaneAction::OpenExtract);
            ui.close_menu();
        }
        if ui.button("Encrypt Archive (AES-256)…").clicked() {
            actions.push(PaneAction::OpenEncrypt);
            ui.close_menu();
        }
        if ui.button("Test Integrity").clicked() {
            actions.push(PaneAction::TestArchive);
            ui.close_menu();
        }
        ui.separator();
    } else if item.is_dir {
        if ui.button("Open Folder").clicked() {
            actions.push(PaneAction::EnterLocalDir(item.path.clone()));
            ui.close_menu();
        }
        ui.separator();
    }

    if ui.button("Add to Archive…").clicked() {
        actions.push(PaneAction::OpenCompress(false));
        ui.close_menu();
    }
    if ui.button("Compress & Encrypt (AES-256)…").clicked() {
        actions.push(PaneAction::OpenCompress(true));
        ui.close_menu();
    }
    ui.separator();
    if ui.button("Reveal in Windows Explorer").clicked() {
        actions.push(PaneAction::RevealOnDisk(item.path.clone()));
        ui.close_menu();
    }
    if ui.button("Copy Full Path").clicked() {
        actions.push(PaneAction::CopyText(item.path.display().to_string()));
        ui.close_menu();
    }
    ui.separator();
    if ui.button(RichText::new("Delete").color(theme::BAD)).clicked() {
        actions.push(PaneAction::DeleteSelected);
        ui.close_menu();
    }
}

// ============================================================================
// Virtual Archive Explorer Table (Resizable, Aligned & Dynamic)
// ============================================================================

fn render_archive_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::Archive { tree, subpath, .. } = &pane.location else {
        return;
    };

    let mut rows: Vec<_> = tree
        .list_dir(subpath)
        .iter()
        .filter(|i| {
            filter.is_empty()
                || i.name.to_ascii_lowercase().contains(filter)
                || i.crc32
                    .map(|c| format!("{c:08x}").contains(filter))
                    .unwrap_or(false)
        })
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name | SortCol::Modified => {
                    a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
                }
                SortCol::Size => a.size.cmp(&b.size),
                SortCol::Packed => a.packed_size.cmp(&b.packed_size),
                SortCol::Ratio => a
                    .ratio_percent()
                    .partial_cmp(&b.ratio_percent())
                    .unwrap_or(std::cmp::Ordering::Equal),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut clicked_focus = None;
    let mut toggled_check: Option<(String, bool)> = None;

    // Dynamically adapt columns & initial widths to live pane width
    let avail_w = ui.available_width();
    let avail_h = ui.available_height();
    let show_packed = avail_w >= 530.0;
    let show_encrypted = avail_w >= 620.0;
    let show_method = avail_w >= 730.0;
    let show_crc = avail_w >= 840.0;
    let scale = (avail_w / 1040.0).clamp(0.90, 1.25);

    ui.push_id(
        ("arch_tbl", show_packed, show_encrypted, show_method, show_crc),
        |ui| {
            let mut builder = TableBuilder::new(ui)
                .striped(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .min_scrolled_height(avail_h)
                .max_scroll_height(avail_h)
                .column(Column::exact(38.0))
                .column(
                    Column::remainder()
                        .at_least(180.0)
                        .clip(true)
                        .resizable(true),
                )
                .column(
                    Column::initial((108.0 * scale).round())
                        .range(78.0..=240.0)
                        .clip(true)
                        .resizable(true),
                );

            if show_packed {
                builder = builder.column(
                    Column::initial((108.0 * scale).round())
                        .range(78.0..=240.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            builder = builder.column(
                Column::initial((90.0 * scale).round())
                    .range(70.0..=170.0)
                    .clip(true)
                    .resizable(true),
            );
            if show_method {
                builder = builder.column(
                    Column::initial((106.0 * scale).round())
                        .range(78.0..=200.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            if show_encrypted {
                builder = builder.column(
                    Column::initial((104.0 * scale).round())
                        .range(78.0..=180.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            if show_crc {
                builder = builder.column(
                    Column::initial((102.0 * scale).round())
                        .range(80.0..=170.0)
                        .clip(true)
                        .resizable(true),
                );
            }

            builder
                .header(HEADER_HEIGHT, |mut header| {
                    header.col(|ui| {
                        if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                            pane.checked.clear();
                            if toggle_all {
                                for r in &rows {
                                    pane.checked.insert(r.name.clone());
                                }
                            }
                            actions.push(PaneAction::FocusThisPane);
                        }
                    });
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Name",
                            false,
                            Some((sort_col == SortCol::Name, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Name);
                        }
                    });
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Size",
                            true,
                            Some((sort_col == SortCol::Size, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Size);
                        }
                    });
                    if show_packed {
                        header.col(|ui| {
                            if header_cell(
                                ui,
                                "Packed",
                                true,
                                Some((sort_col == SortCol::Packed, asc)),
                                p,
                            )
                            .clicked()
                            {
                                new_sort = Some(SortCol::Packed);
                            }
                        });
                    }
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Ratio",
                            true,
                            Some((sort_col == SortCol::Ratio, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Ratio);
                        }
                    });
                    if show_method {
                        header.col(|ui| {
                            header_cell(ui, "Method", false, None, p);
                        });
                    }
                    if show_encrypted {
                        header.col(|ui| {
                            header_cell(ui, "Security", false, None, p);
                        });
                    }
                    if show_crc {
                        header.col(|ui| {
                            header_cell(ui, "CRC32", true, None, p);
                        });
                    }
                })
                .body(|mut body| {
                    body.row(ROW_HEIGHT, |mut row| {
                        let up_label = if subpath.is_empty() {
                            "..  (Exit archive)"
                        } else {
                            ".."
                        };
                        row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        row.col(|ui| {
                            let resp = draw_row_name(
                                ui,
                                icon::FOLDER_UP,
                                p.text_weak,
                                up_label,
                                false,
                                show_grid,
                                p,
                            );
                            if resp.clicked() || resp.double_clicked() {
                                actions.push(PaneAction::FocusThisPane);
                                actions.push(PaneAction::GoUp);
                            }
                        });
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_packed {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_method {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_encrypted {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_crc {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                    });

                    for item in &rows {
                        let is_sel = pane.focused.as_ref() == Some(&item.name)
                            || pane.checked.contains(&item.name);
                        let mut is_chk = pane.checked.contains(&item.name);

                        body.row(ROW_HEIGHT, |mut row| {
                            row.set_selected(is_sel);
                            row.col(|ui| {
                                if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                    toggled_check = Some((item.name.clone(), is_chk));
                                }
                            });
                            row.col(|ui| {
                                let (g, col) = virtual_item_icon(item, p);
                                let resp =
                                    draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                                if resp.clicked() {
                                    clicked_focus = Some(item.name.clone());
                                }
                                if resp.double_clicked() {
                                    clicked_focus = Some(item.name.clone());
                                    if item.is_dir {
                                        actions.push(PaneAction::SetArchiveSubpath(
                                            item.full_path.clone(),
                                        ));
                                    } else {
                                        actions.push(PaneAction::OpenExtract);
                                    }
                                }
                                resp.context_menu(|ui| {
                                    clicked_focus = Some(item.name.clone());
                                    ui.set_min_width(190.0);
                                    if item.is_dir && ui.button("Open Folder").clicked() {
                                        actions.push(PaneAction::SetArchiveSubpath(
                                            item.full_path.clone(),
                                        ));
                                        ui.close_menu();
                                    }
                                    if ui.button("Extract Selected…").clicked() {
                                        actions.push(PaneAction::OpenExtract);
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    if ui.button("Encryption & Password…").clicked() {
                                        actions.push(PaneAction::OpenEncrypt);
                                        ui.close_menu();
                                    }
                                    if ui.button("Test Integrity").clicked() {
                                        actions.push(PaneAction::TestArchive);
                                        ui.close_menu();
                                    }
                                    if ui.button("Copy Virtual Path").clicked() {
                                        actions.push(PaneAction::CopyText(format!(
                                            "/{}",
                                            item.full_path
                                        )));
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    if ui
                                        .button(
                                            RichText::new("Delete from Archive").color(theme::BAD),
                                        )
                                        .clicked()
                                    {
                                        actions.push(PaneAction::DeleteSelected);
                                        ui.close_menu();
                                    }
                                });
                            });
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(format_bytes(item.size))
                                            .size(12.5)
                                            .color(p.text_secondary),
                                    );
                                });
                            });
                            if show_packed {
                                row.col(|ui| {
                                    body_cell(ui, true, show_grid, p, |ui| {
                                        ui.label(
                                            RichText::new(format_bytes(item.packed_size))
                                                .size(12.5)
                                                .color(p.text_secondary),
                                        );
                                    });
                                });
                            }
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    egui::Frame::new()
                                        .fill(p.heat_bg)
                                        .corner_radius(CornerRadius::same(3))
                                        .inner_margin(Margin::symmetric(6, 2))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{:.1}%",
                                                    item.ratio_percent()
                                                ))
                                                .size(11.5)
                                                .strong()
                                                .color(p.text_primary),
                                            );
                                        });
                                });
                            });
                            if show_method {
                                row.col(|ui| {
                                    body_cell(ui, false, show_grid, p, |ui| {
                                        egui::Frame::new()
                                            .fill(p.faint_bg)
                                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                                            .corner_radius(CornerRadius::same(3))
                                            .inner_margin(Margin::symmetric(6, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(&item.method)
                                                        .size(11.0)
                                                        .color(p.text_weak),
                                                );
                                            });
                                    });
                                });
                            }
                            if show_encrypted {
                                row.col(|ui| {
                                    body_cell(ui, false, show_grid, p, |ui| {
                                        if item.encrypted {
                                            egui::Frame::new()
                                                .fill(PURPLE.gamma_multiply(0.16))
                                                .corner_radius(CornerRadius::same(3))
                                                .inner_margin(Margin::symmetric(6, 2))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("AES-256")
                                                            .size(10.8)
                                                            .strong()
                                                            .color(PURPLE),
                                                    );
                                                });
                                        } else {
                                            ui.label(
                                                RichText::new("—").size(12.0).color(p.text_weak),
                                            );
                                        }
                                    });
                                });
                            }
                            if show_crc {
                                row.col(|ui| {
                                    body_cell(ui, true, show_grid, p, |ui| {
                                        let crc_txt = item
                                            .crc32
                                            .map(|c| format!("{c:08X}"))
                                            .unwrap_or_else(|| "—".into());
                                        ui.label(
                                            RichText::new(crc_txt)
                                                .monospace()
                                                .size(11.3)
                                                .color(p.text_weak),
                                        );
                                    });
                                });
                            }
                        });
                    }
                });
        },
    );

    if let Some(col) = new_sort {
        if pane.sort_col == col {
            pane.sort_asc = !pane.sort_asc;
        } else {
            pane.sort_col = col;
            pane.sort_asc = true;
        }
    }
    if let Some((name, on)) = toggled_check {
        if on {
            pane.checked.insert(name.clone());
        } else {
            pane.checked.remove(&name);
        }
        pane.focused = Some(name);
        actions.push(PaneAction::FocusThisPane);
    }
    if let Some(name) = clicked_focus {
        pane.focused = Some(name);
        actions.push(PaneAction::FocusThisPane);
    }
}

fn draw_row_name(
    ui: &mut Ui,
    glyph: char,
    icon_color: Color32,
    name: &str,
    selected: bool,
    show_grid: bool,
    p: &Palette,
) -> egui::Response {
    let full = ui.max_rect();
    let resp = ui.interact(full, ui.id().with(("row_name", name)), Sense::click());

    if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }

    if !selected && resp.hovered() {
        ui.painter()
            .rect_filled(full.shrink2(Vec2::new(2.0, 2.0)), CornerRadius::same(3), p.row_hover);
    }

    let mut x = full.left() + f32::from(CELL_PAD_X);
    if theme::has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(x + 7.0, full.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(13.8, egui::FontFamily::Name(theme::ICON_FONT.into())),
            icon_color,
        );
        x += 23.0;
    }

    let fg = if selected {
        p.selection_text
    } else {
        p.text_primary
    };
    let mut job = egui::text::LayoutJob::single_section(
        name.to_owned(),
        egui::TextFormat {
            font_id: FontId::proportional(13.0),
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: (full.right() - x - f32::from(CELL_PAD_X)).max(16.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(x, full.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    resp
}

fn local_item_icon(item: &zipcat_core::fs_nav::LocalItem, p: &Palette) -> (char, Color32) {
    if item.is_dir {
        return (icon::FOLDER, Color32::from_rgb(235, 179, 68));
    }
    if item.archive_format.is_some() {
        return (icon::ARCHIVE, ACCENT);
    }
    classify_filename_icon(&item.name, p)
}

fn virtual_item_icon(item: &zipcat_core::vfs::VirtualItem, p: &Palette) -> (char, Color32) {
    if item.is_dir {
        return (icon::FOLDER, Color32::from_rgb(235, 179, 68));
    }
    classify_filename_icon(&item.name, p)
}

fn classify_filename_icon(name: &str, p: &Palette) -> (char, Color32) {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".rs")
        || lower.ends_with(".toml")
        || lower.ends_with(".json")
        || lower.ends_with(".md")
        || lower.ends_with(".txt")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".html")
        || lower.ends_with(".css")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
        || lower.ends_with(".py")
    {
        (icon::CODE, BLUE)
    } else if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".svg")
        || lower.ends_with(".webp")
        || lower.ends_with(".mp4")
        || lower.ends_with(".ico")
    {
        (icon::IMAGE, GREEN)
    } else if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".msi") {
        (icon::APP, PURPLE)
    } else {
        (icon::FILE, p.text_secondary)
    }
}

fn apply_pane_action(
    app: &mut ZipCatApp,
    is_secondary: bool,
    action: PaneAction,
    ctx: &egui::Context,
) {
    match action {
        PaneAction::FocusThisPane => {
            app.secondary_focused = is_secondary;
            app.sync_inspector();
        }
        PaneAction::EnterLocalDir(dir) => {
            app.secondary_focused = is_secondary;
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[app.active_tab]
            };
            pane.navigate_local(dir, true);
            app.sync_inspector();
        }
        PaneAction::EnterArchive(arch) => {
            app.secondary_focused = is_secondary;
            app.try_enter_archive(arch, None, is_secondary);
        }
        PaneAction::SetArchiveSubpath(sub) => {
            app.secondary_focused = is_secondary;
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[app.active_tab]
            };
            pane.set_archive_subpath(sub, true);
            app.sync_inspector();
        }
        PaneAction::GoUp => {
            app.secondary_focused = is_secondary;
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[app.active_tab]
            };
            pane.navigate_up();
            app.sync_inspector();
        }
        PaneAction::GoBack => {
            app.secondary_focused = is_secondary;
            let hist = {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[app.active_tab]
                };
                if let Some(prev) = pane.back_stack.pop() {
                    let cur = pane.current_history_entry();
                    pane.forward_stack.push(cur);
                    Some(prev)
                } else {
                    None
                }
            };
            if let Some(entry) = hist {
                restore_history_entry(app, is_secondary, entry);
            }
        }
        PaneAction::GoForward => {
            app.secondary_focused = is_secondary;
            let hist = {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[app.active_tab]
                };
                if let Some(next) = pane.forward_stack.pop() {
                    let cur = pane.current_history_entry();
                    pane.back_stack.push(cur);
                    Some(next)
                } else {
                    None
                }
            };
            if let Some(entry) = hist {
                restore_history_entry(app, is_secondary, entry);
            }
        }
        PaneAction::Refresh => {
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[app.active_tab]
            };
            pane.refresh();
            app.sync_inspector();
        }
        PaneAction::OpenExtract => {
            app.secondary_focused = is_secondary;
            app.open_extract_dialog();
        }
        PaneAction::OpenCompress(enc) => {
            app.secondary_focused = is_secondary;
            app.open_compress_dialog_for_selection(enc);
        }
        PaneAction::OpenEncrypt => {
            app.secondary_focused = is_secondary;
            app.open_encrypt_dialog();
        }
        PaneAction::TestArchive => {
            app.secondary_focused = is_secondary;
            app.start_test_integrity();
        }
        PaneAction::DeleteSelected => {
            app.secondary_focused = is_secondary;
            app.delete_selected_in_active_pane();
        }
        PaneAction::DualTransferToOther => {
            let (src_paths, target_arch) = if is_secondary {
                let paths = app.secondary_pane.selected_local_paths();
                let tgt = match &app.tabs[app.active_tab].location {
                    PaneLocation::Archive {
                        archive_path,
                        subpath,
                        passphrase,
                        ..
                    } => Some((archive_path.clone(), subpath.clone(), passphrase.clone())),
                    _ => None,
                };
                (paths, tgt)
            } else {
                let paths = app.tabs[app.active_tab].selected_local_paths();
                let tgt = match &app.secondary_pane.location {
                    PaneLocation::Archive {
                        archive_path,
                        subpath,
                        passphrase,
                        ..
                    } => Some((archive_path.clone(), subpath.clone(), passphrase.clone())),
                    _ => None,
                };
                (paths, tgt)
            };
            if let Some((arch_path, sub, pw)) = target_arch {
                app.transfer_local_into_archive(src_paths, arch_path, sub, pw);
            }
        }
        PaneAction::RevealOnDisk(path) => {
            reveal_in_explorer(&path, true);
        }
        PaneAction::CopyText(txt) => {
            ctx.copy_text(txt);
            app.show_toast("Copied to clipboard");
        }
    }
}

fn restore_history_entry(app: &mut ZipCatApp, is_secondary: bool, entry: HistoryEntry) {
    match entry {
        HistoryEntry::Local(dir) => {
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[app.active_tab]
            };
            pane.navigate_local(dir, false);
            app.sync_inspector();
        }
        HistoryEntry::Archive {
            archive_path,
            subpath,
            passphrase,
        } => {
            if let Ok(summary) =
                zipcat_core::archive::list_archive(&archive_path, passphrase.as_ref())
            {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[app.active_tab]
                };
                pane.open_archive_loaded(archive_path, summary, subpath, passphrase, false);
                app.sync_inspector();
            }
        }
    }
}
