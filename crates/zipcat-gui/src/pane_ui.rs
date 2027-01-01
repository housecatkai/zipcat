//! Central File & Archive Explorer workspace:
//! - Compact single-row Archive / Explorer Info Strip
//! - Live Multi-Threaded Transfer Progress Banner
//! - Single / Dual-Pane 7-Zip-style navigable File & Archive tables with breadcrumbs & context menus.

use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Id, Layout, Margin, Pos2, Rect, RichText, Sense,
    Stroke, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use zipcat_core::ArchiveFormat;
use zipcat_core::fs_nav::format_bytes;

use crate::state::{
    ExplorerPane, HistoryEntry, PaneLocation, SortCol, ZipCatApp, reveal_in_explorer,
};
use crate::theme::{self, ACCENT, ACCENT_BTN, BLUE, GREEN, PURPLE, Palette, icon};

/// Deferred actions collected while rendering a pane so borrow rules stay clean.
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
                .inner_margin(Margin::symmetric(12, 10)),
        )
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);

            // 1. Compact Single-Row Archive / Explorer Info Strip
            render_info_strip(ui, app, p);

            // 2. Live Multi-Threaded Job Progress Banner (when active)
            render_job_banner(ui, app, p);

            // 3. Single-Pane or Dual-Pane File & Archive Explorer
            let avail_h = ui.available_height().max(120.0);
            let show_grid = app.prefs.show_grid_lines;
            let filter = app.filter.trim().to_ascii_lowercase();

            if app.prefs.dual_pane {
                let total_w = ui.available_width();
                let gap = 10.0;
                let left_w = ((total_w - gap) * 0.46).max(260.0);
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

fn render_info_strip(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let mut click_encrypt = false;
    let mut click_exit_archive = false;
    let threads = app.prefs.default_threads;

    theme::card_frame(p, Margin::symmetric(12, 7)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            match &app.active_pane().location {
                PaneLocation::Archive { summary, .. } => {
                    theme::status_dot(ui, ACCENT);
                    ui.label(RichText::new("Format:").size(12.2).color(p.text_secondary));
                    ui.label(
                        RichText::new(summary.format.short_badge())
                            .size(12.2)
                            .strong()
                            .color(p.text_primary),
                    );

                    ui.add_space(8.0);
                    theme::status_dot(ui, BLUE);
                    ui.label(RichText::new("Size:").size(12.2).color(p.text_secondary));
                    ui.label(
                        RichText::new(format_bytes(summary.total_packed))
                            .size(12.2)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new(format!(
                            "({:.1}% of {})",
                            summary.ratio_percent(),
                            format_bytes(summary.total_size)
                        ))
                        .size(12.0)
                        .color(p.text_weak),
                    );

                    ui.add_space(8.0);
                    let (shield_fill, shield_fg, shield_txt) = if summary.encrypted {
                        (
                            PURPLE.gamma_multiply(0.16),
                            PURPLE,
                            if summary.headers_encrypted {
                                "AES-256 · Filenames Encrypted"
                            } else {
                                "AES-256 · Data Encrypted"
                            },
                        )
                    } else {
                        (p.faint_bg, p.text_weak, "Unencrypted (Click to lock)")
                    };

                    let shield_resp = egui::Frame::new()
                        .fill(shield_fill)
                        .corner_radius(theme::CONTROL_RADIUS)
                        .inner_margin(Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let g = if summary.encrypted {
                                icon::LOCK
                            } else {
                                icon::UNLOCK
                            };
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
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if ui
                            .small_button(RichText::new("↑ Exit Archive").size(11.5))
                            .on_hover_text("Step back out to the parent folder on disk")
                            .clicked()
                        {
                            click_exit_archive = true;
                        }
                        ui.label(
                            RichText::new(format!("{threads} Threads"))
                                .size(12.0)
                                .strong()
                                .color(p.text_primary),
                        );
                        theme::status_dot(ui, GREEN);
                    });
                }
                PaneLocation::Local { dir, items, .. } => {
                    let archives_count =
                        items.iter().filter(|i| i.archive_format.is_some()).count();

                    theme::status_dot(ui, ACCENT);
                    ui.label(RichText::new("Explorer:").size(12.2).color(p.text_secondary));
                    ui.label(
                        RichText::new(dir.display().to_string())
                            .size(12.2)
                            .strong()
                            .color(p.text_primary),
                    );

                    ui.add_space(8.0);
                    theme::status_dot(ui, BLUE);
                    ui.label(
                        RichText::new(format!(
                            "{} items · {} archive(s)",
                            items.len(),
                            archives_count
                        ))
                        .size(12.2)
                        .color(p.text_secondary),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            RichText::new(format!("{threads} Threads"))
                                .size(12.0)
                                .strong()
                                .color(p.text_primary),
                        );
                        theme::status_dot(ui, GREEN);
                    });
                }
            }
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
        .inner_margin(Margin::symmetric(12, 8))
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
                    ui.add_space(6.0);
                    let stats = if snap.mib_per_sec > 0.1 {
                        format!("{:.0}% · {:.0} MiB/s", snap.fraction * 100.0, snap.mib_per_sec)
                    } else {
                        format!("{:.0}%", snap.fraction * 100.0)
                    };
                    ui.label(RichText::new(stats).size(12.0).color(p.text_secondary));
                });
            });

            ui.add_space(3.0);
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

            // Main File & Archive Table
            egui::Frame::new()
                .inner_margin(Margin::symmetric(4, 2))
                .show(ui, |ui| {
                    ui.push_id(pane_id, |ui| match &pane.location {
                        PaneLocation::Local { .. } => {
                            render_local_table(ui, pane, show_grid, filter, p, actions);
                        }
                        PaneLocation::Archive { .. } => {
                            render_archive_table(ui, pane, show_grid, filter, p, actions);
                        }
                    });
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
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;

                // Back / Forward / Up / Refresh navigation buttons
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
                if nav_icon_btn(ui, true, icon::FOLDER_UP, "↑", "Up one level (Backspace)", p)
                    .clicked()
                {
                    actions.push(PaneAction::GoUp);
                }

                ui.add_space(4.0);

                if pane.editing_address {
                    let edit_id = Id::new((pane_id, "addr_edit"));
                    let resp = ui.add_sized(
                        [(ui.available_width() - 90.0).max(120.0), 24.0],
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

                // Right side: Dual-Pane quick Add-> button, Edit Path button, and item count
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if let Some(lbl) = dual_transfer_label
                        && ui
                            .small_button(RichText::new(lbl).strong().color(p.accent_text))
                            .on_hover_text("Pack selected local files directly into the other pane's archive")
                            .clicked()
                    {
                        actions.push(PaneAction::DualTransferToOther);
                    }

                    if nav_icon_btn(ui, true, icon::REFRESH, "↻", "Refresh (F5)", p).clicked() {
                        actions.push(PaneAction::Refresh);
                    }

                    if ui
                        .small_button(RichText::new("Path").size(11.0).color(p.text_weak))
                        .on_hover_text("Type or paste a folder/archive path")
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
                    .unwrap_or_else(|| path.display().to_string().trim_end_matches('\\').to_owned());
                segments.push((label, path.to_path_buf()));
                cur = path.parent();
            }
            segments.reverse();

            // Keep last 5 segments visible so deep paths never overflow the bar
            let start = segments.len().saturating_sub(5);
            if start > 0 {
                ui.label(RichText::new("… ▸").size(11.5).color(p.text_weak));
            }
            for (idx, (label, target_path)) in segments.iter().enumerate().skip(start) {
                let is_last = idx + 1 == segments.len();
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(12.2)
                        .strong()
                        .color(if is_last { p.text_primary } else { p.text_secondary }),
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
                let p_btn = egui::Button::new(
                    RichText::new(parent_name).size(12.0).color(p.text_weak),
                )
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
                    .size(12.2)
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
                            .size(12.2)
                            .strong()
                            .color(if is_last { p.text_primary } else { p.text_secondary }),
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
// 7-Zip Local Filesystem Explorer Table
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
        ui.add_space(12.0);
        ui.label(RichText::new(format!("Cannot read folder: {err}")).color(theme::BAD));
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
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut clicked_focus = None;
    let mut toggled_check: Option<(String, bool)> = None;

    let avail_h = ui.available_height();
    TableBuilder::new(ui)
        .striped(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .min_scrolled_height(avail_h)
        .max_scroll_height(avail_h)
        .column(Column::exact(28.0))
        .column(Column::remainder().at_least(180.0))
        .column(Column::exact(92.0))
        .column(Column::exact(126.0))
        .column(Column::exact(132.0))
        .header(28.0, |mut header| {
            header.col(|ui| {
                if ui.checkbox(&mut toggle_all, "").changed() {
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
                if header_btn(ui, "Name", sort_col == SortCol::Name, asc, p).clicked() {
                    new_sort = Some(SortCol::Name);
                }
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if header_btn(ui, "Size", sort_col == SortCol::Size, asc, p).clicked() {
                        new_sort = Some(SortCol::Size);
                    }
                });
            });
            header.col(|ui| {
                ui.label(RichText::new("Type").size(12.0).strong().color(p.text_weak));
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("Modified")
                            .size(12.0)
                            .strong()
                            .color(p.text_weak),
                    );
                });
            });
        })
        .body(|mut body| {
            if has_parent {
                body.row(30.0, |mut row| {
                    row.col(|_| {});
                    row.col(|ui| {
                        let resp = draw_row_name(
                            ui,
                            icon::FOLDER_UP,
                            p.text_weak,
                            "..  (Parent folder)",
                            false,
                            show_grid,
                            p,
                        );
                        if resp.clicked() || resp.double_clicked() {
                            actions.push(PaneAction::FocusThisPane);
                            actions.push(PaneAction::GoUp);
                        }
                    });
                    row.col(|_| {});
                    row.col(|_| {});
                    row.col(|_| {});
                });
            }

            for item in &rows {
                let is_sel =
                    pane.focused.as_ref() == Some(&item.name) || pane.checked.contains(&item.name);
                let mut is_chk = pane.checked.contains(&item.name);

                body.row(30.0, |mut row| {
                    row.set_selected(is_sel);
                    row.col(|ui| {
                        if ui.checkbox(&mut is_chk, "").changed() {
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
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let lbl = if item.is_dir {
                                "—".to_owned()
                            } else {
                                format_bytes(item.size)
                            };
                            ui.label(RichText::new(lbl).size(12.5).color(p.text_secondary));
                        });
                    });
                    row.col(|ui| {
                        if let Some(fmt) = item.archive_format {
                            egui::Frame::new()
                                .fill(ACCENT.gamma_multiply(0.15))
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(6, 1))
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
                                "Folder"
                            } else {
                                item.path
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .unwrap_or("File")
                            };
                            ui.label(RichText::new(kind).size(12.0).color(p.text_weak));
                        }
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(&item.modified)
                                    .size(11.8)
                                    .color(p.text_weak),
                            );
                        });
                    });
                });
            }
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
        if ui.button("Encrypt / Re-pack Archive…").clicked() {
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

    if ui.button("Add to New Archive…").clicked() {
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
    if ui
        .button(RichText::new("Delete").color(theme::BAD))
        .clicked()
    {
        actions.push(PaneAction::DeleteSelected);
        ui.close_menu();
    }
}

// ============================================================================
// Virtual Archive Explorer Table (Exact match to `mockup/zipcat-mockup.html`)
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
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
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

    let avail_h = ui.available_height();
    TableBuilder::new(ui)
        .striped(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .min_scrolled_height(avail_h)
        .max_scroll_height(avail_h)
        .column(Column::exact(28.0))
        .column(Column::remainder().at_least(170.0))
        .column(Column::exact(86.0))
        .column(Column::exact(86.0))
        .column(Column::exact(68.0))
        .column(Column::exact(82.0))
        .column(Column::exact(78.0))
        .column(Column::exact(74.0))
        .header(28.0, |mut header| {
            header.col(|ui| {
                if ui.checkbox(&mut toggle_all, "").changed() {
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
                if header_btn(ui, "Name", sort_col == SortCol::Name, asc, p).clicked() {
                    new_sort = Some(SortCol::Name);
                }
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if header_btn(ui, "Size", sort_col == SortCol::Size, asc, p).clicked() {
                        new_sort = Some(SortCol::Size);
                    }
                });
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if header_btn(ui, "Packed", sort_col == SortCol::Packed, asc, p).clicked() {
                        new_sort = Some(SortCol::Packed);
                    }
                });
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if header_btn(ui, "Ratio", sort_col == SortCol::Ratio, asc, p).clicked() {
                        new_sort = Some(SortCol::Ratio);
                    }
                });
            });
            header.col(|ui| {
                ui.label(RichText::new("Method").size(12.0).strong().color(p.text_weak));
            });
            header.col(|ui| {
                ui.label(
                    RichText::new("Encrypted")
                        .size(12.0)
                        .strong()
                        .color(p.text_weak),
                );
            });
            header.col(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new("CRC32").size(12.0).strong().color(p.text_weak));
                });
            });
        })
        .body(|mut body| {
            // ".." row climbs up inside archive or exits archive to local parent folder!
            body.row(30.0, |mut row| {
                let up_label = if subpath.is_empty() {
                    "..  (Exit archive to folder)"
                } else {
                    ".."
                };
                row.col(|_| {});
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
                for _ in 0..6 {
                    row.col(|_| {});
                }
            });

            for item in &rows {
                let is_sel =
                    pane.focused.as_ref() == Some(&item.name) || pane.checked.contains(&item.name);
                let mut is_chk = pane.checked.contains(&item.name);

                body.row(30.0, |mut row| {
                    row.set_selected(is_sel);
                    row.col(|ui| {
                        if ui.checkbox(&mut is_chk, "").changed() {
                            toggled_check = Some((item.name.clone(), is_chk));
                        }
                    });
                    row.col(|ui| {
                        let (g, col) = virtual_item_icon(item, p);
                        let resp = draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                        if resp.clicked() {
                            clicked_focus = Some(item.name.clone());
                        }
                        if resp.double_clicked() {
                            clicked_focus = Some(item.name.clone());
                            if item.is_dir {
                                actions.push(PaneAction::SetArchiveSubpath(item.full_path.clone()));
                            } else {
                                actions.push(PaneAction::OpenExtract);
                            }
                        }
                        resp.context_menu(|ui| {
                            clicked_focus = Some(item.name.clone());
                            ui.set_min_width(190.0);
                            if item.is_dir && ui.button("Open Folder").clicked() {
                                actions
                                    .push(PaneAction::SetArchiveSubpath(item.full_path.clone()));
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
                                actions.push(PaneAction::CopyText(format!("/{}", item.full_path)));
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui
                                .button(RichText::new("Delete from Archive").color(theme::BAD))
                                .clicked()
                            {
                                actions.push(PaneAction::DeleteSelected);
                                ui.close_menu();
                            }
                        });
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_bytes(item.size))
                                    .size(12.5)
                                    .color(p.text_secondary),
                            );
                        });
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_bytes(item.packed_size))
                                    .size(12.5)
                                    .color(p.text_secondary),
                            );
                        });
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            // Heat-tinted orange ratio pill matching `.ratio-pill` in mockup!
                            egui::Frame::new()
                                .fill(p.heat_bg)
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(6, 1))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.1}%", item.ratio_percent()))
                                            .size(11.5)
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                });
                        });
                    });
                    row.col(|ui| {
                        egui::Frame::new()
                            .fill(p.faint_bg)
                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&item.method).size(10.8).color(p.text_weak),
                                );
                            });
                    });
                    row.col(|ui| {
                        if item.encrypted {
                            egui::Frame::new()
                                .fill(PURPLE.gamma_multiply(0.16))
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(5, 1))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("AES-256")
                                            .size(10.5)
                                            .strong()
                                            .color(PURPLE),
                                    );
                                });
                        } else {
                            ui.label(RichText::new("None").size(11.5).color(p.text_weak));
                        }
                    });
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let crc_txt = item
                                .crc32
                                .map(|c| format!("{c:08X}"))
                                .unwrap_or_else(|| "—".into());
                            ui.label(
                                RichText::new(crc_txt)
                                    .monospace()
                                    .size(11.2)
                                    .color(p.text_weak),
                            );
                        });
                    });
                });
            }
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

fn header_btn(ui: &mut Ui, label: &str, active: bool, asc: bool, p: &Palette) -> egui::Response {
    let text = if active {
        format!("{label} {}", if asc { "▴" } else { "▾" })
    } else {
        label.to_owned()
    };
    ui.add(
        egui::Button::new(RichText::new(text).size(12.0).strong().color(if active {
            p.text_primary
        } else {
            p.text_weak
        }))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE),
    )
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
    let avail = ui.available_size();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(avail.x.max(40.0), 26.0), Sense::click());

    if show_grid {
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.bottom()),
                Pos2::new(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.5)),
        );
    }

    if !selected && resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(3), p.row_hover);
    }

    let mut x = rect.left() + 4.0;
    if theme::has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(x + 6.0, rect.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(13.5, egui::FontFamily::Name(theme::ICON_FONT.into())),
            icon_color,
        );
        x += 20.0;
    }

    let fg = if selected {
        p.selection_text
    } else {
        p.text_primary
    };
    let mut job = egui::text::LayoutJob::single_section(
        name.to_owned(),
        egui::TextFormat {
            font_id: FontId::proportional(12.8),
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: (rect.right() - x - 4.0).max(16.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(x, rect.center().y - galley.size().y * 0.5),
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
            if let Ok(summary) = zipcat_core::archive::list_archive(&archive_path, passphrase.as_ref()) {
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
