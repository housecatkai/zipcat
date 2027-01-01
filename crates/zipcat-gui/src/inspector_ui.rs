//! Right 300px Entry Inspector Panel matching `mockup/zipcat-mockup.html`:
//! - ENTRY DETAILS card (Name, Path, Unpacked, Packed, Ratio, Method, Filenames)
//! - QUICK PREVIEW card (Read-only monospace zero-extract viewer)
//! - CHECKSUMS card (Click-to-copy CRC32, SHA-256, BLAKE3)
//! - Bottom contextual primary CTA button.

use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, Pos2, RichText, Sense, Stroke, StrokeKind,
    Ui, Vec2,
};

use crate::state::{PaneLocation, ZipCatApp};
use crate::theme::{self, ACCENT, GREEN, PURPLE, Palette, icon};

pub fn render_inspector(ui: &mut Ui, ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    if !app.prefs.show_inspector {
        return;
    }

    egui::Panel::right("right_inspector")
        .exact_size(300.0)
        .resizable(false)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(12, 10)),
        )
        .show(ui, |ui| {
            let panel_rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(panel_rect.left() - 12.0, panel_rect.top() - 10.0),
                    Pos2::new(panel_rect.left() - 12.0, panel_rect.bottom() + 10.0),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.spacing_mut().item_spacing.y = 10.0;

            // Header row: "Inspector" + close X
            let mut close_clicked = false;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Inspector")
                        .size(14.0)
                        .strong()
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let close_btn = egui::Button::new(
                        theme::icon_text(ui, icon::CLOSE, "✕", 11.0, p.text_weak),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE);
                    if ui.add(close_btn).on_hover_text("Hide Inspector").clicked() {
                        close_clicked = true;
                    }
                });
            });

            if close_clicked {
                app.prefs.show_inspector = false;
                app.prefs.save();
                return;
            }

            // Card 1: ENTRY DETAILS
            let in_archive = app.active_pane().is_in_archive();
            theme::card_frame(p, Margin::symmetric(11, 10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 5.0;

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("ENTRY DETAILS")
                            .size(10.8)
                            .strong()
                            .color(p.text_weak),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (bg, fg) = if app.inspector.badge_encrypted {
                            (PURPLE.gamma_multiply(0.16), PURPLE)
                        } else {
                            (p.faint_bg, p.text_secondary)
                        };
                        egui::Frame::new()
                            .fill(bg)
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&app.inspector.badge_label)
                                        .size(10.5)
                                        .strong()
                                        .color(fg),
                                );
                            });
                    });
                });

                ui.add_space(2.0);
                theme::kv_row(ui, "Name", &app.inspector.name, None, p);
                theme::kv_row(ui, "Path", &app.inspector.display_path, None, p);
                theme::kv_row(
                    ui,
                    if in_archive { "Unpacked" } else { "Size" },
                    &app.inspector.unpacked_label,
                    None,
                    p,
                );
                theme::kv_row(
                    ui,
                    if in_archive { "Packed" } else { "Format" },
                    &app.inspector.packed_label,
                    None,
                    p,
                );
                theme::kv_row(
                    ui,
                    if in_archive { "Ratio" } else { "Modified" },
                    &app.inspector.ratio_label,
                    if in_archive { Some(p.accent_text) } else { None },
                    p,
                );
                theme::kv_row(ui, "Method", &app.inspector.method_label, None, p);
                theme::kv_row(
                    ui,
                    if in_archive { "Filenames" } else { "Storage" },
                    &app.inspector.filenames_label,
                    if app.inspector.filenames_encrypted {
                        Some(GREEN)
                    } else {
                        Some(p.text_weak)
                    },
                    p,
                );
            });

            // Card 2: QUICK PREVIEW (Read-only)
            theme::card_frame(p, Margin::symmetric(11, 10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 6.0;

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("QUICK PREVIEW")
                            .size(10.8)
                            .strong()
                            .color(p.text_weak),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("Read-only").size(10.5).color(p.text_weak));
                    });
                });

                egui::Frame::new()
                    .fill(p.extreme_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_surf))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(9, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::both()
                            .id_salt("inspector_preview_scroll")
                            .max_height(155.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&app.inspector.preview_text)
                                            .monospace()
                                            .size(11.2)
                                            .color(p.text_secondary),
                                    )
                                    .selectable(true),
                                );
                            });
                    });
            });

            // Card 3: CHECKSUMS (Click to copy)
            let mut copied_toast = false;
            theme::card_frame(p, Margin::symmetric(11, 10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 6.0;

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("CHECKSUMS")
                            .size(10.8)
                            .strong()
                            .color(p.text_weak),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("Click to copy").size(10.5).color(p.text_weak));
                    });
                });

                if copyable_hash_box(ui, &app.inspector.crc_label, p) {
                    ctx.copy_text(app.inspector.crc_label.clone());
                    copied_toast = true;
                }
                if copyable_hash_box(ui, &app.inspector.sha_label, p) {
                    ctx.copy_text(app.inspector.sha_label.clone());
                    copied_toast = true;
                }
                if !in_archive && copyable_hash_box(ui, &app.inspector.blake_label, p) {
                    ctx.copy_text(app.inspector.blake_label.clone());
                    copied_toast = true;
                }
            });

            if copied_toast {
                app.show_toast("Copied checksum to clipboard");
            }

            // Bottom contextual primary action button
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                let target_arch = app.active_pane().target_archive_for_action();
                if in_archive {
                    if ui
                        .add_sized(
                            [ui.available_width(), 32.0],
                            egui::Button::new(
                                RichText::new("Extract Selected")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(theme::ACCENT_BTN)
                            .stroke(Stroke::new(1.0_f32, theme::ACCENT_BTN)),
                        )
                        .clicked()
                    {
                        app.open_extract_dialog();
                    }
                } else if let Some((arch_path, _)) = target_arch {
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - 6.0) * 0.5;
                        if ui
                            .add_sized(
                                [half, 32.0],
                                egui::Button::new(
                                    RichText::new("Open Archive")
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(theme::ACCENT_BTN)
                                .stroke(Stroke::new(1.0_f32, theme::ACCENT_BTN)),
                            )
                            .clicked()
                        {
                            let is_sec = app.prefs.dual_pane && app.secondary_focused;
                            app.try_enter_archive(arch_path, None, is_sec);
                        }
                        if ui
                            .add_sized([half, 32.0], egui::Button::new("Extract…"))
                            .clicked()
                        {
                            app.open_extract_dialog();
                        }
                    });
                } else {
                    let has_sel = matches!(&app.active_pane().location, PaneLocation::Local { .. })
                        && !app.active_pane().selected_local_paths().is_empty();
                    if ui
                        .add_enabled(
                            has_sel,
                            egui::Button::new(
                                RichText::new("Compress Selected…")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(theme::ACCENT_BTN)
                            .stroke(Stroke::new(1.0_f32, theme::ACCENT_BTN))
                            .min_size(Vec2::new(ui.available_width(), 32.0)),
                        )
                        .clicked()
                    {
                        app.open_compress_dialog_for_selection(false);
                    }
                }
            });
        });
}

fn copyable_hash_box(ui: &mut Ui, text: &str, p: &Palette) -> bool {
    let desired = Vec2::new(ui.available_width(), 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let border = if resp.hovered() { ACCENT } else { p.border_surf };
    ui.painter().rect(
        rect,
        CornerRadius::same(3),
        p.extreme_bg,
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );

    let fg = if resp.hovered() {
        p.text_primary
    } else {
        p.text_secondary
    };
    let mut job = egui::text::LayoutJob::single_section(
        text.to_owned(),
        egui::TextFormat {
            font_id: egui::FontId::monospace(10.8),
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: (rect.width() - 12.0).max(20.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(rect.left() + 6.0, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(text)
        .clicked()
}
