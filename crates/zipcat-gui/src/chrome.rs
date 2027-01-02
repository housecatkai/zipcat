//! Clean, distraction-free window chrome:
//! - 8-direction borderless resize grips + subtle 1px frame border
//! - 38px Titlebar with ZipCat mark, multi-tab Explorer strip, theme toggle, and window controls
//! - Responsive Action Ribbon that adapts dynamically to window width
//! - Collapsed-by-default left rail (zero file/archive history logging)
//! - Minimal, quiet 26px Status Bar.

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Id, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions, Ui, Vec2,
};
use zipcat_core::fs_nav::{PinnedKind, format_bytes};

use crate::logo;
use crate::state::{PaneLocation, ZipCatApp};
use crate::theme::{self, ACCENT, GREEN, PURPLE, Palette, WARN, icon};

/// Draw outer 1px window border and handle 8-direction borderless resize grips.
pub fn window_border_and_resize(ctx: &egui::Context, p: &Palette) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }

    let rect = ctx.content_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        Id::unique("zipcat-window-frame"),
    ));
    painter.rect_stroke(
        rect.shrink(0.5),
        0.0,
        Stroke::new(1.0_f32, p.border_surf),
        StrokeKind::Inside,
    );

    const EDGE: f32 = 5.0;
    let (pos, pressed) = ctx.input(|i| (i.pointer.hover_pos(), i.pointer.primary_pressed()));
    if let Some(pt) = pos {
        let left = pt.x <= rect.left() + EDGE;
        let right = pt.x >= rect.right() - EDGE;
        let top = pt.y <= rect.top() + EDGE;
        let bottom = pt.y >= rect.bottom() - EDGE;
        let dir = match (left, right, top, bottom) {
            (true, _, true, _) => Some((
                egui::ResizeDirection::NorthWest,
                egui::CursorIcon::ResizeNwSe,
            )),
            (_, true, true, _) => Some((
                egui::ResizeDirection::NorthEast,
                egui::CursorIcon::ResizeNeSw,
            )),
            (true, _, _, true) => Some((
                egui::ResizeDirection::SouthWest,
                egui::CursorIcon::ResizeNeSw,
            )),
            (_, true, _, true) => Some((
                egui::ResizeDirection::SouthEast,
                egui::CursorIcon::ResizeNwSe,
            )),
            (true, _, _, _) => Some((
                egui::ResizeDirection::West,
                egui::CursorIcon::ResizeHorizontal,
            )),
            (_, true, _, _) => Some((
                egui::ResizeDirection::East,
                egui::CursorIcon::ResizeHorizontal,
            )),
            (_, _, true, _) => Some((egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical)),
            (_, _, _, true) => Some((egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical)),
            _ => None,
        };
        if let Some((resize_dir, cursor)) = dir {
            ctx.set_cursor_icon(cursor);
            if pressed {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(resize_dir));
            }
        }
    }
}

/// Custom 40px Titlebar (Obsidian Studio) with ZipCat mark, detached pill tabs, theme switcher, and window buttons.
pub fn render_titlebar(ui: &mut Ui, ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    egui::Panel::top("custom_titlebar")
        .exact_size(40.0)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.titlebar_bg)
                .inner_margin(Margin {
                    left: 12,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }),
        )
        .show(ui, |ui| {
            let bar_rect = ui.max_rect();
            ui.painter().line_segment(
                [bar_rect.left_bottom(), bar_rect.right_bottom()],
                Stroke::new(1.0_f32, p.border_surf),
            );

            // Background titlebar drag & double-click maximize (placed behind widgets like TaskCat)
            let drag_rect = Rect::from_min_max(
                bar_rect.min,
                Pos2::new(
                    (bar_rect.right() - 195.0).max(bar_rect.left()),
                    bar_rect.bottom(),
                ),
            );
            let bg_drag = ui.interact(
                drag_rect,
                Id::unique("custom_titlebar_bg_drag"),
                Sense::click_and_drag(),
            );
            if bg_drag.double_clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
            } else if bg_drag.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Brand Logo + Name + hairline divider
                let logo_id = Id::unique("zipcat-titlebar-logo");
                let logo_tex = ui
                    .data(|d| d.get_temp::<TextureHandle>(logo_id))
                    .unwrap_or_else(|| {
                        let tex = ui.ctx().load_texture(
                            "zipcat-logo-32",
                            egui::ColorImage::from_rgba_unmultiplied([32, 32], &logo::rgba(32)),
                            TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(logo_id, tex.clone()));
                        tex
                    });
                ui.add(egui::Image::new(&logo_tex).fit_to_exact_size(Vec2::new(19.0, 19.0)));
                ui.label(
                    RichText::new("ZipCat")
                        .size(13.5)
                        .strong()
                        .color(p.text_primary),
                );

                ui.add_space(4.0);
                let (sep, _) = ui.allocate_exact_size(Vec2::new(1.0, 16.0), Sense::hover());
                ui.painter().rect_filled(sep, 0.0, p.border_surf);
                ui.add_space(4.0);

                // Multi-Tab Strip
                let mut switch_to = None;
                let mut close_idx = None;
                let tab_count = app.tabs.len();

                let active_idx = app.active_tab_index();
                for (idx, tab) in app.tabs.iter().enumerate() {
                    let is_active = idx == active_idx && !app.downloads_view_active;
                    let title = tab.tab_title();
                    let is_enc = tab.is_encrypted_archive() || tab.is_veracrypt();
                    let is_arch = tab.is_in_archive();
                    let is_remote = tab.is_remote();
                    let is_unenc_remote = tab.is_unencrypted_remote();
                    let closable = tab_count > 1 || is_arch || is_remote || tab.is_veracrypt();

                    let tab_resp = draw_titlebar_tab(
                        ui,
                        idx,
                        &title,
                        is_active,
                        is_arch,
                        is_enc,
                        is_remote,
                        is_unenc_remote,
                        closable,
                        p,
                    );
                    if tab_resp.clicked_tab {
                        switch_to = Some(idx);
                    }
                    if tab_resp.clicked_close {
                        close_idx = Some(idx);
                    }
                }

                if let Some(idx) = switch_to {
                    app.downloads_view_active = false;
                    app.active_tab = idx;
                    app.secondary_focused = false;
                    app.sync_inspector();
                }
                if let Some(idx) = close_idx {
                    app.close_tab(idx);
                }

                // "+" New Tab button
                let (plus_rect, plus_resp) =
                    ui.allocate_exact_size(Vec2::new(26.0, 26.0), Sense::click());
                if plus_resp.hovered() {
                    ui.painter()
                        .rect_filled(plus_rect, theme::CONTROL_RADIUS, p.ctrl_hover);
                }
                ui.painter().text(
                    plus_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "+",
                    FontId::proportional(15.5),
                    if plus_resp.hovered() {
                        p.text_primary
                    } else {
                        p.text_weak
                    },
                );
                if plus_resp.on_hover_text("New Explorer Tab (Ctrl+T)").clicked() {
                    app.downloads_view_active = false;
                    app.add_new_tab();
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if draw_window_controls(ui, ctx, is_maximized, app.prefs.close_to_tray, p) {
                        if app.prefs.close_to_tray && !app.tray.is_quit_requested() {
                            app.hide_to_system_tray(ctx);
                        } else {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }

                    ui.add_space(8.0);
                    let theme_btn = egui::Button::new(
                        RichText::new(app.prefs.theme.label())
                            .size(11.5)
                            .color(p.text_secondary),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::new(1.0_f32, p.border_ctrl))
                    .min_size(Vec2::new(50.0, 24.0));
                    if ui
                        .add(theme_btn)
                        .on_hover_text("Switch Dark / OLED / Light theme")
                        .clicked()
                    {
                        app.prefs.theme = app.prefs.theme.next();
                        app.prefs.theme.apply(ctx);
                        app.prefs.save();
                    }
                });
            });
        });
}

struct TabHit {
    clicked_tab: bool,
    clicked_close: bool,
}

#[allow(clippy::too_many_arguments)]
fn draw_titlebar_tab(
    ui: &mut Ui,
    tab_idx: usize,
    title: &str,
    active: bool,
    is_archive: bool,
    is_encrypted: bool,
    is_remote: bool,
    is_unenc_remote: bool,
    closable: bool,
    p: &Palette,
) -> TabHit {
    let font = FontId::proportional(12.2);
    let text_w = ui
        .fonts_mut(|f| f.layout_no_wrap(title.to_owned(), font.clone(), p.text_primary))
        .size()
        .x
        .min(155.0);
    let extra = 28.0 + if closable { 18.0 } else { 0.0 };
    let tab_w = (text_w + extra).clamp(96.0, 205.0);

    let (outer, _) = ui.allocate_exact_size(Vec2::new(tab_w, 40.0), Sense::hover());
    let tab_rect = Rect::from_center_size(outer.center(), Vec2::new(tab_w, 28.0));

    // Non-overlapping hit regions: `body_hit_rect` stops strictly left of `close_rect`
    // so `tab_resp` never intercepts hover or click events intended for the `×` close button!
    let close_rect = Rect::from_center_size(
        Pos2::new(tab_rect.right() - 13.0, tab_rect.center().y),
        Vec2::new(19.0, 19.0),
    );
    let body_right = if closable {
        (close_rect.left() - 2.0).max(tab_rect.left() + 24.0)
    } else {
        tab_rect.right()
    };
    let body_hit_rect = Rect::from_min_max(tab_rect.min, Pos2::new(body_right, tab_rect.bottom()));

    let tab_resp =
        ui.interact(body_hit_rect, ui.scope_id().with(("tab_body", tab_idx)), Sense::click());
    let close_resp = if closable {
        Some(ui.interact(
            close_rect,
            ui.scope_id().with(("tab_close", tab_idx)),
            Sense::click(),
        ))
    } else {
        None
    };

    let any_hovered = tab_resp.hovered() || close_resp.as_ref().is_some_and(|r| r.hovered());

    // Obsidian Studio detached pill tab styling
    if active {
        ui.painter().rect(
            tab_rect,
            theme::CONTROL_RADIUS,
            p.window_bg,
            Stroke::new(1.0_f32, p.border_ctrl),
            StrokeKind::Inside,
        );
    } else if any_hovered {
        ui.painter()
            .rect_filled(tab_rect, theme::CONTROL_RADIUS, p.row_hover);
    }

    let (glyph, g_col) = if is_unenc_remote {
        (icon::WARNING, WARN)
    } else if is_remote {
        (icon::GLOBE, GREEN)
    } else if is_encrypted {
        (icon::LOCK, PURPLE)
    } else if is_archive {
        (icon::ARCHIVE, ACCENT)
    } else {
        (icon::FOLDER, if active { ACCENT } else { p.text_weak })
    };
    let mut text_x = tab_rect.left() + 10.0;
    if active && !is_unenc_remote && !is_remote && !is_encrypted {
        ui.painter()
            .circle_filled(Pos2::new(text_x + 3.0, tab_rect.center().y), 3.0, g_col);
        text_x += 12.0;
    } else if theme::has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(text_x + 5.0, tab_rect.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(11.5, FontFamily::Name(theme::ICON_FONT.into())),
            g_col,
        );
        text_x += 16.0;
    }

    let max_label_w = (if closable {
        close_rect.left() - text_x - 4.0
    } else {
        tab_rect.right() - text_x - 8.0
    })
    .max(16.0);
    let fg = if active || any_hovered {
        p.text_primary
    } else {
        p.text_weak
    };
    let mut job = egui::text::LayoutJob::single_section(
        title.to_owned(),
        egui::TextFormat {
            font_id: font,
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_label_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(text_x, tab_rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    let mut clicked_close = tab_resp.middle_clicked();
    if let Some(cr) = close_resp {
        if cr.hovered() {
            ui.painter()
                .rect_filled(close_rect.shrink(1.5), CornerRadius::same(4), p.ctrl_hover);
        }
        let c = close_rect.center();
        let s = Stroke::new(
            1.25_f32,
            if cr.hovered() {
                p.text_primary
            } else {
                p.text_weak
            },
        );
        ui.painter().line_segment(
            [Pos2::new(c.x - 3.5, c.y - 3.5), Pos2::new(c.x + 3.5, c.y + 3.5)],
            s,
        );
        ui.painter().line_segment(
            [Pos2::new(c.x + 3.5, c.y - 3.5), Pos2::new(c.x - 3.5, c.y + 3.5)],
            s,
        );
        let cr = cr
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("Close tab (Ctrl+W)");
        if cr.clicked() {
            clicked_close = true;
        }
    }

    TabHit {
        clicked_tab: tab_resp.clicked() && !clicked_close,
        clicked_close,
    }
}

fn draw_window_controls(
    ui: &mut Ui,
    ctx: &egui::Context,
    is_maximized: bool,
    close_to_tray: bool,
    p: &Palette,
) -> bool {
    let mut clicked_close = false;
    let (c_rect, c_resp) = ui.allocate_exact_size(Vec2::new(44.0, 38.0), Sense::click());
    if c_resp.hovered() {
        ui.painter()
            .rect_filled(c_rect, 0.0, Color32::from_rgb(0xc4, 0x2b, 0x1c));
    }
    let c_fg = if c_resp.hovered() {
        Color32::WHITE
    } else {
        p.text_weak
    };
    let c = c_rect.center();
    let cs = Stroke::new(1.25_f32, c_fg);
    ui.painter().line_segment(
        [Pos2::new(c.x - 4.5, c.y - 4.5), Pos2::new(c.x + 4.5, c.y + 4.5)],
        cs,
    );
    ui.painter().line_segment(
        [Pos2::new(c.x + 4.5, c.y - 4.5), Pos2::new(c.x - 4.5, c.y + 4.5)],
        cs,
    );
    let close_tip = if close_to_tray {
        "Close to System Tray (keeps downloads active in background)"
    } else {
        "Close"
    };
    if c_resp.on_hover_text(close_tip).clicked() {
        clicked_close = true;
    }

    let (m_rect, m_resp) = ui.allocate_exact_size(Vec2::new(44.0, 38.0), Sense::click());
    if m_resp.hovered() {
        ui.painter().rect_filled(m_rect, 0.0, p.ctrl_hover);
    }
    let mc = m_rect.center();
    let ms = Stroke::new(
        1.2_f32,
        if m_resp.hovered() {
            p.text_primary
        } else {
            p.text_weak
        },
    );
    if is_maximized {
        let r1 = Rect::from_center_size(Pos2::new(mc.x - 1.5, mc.y + 1.5), Vec2::new(7.5, 7.5));
        let r2 = Rect::from_center_size(Pos2::new(mc.x + 1.5, mc.y - 1.5), Vec2::new(7.5, 7.5));
        ui.painter().rect_stroke(r2, 1.0, ms, StrokeKind::Middle);
        ui.painter().rect_filled(r1, 1.0, p.titlebar_bg);
        ui.painter().rect_stroke(r1, 1.0, ms, StrokeKind::Middle);
    } else {
        let r = Rect::from_center_size(mc, Vec2::new(9.0, 9.0));
        ui.painter().rect_stroke(r, 1.0, ms, StrokeKind::Middle);
    }
    if m_resp
        .on_hover_text(if is_maximized { "Restore" } else { "Maximize" })
        .clicked()
    {
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
    }

    let (n_rect, n_resp) = ui.allocate_exact_size(Vec2::new(44.0, 38.0), Sense::click());
    if n_resp.hovered() {
        ui.painter().rect_filled(n_rect, 0.0, p.ctrl_hover);
    }
    let nc = n_rect.center();
    ui.painter().line_segment(
        [Pos2::new(nc.x - 5.0, nc.y), Pos2::new(nc.x + 5.0, nc.y)],
        Stroke::new(
            1.25_f32,
            if n_resp.hovered() {
                p.text_primary
            } else {
                p.text_weak
            },
        ),
    );
    if n_resp.on_hover_text("Minimize").clicked() {
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
    }
    clicked_close
}

/// Slim Obsidian Studio Ghost Command Ribbon (`42px`).
pub fn render_action_ribbon(ui: &mut Ui, ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let has_target_archive = app.active_pane().target_archive_for_action().is_some();
    let win_w = ctx.content_rect().width();
    let compact_ribbon = win_w < 930.0;

    egui::Panel::top("action_ribbon")
        .exact_size(42.0)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(12, 6)),
        )
        .show(ui, |ui| {
            let rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(rect.left() - 12.0, rect.bottom() + 6.0),
                    Pos2::new(rect.right() + 12.0, rect.bottom() + 6.0),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;

                if theme::primary_button(ui, has_target_archive, Some(icon::EXTRACT), "Extract")
                    .on_hover_text("Extract opened or selected archive")
                    .clicked()
                {
                    app.open_extract_dialog();
                }

                if theme::ghost_action_button(ui, true, Some(icon::ADD), Some(ACCENT), "Compress", p)
                    .on_hover_text("Create a new archive from selected files or folders (Ctrl+N)")
                    .clicked()
                {
                    app.open_compress_dialog_for_selection(false);
                }

                if theme::ghost_action_button(ui, true, Some(icon::LOCK), Some(PURPLE), "Encrypt", p)
                    .on_hover_text("Encrypt archive contents and filenames with AES-256")
                    .clicked()
                {
                    app.open_encrypt_dialog();
                }

                if theme::ghost_action_button(
                    ui,
                    has_target_archive,
                    Some(icon::CHECK),
                    Some(theme::GREEN),
                    "Test",
                    p,
                )
                .on_hover_text("Verify archive integrity across CPU threads")
                .clicked()
                {
                    app.start_test_integrity();
                }

                if theme::danger_button(ui, true, Some(icon::DELETE), "Delete", p)
                    .on_hover_text("Delete selected items (Del)")
                    .clicked()
                {
                    app.delete_selected_in_active_pane();
                }

                ui.add_space(2.0);
                let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 18.0), Sense::hover());
                ui.painter().rect_filled(sep_rect, 0.0, p.border_surf);
                ui.add_space(2.0);

                if theme::ghost_action_button(ui, true, Some(icon::GLOBE), Some(GREEN), "Remote", p)
                    .on_hover_text("Connect to SFTP / SSH / FTPS / FTP servers & Encrypted Vault (Ctrl+K)")
                    .clicked()
                {
                    app.open_site_manager();
                }

                let vc_mounts = app.vc.list_mounts();
                let vc_lbl = if vc_mounts.is_empty() {
                    "Vaults".to_owned()
                } else {
                    format!("Vaults ({})", vc_mounts.len())
                };
                if theme::ghost_action_button(
                    ui,
                    true,
                    Some(icon::LOCK),
                    Some(PURPLE),
                    &vc_lbl,
                    p,
                )
                .on_hover_text(
                    "ZipCat Encryption System — Create, Mount & Manage Encrypted Containers (Ctrl+M · Dismount All Ctrl+Shift+D)",
                )
                .clicked()
                {
                    let is_sec = app.prefs.dual_pane && app.secondary_focused;
                    app.open_vc_manager(crate::vc_modals_ui::VcModalTab::Mount, None, is_sec);
                }

                let dl_snap = app.dl.snapshot();
                let dl_live = dl_snap.active_downloads + dl_snap.seeding_torrents;
                let dl_lbl = if dl_live > 0 {
                    format!("Downloads ({dl_live})")
                } else {
                    "Downloads".to_owned()
                };
                if theme::pill_toggle_button(
                    ui,
                    app.downloads_view_active,
                    icon::DOWNLOADS,
                    Some(&dl_lbl),
                    p,
                )
                .on_hover_text(
                    "Multi-Threaded Chunked Web Downloader, BitTorrent Client & VPN Guard (Ctrl+J)",
                )
                .clicked()
                {
                    app.downloads_view_active = !app.downloads_view_active;
                }

                // Right side: Compact Pill Toggles (Inspector, Transfers, Dual Pane) + Recessed Filter Box
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if theme::pill_toggle_button(
                        ui,
                        app.prefs.show_inspector,
                        icon::INSPECTOR,
                        if compact_ribbon { None } else { Some("Info") },
                        p,
                    )
                    .on_hover_text("Toggle Entry Inspector & Quick Preview")
                    .clicked()
                    {
                        app.prefs.show_inspector = !app.prefs.show_inspector;
                        app.prefs.save();
                        if app.prefs.show_inspector {
                            app.sync_inspector();
                        }
                    }

                    let t_snap = app.net.transfers.snapshot();
                    let active_n = t_snap.active_count + t_snap.queued_count;
                    let tx_badge = if active_n > 0 {
                        Some(format!("{active_n}"))
                    } else if !compact_ribbon {
                        Some("Transfers".to_owned())
                    } else {
                        None
                    };
                    if theme::pill_toggle_button(
                        ui,
                        active_n > 0 || app.prefs.show_transfer_drawer,
                        icon::TRANSFER,
                        tx_badge.as_deref(),
                        p,
                    )
                    .on_hover_text("Toggle Real-Time Multi-Threaded Transfer Manager")
                    .clicked()
                    {
                        if app.prefs.show_transfer_drawer && !app.prefs.transfer_drawer_expanded {
                            app.prefs.transfer_drawer_expanded = true;
                        } else {
                            app.prefs.show_transfer_drawer = !app.prefs.show_transfer_drawer;
                            if app.prefs.show_transfer_drawer {
                                app.prefs.transfer_drawer_expanded = true;
                            }
                        }
                        app.prefs.save();
                    }

                    if theme::pill_toggle_button(
                        ui,
                        app.prefs.dual_pane,
                        icon::SPLIT,
                        if compact_ribbon { None } else { Some("Dual") },
                        p,
                    )
                    .on_hover_text("Toggle Dual-Pane Explorer (Local, Archive & Same-Server Remote)")
                    .clicked()
                    {
                        app.prefs.dual_pane = !app.prefs.dual_pane;
                        if !app.prefs.dual_pane {
                            app.secondary_focused = false;
                        }
                        app.prefs.save();
                        app.sync_inspector();
                    }

                    let search_w = (ui.available_width() - 8.0).clamp(120.0, 215.0);
                    ui.add_sized(
                        [search_w, 28.0],
                        egui::TextEdit::singleline(&mut app.filter)
                            .id(Id::unique("ribbon_filter_input"))
                            .hint_text("Filter files…"),
                    );
                });
            });
        });
}

/// Slim collapsible left sidebar (collapsed to `46px` by default; zero recent-file tracking).
pub fn render_sidebar(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let collapsed = app.prefs.sidebar_collapsed;
    let width = if collapsed { 46.0 } else { 188.0 };

    egui::Panel::left("left_sidebar")
        .exact_size(width)
        .resizable(false)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(if collapsed { 6 } else { 8 }, 10)),
        )
        .show(ui, |ui| {
            let panel_rect = ui.max_rect();
            let margin_x = if collapsed { 6.0 } else { 8.0 };
            ui.painter().line_segment(
                [
                    Pos2::new(panel_rect.right() + margin_x, panel_rect.top() - 10.0),
                    Pos2::new(panel_rect.right() + margin_x, panel_rect.bottom() + 10.0),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.spacing_mut().item_spacing.y = 3.0;

            // Collapse / Expand Toggle
            if collapsed {
                ui.vertical_centered(|ui| {
                    let btn = egui::Button::new(RichText::new("»").size(14.0).color(p.text_weak))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE)
                        .min_size(Vec2::new(36.0, 26.0));
                    if ui.add(btn).on_hover_text("Expand sidebar").clicked() {
                        app.prefs.sidebar_collapsed = false;
                        app.prefs.save();
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("ACTIONS")
                            .size(10.5)
                            .strong()
                            .color(p.text_weak),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let btn =
                            egui::Button::new(RichText::new("«").size(13.5).color(p.text_weak))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE);
                        if ui.add(btn).on_hover_text("Collapse sidebar").clicked() {
                            app.prefs.sidebar_collapsed = true;
                            app.prefs.save();
                        }
                    });
                });
            }

            if theme::sidebar_nav_item(ui, false, collapsed, icon::ADD, ACCENT, "New Archive…", p)
                .clicked()
            {
                app.open_compress_dialog_for_selection(false);
            }

            if theme::sidebar_nav_item(
                ui,
                false,
                collapsed,
                icon::ARCHIVE,
                p.text_secondary,
                "Open Archive…",
                p,
            )
            .clicked()
                && let Some(picked) = rfd::FileDialog::new()
                    .set_title("Open Archive")
                    .add_filter(
                        "Archives",
                        &["7z", "zip", "tar", "gz", "tgz", "zst", "tzst", "001"],
                    )
                    .pick_file()
            {
                let is_sec = app.prefs.dual_pane && app.secondary_focused;
                app.try_enter_archive(picked, None, is_sec);
            }

            if theme::sidebar_nav_item(
                ui,
                app.site_modal.open,
                collapsed,
                icon::GLOBE,
                GREEN,
                "Remote Servers…",
                p,
            )
            .clicked()
            {
                app.open_site_manager();
            }

            if theme::sidebar_nav_item(
                ui,
                app.vc_modal.open,
                collapsed,
                icon::LOCK,
                PURPLE,
                "Encryption System…",
                p,
            )
            .clicked()
            {
                let is_sec = app.prefs.dual_pane && app.secondary_focused;
                app.open_vc_manager(crate::vc_modals_ui::VcModalTab::Mount, None, is_sec);
            }

            if theme::sidebar_nav_item(
                ui,
                app.downloads_view_active,
                collapsed,
                icon::DOWNLOADS,
                theme::BLUE,
                "Downloads & Torrents",
                p,
            )
            .clicked()
            {
                app.downloads_view_active = !app.downloads_view_active;
            }

            ui.add_space(8.0);
            let (div_top, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(div_top, 0.0, p.border_surf);
            ui.add_space(6.0);

            if !collapsed {
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("PLACES & DRIVES")
                            .size(10.5)
                            .strong()
                            .color(p.text_weak),
                    );
                    if app.prefs.dual_pane {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let target_tag = if app.secondary_focused { "LEFT" } else { "RIGHT" };
                            egui::Frame::new()
                                .fill(ACCENT.gamma_multiply(0.16))
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(5, 1))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(target_tag)
                                            .size(9.5)
                                            .strong()
                                            .color(p.accent_text),
                                    );
                                });
                        });
                    }
                });
            }

            let target_is_secondary = app.prefs.dual_pane && app.secondary_focused;
            let cur_local_dir = match &app.active_pane().location {
                PaneLocation::Local { dir, .. } => Some(dir.clone()),
                _ => None,
            };

            let pinned_snapshot = app.pinned.clone();
            for place in &pinned_snapshot {
                let is_here = cur_local_dir.as_ref() == Some(&place.path);
                let glyph = match place.kind {
                    PinnedKind::Downloads => icon::DOWNLOADS,
                    PinnedKind::Documents => icon::FILE,
                    PinnedKind::Desktop => icon::DESKTOP,
                    PinnedKind::Home => icon::HOME,
                };
                let resp = theme::sidebar_nav_item(
                    ui,
                    is_here,
                    collapsed,
                    glyph,
                    theme::BLUE,
                    place.label,
                    p,
                );
                let resp = if app.prefs.dual_pane {
                    resp.on_hover_text(format!(
                        "Open {} in {} pane",
                        place.label,
                        if target_is_secondary { "Left" } else { "Right" }
                    ))
                } else {
                    resp
                };
                if resp.clicked() {
                    app.downloads_view_active = false;
                    if target_is_secondary {
                        app.secondary_pane.navigate_local(place.path.clone(), true);
                    } else {
                        let idx = app.active_tab_index();
                        app.tabs[idx].navigate_local(place.path.clone(), true);
                    }
                    app.sync_inspector();
                }
            }

            let cur_vc_mount = app.active_pane().vc_mount_id();
            for m in app.vc.list_mounts() {
                let is_here = cur_vc_mount == Some(m.id);
                let label = if let Some(d) = m.drive_letter {
                    format!("Vault ({d}:) {}", m.container_name)
                } else {
                    format!("Vault · {}", m.container_name)
                };
                if theme::sidebar_nav_item(ui, is_here, collapsed, icon::LOCK, PURPLE, &label, p)
                    .clicked()
                {
                    app.downloads_view_active = false;
                    app.open_mounted_vc_in_pane(m.id, target_is_secondary);
                }
            }

            let drives_snapshot = app.drives.clone();
            for drive in &drives_snapshot {
                let is_here = cur_local_dir.as_ref() == Some(drive);
                let label = format!(
                    "Local Disk ({})",
                    drive.display().to_string().trim_end_matches('\\')
                );
                let resp = theme::sidebar_nav_item(
                    ui,
                    is_here,
                    collapsed,
                    icon::DRIVE,
                    p.text_secondary,
                    &label,
                    p,
                );
                let resp = if app.prefs.dual_pane {
                    resp.on_hover_text(format!(
                        "Open {label} in {} pane",
                        if target_is_secondary { "Left" } else { "Right" }
                    ))
                } else {
                    resp
                };
                if resp.clicked() {
                    app.downloads_view_active = false;
                    if target_is_secondary {
                        app.secondary_pane.navigate_local(drive.clone(), true);
                    } else {
                        let idx = app.active_tab_index();
                        app.tabs[idx].navigate_local(drive.clone(), true);
                    }
                    app.sync_inspector();
                }
            }

            // Bottom pinned Settings button
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                if theme::sidebar_nav_item(
                    ui,
                    app.settings_open,
                    collapsed,
                    icon::SETTINGS,
                    p.text_weak,
                    "Settings",
                    p,
                )
                .clicked()
                {
                    app.shell_registered = zipcat_sys::is_shell_extension_registered();
                    app.is_default_handler = zipcat_sys::is_default_archive_handler();
                    app.dl_ui.magnet_registered = zipcat_sys::is_magnet_handler_registered();
                    app.settings_open = true;
                }
                ui.add_space(4.0);
                let (div_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(div_rect, 0.0, p.border_surf);
            });
        });
}

/// Quiet, clean 26px Bottom Status Bar.
pub fn render_statusbar(ui: &mut Ui, app: &ZipCatApp, p: &Palette) {
    if app.downloads_view_active {
        let snap = app.dl.snapshot();
        egui::Panel::bottom("statusbar")
            .exact_size(26.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.titlebar_bg)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| {
                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        Pos2::new(rect.left() - 14.0, rect.top()),
                        Pos2::new(rect.right() + 14.0, rect.top()),
                    ],
                    Stroke::new(1.0_f32, p.border_surf),
                );
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    if snap.mode.is_remote() {
                        let r_col = if snap.remote_conn.is_connected() {
                            theme::BLUE
                        } else {
                            WARN
                        };
                        ui.label(
                            RichText::new(format!("Remote Mode · {}", snap.remote_conn.badge_text()))
                                .size(11.4)
                                .strong()
                                .color(r_col),
                        );
                    } else {
                        let vpn_col = if snap.vpn_status.is_protected() {
                            GREEN
                        } else {
                            WARN
                        };
                        ui.label(
                            RichText::new(format!(
                                "Local Engine · {}",
                                snap.vpn_status.toolbar_badge()
                            ))
                            .size(11.4)
                            .strong()
                            .color(vpn_col),
                        );
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} tasks ({} active, {} seeding) · ⬇ {}/s · ⬆ {}/s",
                            snap.rows.len(),
                            snap.active_downloads,
                            snap.seeding_torrents,
                            format_bytes(snap.global_down_bps),
                            format_bytes(snap.global_up_bps)
                        ))
                        .size(11.5)
                        .color(p.text_secondary),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "DHT: {} nodes · {}",
                                snap.dht_nodes,
                                snap.port_status.badge_text(snap.listen_port)
                            ))
                            .size(11.4)
                            .color(p.text_weak),
                        );
                    });
                });
            });
        return;
    }
    let (items_label, sel_label, unencrypted_warn) = match &app.active_pane().location {
        PaneLocation::Local { items, .. } => {
            let total_bytes: u64 = items.iter().filter(|i| !i.is_dir).map(|i| i.size).sum();
            let sel = if !app.active_pane().checked.is_empty() {
                let chk_bytes: u64 = items
                    .iter()
                    .filter(|i| !i.is_dir && app.active_pane().checked.contains(&i.name))
                    .map(|i| i.size)
                    .sum();
                format!(
                    "{} selected ({})",
                    app.active_pane().checked.len(),
                    format_bytes(chk_bytes)
                )
            } else if let Some(f) = &app.active_pane().focused {
                format!("Selected: {f}")
            } else {
                String::new()
            };
            (
                format!("{} items · {}", items.len(), format_bytes(total_bytes)),
                sel,
                false,
            )
        }
        PaneLocation::Archive { tree, subpath, .. } => {
            let list = tree.list_dir(subpath);
            let total_bytes: u64 = list.iter().map(|i| i.size).sum();
            let sel = if !app.active_pane().checked.is_empty() {
                format!("{} selected", app.active_pane().checked.len())
            } else if let Some(f) = &app.active_pane().focused {
                format!("Selected: {f}")
            } else {
                String::new()
            };
            (
                format!("{} items · {}", list.len(), format_bytes(total_bytes)),
                sel,
                false,
            )
        }
        PaneLocation::Remote {
            site,
            items,
            loading,
            ..
        } => {
            if *loading && items.is_empty() {
                (
                    format!("Connecting to {}…", site.display_title()),
                    String::new(),
                    !site.protocol.is_encrypted(),
                )
            } else {
                let total_bytes: u64 = items.iter().filter(|i| !i.is_dir).map(|i| i.size).sum();
                let sel = if !app.active_pane().checked.is_empty() {
                    format!("{} selected", app.active_pane().checked.len())
                } else if let Some(f) = &app.active_pane().focused {
                    format!("Selected: {f}")
                } else {
                    String::new()
                };
                (
                    format!(
                        "{} · {} items · {}",
                        site.protocol.short_badge(),
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                    sel,
                    !site.protocol.is_encrypted(),
                )
            }
        }
        PaneLocation::RemoteArchive {
            site,
            tree,
            subpath,
            ..
        } => {
            let list = tree.list_dir(subpath);
            let total_bytes: u64 = list.iter().map(|i| i.size).sum();
            (
                format!(
                    "Remote ZIP · {} items · {}",
                    list.len(),
                    format_bytes(total_bytes)
                ),
                String::new(),
                !site.protocol.is_encrypted(),
            )
        }
        PaneLocation::VeraCrypt { summary, items, .. } => {
            let total_bytes: u64 = items.iter().filter(|i| !i.is_dir).map(|i| i.size).sum();
            let sel = if !app.active_pane().checked.is_empty() {
                format!("{} selected", app.active_pane().checked.len())
            } else if let Some(f) = &app.active_pane().focused {
                format!("Selected: {f}")
            } else {
                String::new()
            };
            let mode = summary
                .drive_letter
                .map(|d| format!("{d}:\\"))
                .unwrap_or_else(|| "In-App Vault".into());
            (
                format!(
                    "Encrypted Volume ({mode}) · {} · {} · {} · {} items ({}) · {} free",
                    summary.cipher.short_badge(),
                    summary.kdf.short_badge(),
                    summary.filesystem.short_badge(),
                    items.len(),
                    format_bytes(total_bytes),
                    format_bytes(summary.free_bytes)
                ),
                sel,
                false,
            )
        }
    };

    egui::Panel::bottom("statusbar")
        .exact_size(26.0)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.titlebar_bg)
                .inner_margin(Margin::symmetric(14, 0)),
        )
        .show(ui, |ui| {
            let rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(rect.left() - 14.0, rect.top()),
                    Pos2::new(rect.right() + 14.0, rect.top()),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                if let Some(banner) = &app.update_banner {
                    ui.label(RichText::new(banner).size(11.5).strong().color(ACCENT));
                } else {
                    if unencrypted_warn {
                        ui.label(
                            RichText::new("⚠ Unencrypted FTP Connection")
                                .size(11.4)
                                .strong()
                                .color(WARN),
                        );
                    }
                    ui.label(RichText::new(items_label).size(11.5).color(p.text_weak));
                    if !sel_label.is_empty() {
                        ui.label(RichText::new(sel_label).size(11.5).color(p.text_secondary));
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} CPU threads · {} net workers",
                            app.prefs.default_threads, app.prefs.concurrent_transfers
                        ))
                        .size(11.5)
                        .color(p.text_weak),
                    );
                });
            });
        });
}
