//! Custom borderless window chrome: 8-edge resize, 38px multi-tab titlebar,
//! primary 7-Zip-style action ribbon, slim collapsible sidebar, and status bar.

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Id, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions, Ui, Vec2,
};
use zipcat_core::RELEASE_CHANNEL;
use zipcat_core::fs_nav::PinnedKind;

use crate::logo;
use crate::state::{PaneLocation, ZipCatApp};
use crate::theme::{self, ACCENT, PURPLE, Palette, icon};

/// Draw outer 1px window border and handle 8-direction borderless resize grips.
pub fn window_border_and_resize(ctx: &egui::Context, p: &Palette) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }

    let rect = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        Id::new("zipcat-window-frame"),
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

/// Custom 38px Titlebar with ZipCat mark, open Explorer/Archive tabs, theme switcher, and window buttons.
pub fn render_titlebar(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    egui::TopBottomPanel::top("custom_titlebar")
        .exact_height(38.0)
        .frame(
            egui::Frame::new()
                .fill(p.titlebar_bg)
                .inner_margin(Margin {
                    left: 10,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }),
        )
        .show(ctx, |ui| {
            let bar_rect = ui.max_rect();
            ui.painter().line_segment(
                [bar_rect.left_bottom(), bar_rect.right_bottom()],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Brand Logo + Name + BETA pill
                let logo_id = Id::new("zipcat-titlebar-logo");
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
                ui.add(egui::Image::new(&logo_tex).fit_to_exact_size(Vec2::new(21.0, 21.0)));
                ui.label(
                    RichText::new("ZipCat")
                        .size(14.0)
                        .strong()
                        .color(p.text_primary),
                );
                egui::Frame::new()
                    .fill(ACCENT.gamma_multiply(0.16))
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(5, 1))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(RELEASE_CHANNEL)
                                .size(10.0)
                                .strong()
                                .color(p.accent_text),
                        );
                    });

                ui.add_space(6.0);

                // Multi-Tab Strip (Archive & Folder Explorer Tabs)
                let mut switch_to = None;
                let mut close_idx = None;
                let tab_count = app.tabs.len();

                for idx in 0..tab_count {
                    let is_active = idx == app.active_tab;
                    let title = app.tabs[idx].tab_title();
                    let is_enc = app.tabs[idx].is_encrypted_archive();
                    let is_arch = app.tabs[idx].is_in_archive();

                    let tab_resp = draw_titlebar_tab(
                        ui,
                        &title,
                        is_active,
                        is_arch,
                        is_enc,
                        tab_count > 1,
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
                    FontId::proportional(16.0),
                    if plus_resp.hovered() {
                        p.text_primary
                    } else {
                        p.text_weak
                    },
                );
                if plus_resp.on_hover_text("New Explorer Tab (Ctrl+T)").clicked() {
                    app.add_new_tab();
                }

                // Remaining titlebar drag region + right window buttons
                let remaining = (ui.available_width() - 205.0).max(12.0);
                let (_, drag_resp) =
                    ui.allocate_exact_size(Vec2::new(remaining, 38.0), Sense::click_and_drag());
                if drag_resp.double_clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    draw_window_controls(ui, ctx, is_maximized, p);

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

fn draw_titlebar_tab(
    ui: &mut Ui,
    title: &str,
    active: bool,
    is_archive: bool,
    is_encrypted: bool,
    closable: bool,
    p: &Palette,
) -> TabHit {
    let font = FontId::proportional(12.3);
    let text_w = ui
        .fonts(|f| f.layout_no_wrap(title.to_owned(), font.clone(), p.text_primary))
        .size()
        .x
        .min(155.0);
    let extra = 26.0 + if closable { 18.0 } else { 0.0 };
    let tab_w = (text_w + extra).clamp(96.0, 210.0);

    let (outer, _) = ui.allocate_exact_size(Vec2::new(tab_w, 38.0), Sense::hover());
    let tab_rect = Rect::from_min_max(Pos2::new(outer.left(), outer.bottom() - 32.0), outer.max);

    let close_rect = Rect::from_center_size(
        Pos2::new(tab_rect.right() - 13.0, tab_rect.center().y),
        Vec2::new(16.0, 16.0),
    );
    let close_resp = if closable {
        Some(ui.interact(close_rect, ui.id().with(title).with("close"), Sense::click()))
    } else {
        None
    };
    let tab_resp = ui.interact(tab_rect, ui.id().with(title).with("tab"), Sense::click());

    let top_round = CornerRadius {
        nw: 6,
        ne: 6,
        sw: 0,
        se: 0,
    };
    if active {
        ui.painter().rect(
            tab_rect,
            top_round,
            p.panel_bg,
            Stroke::new(1.0_f32, p.border_surf),
            StrokeKind::Inside,
        );
        // Cover bottom border seam so active tab merges cleanly into the ribbon below
        ui.painter().line_segment(
            [
                Pos2::new(tab_rect.left() + 1.0, tab_rect.bottom()),
                Pos2::new(tab_rect.right() - 1.0, tab_rect.bottom()),
            ],
            Stroke::new(2.0_f32, p.panel_bg),
        );
        // 2px Housecat Orange top bar
        let accent_bar = Rect::from_min_max(
            Pos2::new(tab_rect.left() + 9.0, tab_rect.top()),
            Pos2::new(tab_rect.right() - 9.0, tab_rect.top() + 2.0),
        );
        ui.painter()
            .rect_filled(accent_bar, CornerRadius::same(1), ACCENT);
    } else if tab_resp.hovered() {
        ui.painter().rect_filled(tab_rect, top_round, p.faint_bg);
    }

    let (glyph, g_col) = if is_encrypted {
        (icon::LOCK, PURPLE)
    } else if is_archive {
        (icon::ARCHIVE, ACCENT)
    } else {
        (icon::FOLDER, p.text_weak)
    };
    let mut text_x = tab_rect.left() + 10.0;
    if theme::has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(text_x + 5.0, tab_rect.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(12.0, FontFamily::Name(theme::ICON_FONT.into())),
            g_col,
        );
        text_x += 17.0;
    }

    let max_label_w = (if closable {
        close_rect.left() - text_x - 4.0
    } else {
        tab_rect.right() - text_x - 8.0
    })
    .max(16.0);
    let fg = if active || tab_resp.hovered() {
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
    let galley = ui.fonts(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(text_x, tab_rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    let mut clicked_close = tab_resp.middle_clicked();
    if let Some(cr) = &close_resp {
        if cr.hovered() {
            ui.painter()
                .rect_filled(close_rect, CornerRadius::same(3), p.ctrl_hover);
        }
        let c = close_rect.center();
        let s = Stroke::new(
            1.1_f32,
            if cr.hovered() {
                p.text_primary
            } else {
                p.text_weak
            },
        );
        ui.painter().line_segment(
            [Pos2::new(c.x - 3.0, c.y - 3.0), Pos2::new(c.x + 3.0, c.y + 3.0)],
            s,
        );
        ui.painter().line_segment(
            [Pos2::new(c.x + 3.0, c.y - 3.0), Pos2::new(c.x - 3.0, c.y + 3.0)],
            s,
        );
        if cr.clicked() {
            clicked_close = true;
        }
    }

    TabHit {
        clicked_tab: tab_resp.clicked() && !clicked_close,
        clicked_close,
    }
}

fn draw_window_controls(ui: &mut Ui, ctx: &egui::Context, is_maximized: bool, p: &Palette) {
    // Close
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
    if c_resp.on_hover_text("Close").clicked() {
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    // Maximize / Restore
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

    // Minimize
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
}

/// Primary Action Ribbon matching `mockup/zipcat-mockup.html`.
pub fn render_action_ribbon(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let has_target_archive = app.active_pane().target_archive_for_action().is_some();

    egui::TopBottomPanel::top("action_ribbon")
        .exact_height(46.0)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(12, 8)),
        )
        .show(ctx, |ui| {
            let rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(rect.left() - 12.0, rect.bottom() + 8.0),
                    Pos2::new(rect.right() + 12.0, rect.bottom() + 8.0),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                if theme::primary_button(ui, has_target_archive, Some(icon::EXTRACT), "Extract")
                    .on_hover_text("Extract opened or selected archive")
                    .clicked()
                {
                    app.open_extract_dialog();
                }

                if theme::action_button(
                    ui,
                    true,
                    Some(icon::ADD),
                    Some(ACCENT),
                    "Add / Compress",
                )
                .on_hover_text("Create a new archive from selected files or add files")
                .clicked()
                {
                    app.open_compress_dialog_for_selection(false);
                }

                if theme::action_button(ui, true, Some(icon::LOCK), Some(PURPLE), "Encrypt")
                    .on_hover_text("Encrypt archive contents and filenames with AES-256")
                    .clicked()
                {
                    app.open_encrypt_dialog();
                }

                if theme::action_button(
                    ui,
                    has_target_archive,
                    Some(icon::CHECK),
                    Some(theme::GREEN),
                    "Test",
                )
                .on_hover_text("Verify archive integrity across CPU threads")
                .clicked()
                {
                    app.start_test_integrity();
                }

                if theme::danger_button(ui, true, Some(icon::DELETE), "Delete", p)
                    .on_hover_text("Delete selected entries")
                    .clicked()
                {
                    app.delete_selected_in_active_pane();
                }

                // Vertical ribbon separator
                ui.add_space(2.0);
                let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
                ui.painter()
                    .rect_filled(sep_rect, 0.0, p.border_surf);
                ui.add_space(2.0);

                // Segmented [Single Pane | Dual Pane]
                egui::Frame::new()
                    .fill(p.extreme_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_surf))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::same(2))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if theme::segmented_option(ui, !app.prefs.dual_pane, "Single Pane", p)
                            .clicked()
                        {
                            app.prefs.dual_pane = false;
                            app.secondary_focused = false;
                            app.prefs.save();
                            app.sync_inspector();
                        }
                        if theme::segmented_option(ui, app.prefs.dual_pane, "Dual Pane", p)
                            .clicked()
                        {
                            app.prefs.dual_pane = true;
                            app.prefs.save();
                        }
                    });

                // Right side: Filter input + Inspector toggle
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if theme::action_button(
                        ui,
                        true,
                        Some(icon::INSPECTOR),
                        if app.prefs.show_inspector {
                            Some(ACCENT)
                        } else {
                            None
                        },
                        "Inspector",
                    )
                    .clicked()
                    {
                        app.prefs.show_inspector = !app.prefs.show_inspector;
                        app.prefs.save();
                    }

                    ui.add_sized(
                        [215.0, 30.0],
                        egui::TextEdit::singleline(&mut app.filter)
                            .hint_text("Filter files in view…"),
                    );
                });
            });
        });
}

/// Slim collapsible left sidebar (`196px` expanded / `50px` collapsed).
pub fn render_sidebar(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let collapsed = app.prefs.sidebar_collapsed;
    let width = if collapsed { 50.0 } else { 196.0 };

    egui::SidePanel::left("left_sidebar")
        .exact_width(width)
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(if collapsed { 5 } else { 8 }, 10)),
        )
        .show(ctx, |ui| {
            let panel_rect = ui.max_rect();
            let margin_x = if collapsed { 5.0 } else { 8.0 };
            ui.painter().line_segment(
                [
                    Pos2::new(panel_rect.right() + margin_x, panel_rect.top() - 10.0),
                    Pos2::new(panel_rect.right() + margin_x, panel_rect.bottom() + 10.0),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.spacing_mut().item_spacing.y = 2.0;

            // Header kicker + collapse toggle
            ui.horizontal(|ui| {
                if !collapsed {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("ACTIONS")
                            .size(10.5)
                            .strong()
                            .color(p.text_weak),
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let toggle_label = if collapsed { "»" } else { "«" };
                    let btn = egui::Button::new(
                        RichText::new(toggle_label).size(13.0).color(p.text_weak),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE);
                    if ui
                        .add(btn)
                        .on_hover_text(if collapsed {
                            "Expand sidebar"
                        } else {
                            "Collapse sidebar"
                        })
                        .clicked()
                    {
                        app.prefs.sidebar_collapsed = !app.prefs.sidebar_collapsed;
                        app.prefs.save();
                    }
                });
            });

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
                    .add_filter("Archives", &["7z", "zip", "tar", "gz", "tgz", "zst", "tzst", "001"])
                    .pick_file()
            {
                let is_sec = app.prefs.dual_pane && app.secondary_focused;
                app.try_enter_archive(picked, None, is_sec);
            }

            ui.add_space(10.0);

            // DRIVES & PLACES (7-Zip File Explorer navigation!)
            if !collapsed {
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("PLACES & DRIVES")
                            .size(10.5)
                            .strong()
                            .color(p.text_weak),
                    );
                });
            }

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
                if theme::sidebar_nav_item(
                    ui,
                    is_here,
                    collapsed,
                    glyph,
                    theme::BLUE,
                    place.label,
                    p,
                )
                .clicked()
                {
                    app.active_pane_mut().navigate_local(place.path.clone(), true);
                    app.sync_inspector();
                }
            }

            let drives_snapshot = app.drives.clone();
            for drive in &drives_snapshot {
                let is_here = cur_local_dir.as_ref() == Some(drive);
                let label = format!("Local Disk ({})", drive.display().to_string().trim_end_matches('\\'));
                if theme::sidebar_nav_item(
                    ui,
                    is_here,
                    collapsed,
                    icon::DRIVE,
                    p.text_secondary,
                    &label,
                    p,
                )
                .clicked()
                {
                    app.active_pane_mut().navigate_local(drive.clone(), true);
                    app.sync_inspector();
                }
            }

            // RECENT ARCHIVES
            if !app.prefs.recent_archives.is_empty() {
                ui.add_space(10.0);
                if !collapsed {
                    ui.horizontal(|ui| {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("RECENT ARCHIVES")
                                .size(10.5)
                                .strong()
                                .color(p.text_weak),
                        );
                    });
                }

                let cur_arch = match &app.active_pane().location {
                    PaneLocation::Archive { archive_path, .. } => Some(archive_path.clone()),
                    _ => None,
                };

                let recents = app.prefs.recent_archives.clone();
                for rec in recents {
                    let name = rec
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| rec.path.display().to_string());
                    let active = cur_arch.as_ref() == Some(&rec.path);
                    let (g, col) = if rec.encrypted {
                        (icon::LOCK, PURPLE)
                    } else {
                        (icon::ARCHIVE, ACCENT)
                    };
                    if theme::sidebar_nav_item(ui, active, collapsed, g, col, &name, p)
                        .on_hover_text(rec.path.display().to_string())
                        .clicked()
                    {
                        if rec.path.is_file() {
                            let is_sec = app.prefs.dual_pane && app.secondary_focused;
                            app.try_enter_archive(rec.path, None, is_sec);
                        } else {
                            app.show_toast("Archive was moved or deleted from disk");
                        }
                    }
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
                    app.settings_open = true;
                }
                ui.add_space(4.0);
                let (div_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(div_rect, 0.0, p.border_surf);
            });
        });
}

/// Clean 26px Bottom Status Bar matching `mockup/zipcat-mockup.html`.
pub fn render_statusbar(ctx: &egui::Context, app: &ZipCatApp, p: &Palette) {
    let (items_label, sel_label) = match &app.active_pane().location {
        PaneLocation::Local { items, .. } => {
            let sel = if !app.active_pane().checked.is_empty() {
                format!("{} checked", app.active_pane().checked.len())
            } else if let Some(f) = &app.active_pane().focused {
                format!("Selected: {f}")
            } else {
                "0 selected".into()
            };
            (format!("{} items in folder", items.len()), sel)
        }
        PaneLocation::Archive { tree, subpath, .. } => {
            let list = tree.list_dir(subpath);
            let sel = if !app.active_pane().checked.is_empty() {
                format!("{} checked", app.active_pane().checked.len())
            } else if let Some(f) = &app.active_pane().focused {
                format!("Selected: {f}")
            } else {
                "0 selected".into()
            };
            (format!("{} items in archive folder", list.len()), sel)
        }
    };

    egui::TopBottomPanel::bottom("statusbar")
        .exact_height(26.0)
        .frame(
            egui::Frame::new()
                .fill(p.titlebar_bg)
                .inner_margin(Margin::symmetric(12, 0)),
        )
        .show(ctx, |ui| {
            let rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(rect.left() - 12.0, rect.top()),
                    Pos2::new(rect.right() + 12.0, rect.top()),
                ],
                Stroke::new(1.0_f32, p.border_surf),
            );

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                if let Some(banner) = &app.update_banner {
                    ui.label(RichText::new(banner).size(11.5).strong().color(ACCENT));
                } else {
                    ui.label(RichText::new(items_label).size(11.5).color(p.text_weak));
                    ui.label(RichText::new(sel_label).size(11.5).color(p.text_weak));
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(
                            "Double-click folders or archives to browse · Right-click rows for actions",
                        )
                        .size(11.5)
                        .color(p.text_weak),
                    );
                });
            });
        });
}
