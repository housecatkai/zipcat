//! Obsidian & Orange design system for ZipCat — faithfully matching `mockup/zipcat-mockup.html`
//! across Dark, True-Black OLED, and Light themes.

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, Pos2, Rect, Response,
    RichText, Sense, Stroke, StrokeKind, Theme, Ui, Vec2,
};

pub const ACCENT: Color32 = Color32::from_rgb(249, 115, 22);
pub const ACCENT_BTN: Color32 = Color32::from_rgb(194, 85, 26);
pub const ACCENT_BTN_HOVER: Color32 = Color32::from_rgb(217, 98, 32);
pub const ACCENT_BTN_ACTIVE: Color32 = Color32::from_rgb(168, 71, 20);

pub const BLUE: Color32 = Color32::from_rgb(56, 139, 230);
pub const PURPLE: Color32 = Color32::from_rgb(167, 139, 250);
pub const GREEN: Color32 = Color32::from_rgb(63, 185, 80);
pub const WARN: Color32 = Color32::from_rgb(245, 158, 11);
pub const BAD: Color32 = Color32::from_rgb(239, 68, 68);

pub const CONTROL_RADIUS: CornerRadius = CornerRadius::same(6);
pub const SURFACE_RADIUS: CornerRadius = CornerRadius::same(9);

pub const ICON_FONT: &str = "WindowsIcons";

/// Segoe Fluent Icons / Segoe MDL2 Assets codepoints (available on every Windows 10 & 11 PC).
pub mod icon {
    pub const FOLDER: char = '\u{E8B7}';
    pub const FOLDER_UP: char = '\u{E74A}';
    pub const ARCHIVE: char = '\u{E7B8}'; // Package / Archive box
    pub const FILE: char = '\u{E8A5}';
    pub const CODE: char = '\u{E943}';
    pub const IMAGE: char = '\u{EB9F}';
    pub const APP: char = '\u{E756}';
    pub const LOCK: char = '\u{E72E}';
    pub const UNLOCK: char = '\u{E785}';
    pub const ADD: char = '\u{E710}';
    pub const EXTRACT: char = '\u{E896}'; // Download / Unpack
    pub const CHECK: char = '\u{E73E}';
    pub const DELETE: char = '\u{E74D}';
    pub const SETTINGS: char = '\u{E713}';
    pub const DRIVE: char = '\u{EDA2}';
    pub const DOWNLOADS: char = '\u{E896}';
    pub const DESKTOP: char = '\u{E7F4}';
    pub const HOME: char = '\u{E80F}';
    pub const BACK: char = '\u{E72B}';
    pub const FORWARD: char = '\u{E72A}';
    pub const REFRESH: char = '\u{E72C}';
    pub const INSPECTOR: char = '\u{E89F}';
    pub const CLOSE: char = '\u{E711}';
    pub const GLOBE: char = '\u{E774}';
    pub const WARNING: char = '\u{E7BA}';
    pub const TRANSFER: char = '\u{E8AB}';
    pub const EDIT: char = '\u{E70F}';
    pub const NEW_FOLDER: char = '\u{E8F4}';
    pub const SPLIT: char = '\u{F57C}';
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum AppTheme {
    #[default]
    Dark,
    Oled,
    Light,
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub canvas_bg: Color32,
    pub titlebar_bg: Color32,
    pub panel_bg: Color32,
    pub window_bg: Color32,
    pub extreme_bg: Color32,
    pub faint_bg: Color32,
    pub ctrl_bg: Color32,
    pub ctrl_hover: Color32,
    pub ctrl_active: Color32,
    pub chip_bg: Color32,
    pub border_surf: Color32,
    pub border_ctrl: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_weak: Color32,
    pub selection_bg: Color32,
    pub selection_text: Color32,
    pub input_bg: Color32,
    pub accent_text: Color32,
    pub row_hover: Color32,
    pub heat_bg: Color32,
}

impl AppTheme {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Oled => "OLED",
            Self::Light => "Light",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Dark => Self::Oled,
            Self::Oled => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::Dark => Palette {
                canvas_bg: Color32::from_rgb(0x0f, 0x0f, 0x12),
                titlebar_bg: Color32::from_rgb(0x16, 0x16, 0x1a),
                panel_bg: Color32::from_rgb(0x18, 0x18, 0x1c),
                window_bg: Color32::from_rgb(0x1e, 0x1e, 0x24),
                extreme_bg: Color32::from_rgb(0x14, 0x14, 0x18),
                faint_bg: Color32::from_rgb(0x24, 0x24, 0x2b),
                ctrl_bg: Color32::from_rgb(0x26, 0x26, 0x2e),
                ctrl_hover: Color32::from_rgb(0x31, 0x31, 0x3b),
                ctrl_active: Color32::from_rgb(0x2e, 0x22, 0x1b),
                chip_bg: Color32::from_rgb(0x28, 0x28, 0x31),
                border_surf: Color32::from_rgb(0x2a, 0x2a, 0x33),
                border_ctrl: Color32::from_rgb(0x38, 0x38, 0x44),
                text_primary: Color32::from_rgb(0xf0, 0xf2, 0xf6),
                text_secondary: Color32::from_rgb(0xc2, 0xc6, 0xd1),
                text_weak: Color32::from_rgb(0x86, 0x8b, 0x99),
                selection_bg: Color32::from_rgba_unmultiplied(249, 115, 22, 34),
                selection_text: Color32::WHITE,
                input_bg: Color32::from_rgb(0x14, 0x14, 0x18),
                accent_text: Color32::from_rgb(0xff, 0x85, 0x2b),
                row_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 13),
                heat_bg: Color32::from_rgba_unmultiplied(249, 115, 22, 36),
            },
            Self::Oled => Palette {
                canvas_bg: Color32::BLACK,
                titlebar_bg: Color32::from_rgb(0x06, 0x06, 0x08),
                panel_bg: Color32::from_rgb(0x04, 0x04, 0x06),
                window_bg: Color32::from_rgb(0x0b, 0x0b, 0x0e),
                extreme_bg: Color32::from_rgb(0x07, 0x07, 0x09),
                faint_bg: Color32::from_rgb(0x13, 0x13, 0x18),
                ctrl_bg: Color32::from_rgb(0x12, 0x12, 0x16),
                ctrl_hover: Color32::from_rgb(0x1d, 0x1d, 0x23),
                ctrl_active: Color32::from_rgb(0x28, 0x17, 0x0d),
                chip_bg: Color32::from_rgb(0x18, 0x18, 0x1e),
                border_surf: Color32::from_rgb(0x1e, 0x1e, 0x26),
                border_ctrl: Color32::from_rgb(0x2d, 0x2d, 0x38),
                text_primary: Color32::from_rgb(0xf4, 0xf4, 0xf6),
                text_secondary: Color32::from_rgb(0xc4, 0xc4, 0xcc),
                text_weak: Color32::from_rgb(0x7e, 0x7e, 0x8a),
                selection_bg: Color32::from_rgba_unmultiplied(249, 115, 22, 44),
                selection_text: Color32::WHITE,
                input_bg: Color32::from_rgb(0x07, 0x07, 0x09),
                accent_text: Color32::from_rgb(0xff, 0x85, 0x2b),
                row_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 15),
                heat_bg: Color32::from_rgba_unmultiplied(249, 115, 22, 46),
            },
            Self::Light => Palette {
                canvas_bg: Color32::from_rgb(0xec, 0xee, 0xf2),
                titlebar_bg: Color32::from_rgb(0xf7, 0xf8, 0xfa),
                panel_bg: Color32::from_rgb(0xf4, 0xf5, 0xf8),
                window_bg: Color32::WHITE,
                extreme_bg: Color32::from_rgb(0xf8, 0xf9, 0xfb),
                faint_bg: Color32::from_rgb(0xf1, 0xf3, 0xf6),
                ctrl_bg: Color32::WHITE,
                ctrl_hover: Color32::from_rgb(0xee, 0xf0, 0xf4),
                ctrl_active: Color32::from_rgb(0xe5, 0xe8, 0xee),
                chip_bg: Color32::WHITE,
                border_surf: Color32::from_rgb(0xdf, 0xe2, 0xe8),
                border_ctrl: Color32::from_rgb(0xcb, 0xd0, 0xda),
                text_primary: Color32::from_rgb(0x1c, 0x1f, 0x26),
                text_secondary: Color32::from_rgb(0x43, 0x49, 0x57),
                text_weak: Color32::from_rgb(0x71, 0x78, 0x88),
                selection_bg: Color32::from_rgba_unmultiplied(234, 88, 12, 28),
                selection_text: Color32::from_rgb(0x1c, 0x1f, 0x26),
                input_bg: Color32::WHITE,
                accent_text: Color32::from_rgb(0xc2, 0x41, 0x0c),
                row_hover: Color32::from_rgba_unmultiplied(0, 0, 0, 10),
                heat_bg: Color32::from_rgba_unmultiplied(249, 115, 22, 34),
            },
        }
    }

    pub fn apply(self, ctx: &egui::Context) {
        match self {
            Self::Light => ctx.set_theme(egui::ThemePreference::Light),
            Self::Dark | Self::Oled => ctx.set_theme(egui::ThemePreference::Dark),
        }
        let target = if self == Self::Light {
            Theme::Light
        } else {
            Theme::Dark
        };
        let p = self.palette();

        ctx.style_mut_of(target, |style| {
            style
                .text_styles
                .insert(egui::TextStyle::Heading, FontId::proportional(17.0));
            style
                .text_styles
                .insert(egui::TextStyle::Body, FontId::proportional(13.5));
            style
                .text_styles
                .insert(egui::TextStyle::Button, FontId::proportional(12.5));
            style
                .text_styles
                .insert(egui::TextStyle::Small, FontId::proportional(11.5));
            style
                .text_styles
                .insert(egui::TextStyle::Monospace, FontId::monospace(11.5));

            style.spacing.item_spacing = Vec2::new(6.0, 6.0);
            style.spacing.button_padding = Vec2::new(10.0, 5.0);
            style.spacing.window_margin = Margin::same(14);
            style.spacing.menu_margin = Margin::same(6);
            style.spacing.interact_size.y = 28.0;
            style.interaction.selectable_labels = false;

            let v = &mut style.visuals;
            v.panel_fill = p.panel_bg;
            v.window_fill = p.window_bg;
            v.extreme_bg_color = p.input_bg;
            v.faint_bg_color = p.faint_bg;
            v.hyperlink_color = p.accent_text;
            v.window_corner_radius = SURFACE_RADIUS;
            v.menu_corner_radius = SURFACE_RADIUS;
            v.window_stroke = Stroke::new(1.0_f32, p.border_ctrl);

            v.selection.bg_fill = p.selection_bg;
            v.selection.stroke = Stroke::new(1.0_f32, ACCENT);

            v.widgets.noninteractive.bg_fill = p.window_bg;
            v.widgets.noninteractive.weak_bg_fill = p.window_bg;
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_surf);
            v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
            v.widgets.noninteractive.corner_radius = CONTROL_RADIUS;

            for (w, fill) in [
                (&mut v.widgets.inactive, p.ctrl_bg),
                (&mut v.widgets.hovered, p.ctrl_hover),
                (&mut v.widgets.active, p.ctrl_active),
                (&mut v.widgets.open, p.ctrl_hover),
            ] {
                w.bg_fill = fill;
                w.weak_bg_fill = fill;
                w.bg_stroke = Stroke::new(1.0_f32, p.border_ctrl);
                w.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
                w.corner_radius = CONTROL_RADIUS;
                w.expansion = 0.0;
            }
            v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
        });
    }
}

/// Install Windows `Segoe UI`, `Cascadia Mono`/`Consolas`, `Segoe UI Symbol`, and
/// `Segoe Fluent Icons` (`SegoeIcons.ttf` / `segmdl2.ttf`) without bundling font assets.
pub fn install_windows_fonts(ctx: &egui::Context) {
    let Some(windir) = std::env::var_os("WINDIR") else {
        return;
    };
    let dir = std::path::Path::new(&windir).join("Fonts");
    let mut fonts = egui::FontDefinitions::default();

    if let Ok(bytes) = std::fs::read(dir.join("segoeui.ttf")) {
        fonts.font_data.insert(
            "Segoe UI".into(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.insert(0, "Segoe UI".into());
        }
    }

    for mono_file in ["CascadiaMono.ttf", "CascadiaCode.ttf", "consola.ttf"] {
        if let Ok(bytes) = std::fs::read(dir.join(mono_file)) {
            fonts.font_data.insert(
                "WindowsMono".into(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                mono.insert(0, "WindowsMono".into());
            }
            break;
        }
    }

    if let Ok(bytes) = std::fs::read(dir.join("seguisym.ttf")) {
        fonts.font_data.insert(
            "SegoeSymbol".into(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        for list in fonts.families.values_mut() {
            list.push("SegoeSymbol".into());
        }
    }

    for icon_file in ["SegoeIcons.ttf", "segmdl2.ttf"] {
        if let Ok(bytes) = std::fs::read(dir.join(icon_file)) {
            fonts.font_data.insert(
                ICON_FONT.into(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .insert(FontFamily::Name(ICON_FONT.into()), vec![ICON_FONT.into()]);
            break;
        }
    }

    ctx.set_fonts(fonts);
}

pub fn has_icon_font(ui: &Ui) -> bool {
    let fam = FontFamily::Name(ICON_FONT.into());
    ui.fonts(|f| f.families().contains(&fam))
}

pub fn icon_text(ui: &Ui, glyph: char, fallback: &'static str, size: f32, color: Color32) -> RichText {
    if has_icon_font(ui) {
        RichText::new(glyph.to_string())
            .font(FontId::new(size, FontFamily::Name(ICON_FONT.into())))
            .color(color)
    } else {
        RichText::new(fallback).size(size).color(color)
    }
}

/// Compute a clean, DPI- and viewport-responsive modal inner width that never overflows
/// smaller or high-DPI screens.
pub fn modal_width(ctx: &egui::Context, preferred: f32) -> f32 {
    let avail = (ctx.content_rect().width() - 56.0).max(320.0);
    preferred.min(avail)
}

/// Compute a DPI- and viewport-responsive maximum scroll height for modal bodies.
pub fn modal_max_body_height(ctx: &egui::Context, chrome_reserve: f32) -> f32 {
    (ctx.content_rect().height() - chrome_reserve).clamp(180.0, 540.0)
}

/// Uniform Obsidian Studio modal card frame shared across all ZipCat pop-ups.
pub fn modal_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, p.border_ctrl))
        .corner_radius(SURFACE_RADIUS)
        .inner_margin(Margin::same(16))
        .shadow(egui::Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_black_alpha(130),
        })
}

/// Uniform full-width modal header that always pins the Close (`✕`) button flush to the
/// top-right corner of the modal window regardless of inner content width.
pub fn modal_header(
    ui: &mut Ui,
    leading_icon: Option<(char, Color32)>,
    title: &str,
    p: &Palette,
) -> bool {
    let mut close = false;
    let header_w = ui.available_width();
    ui.allocate_ui_with_layout(
        Vec2::new(header_w, 26.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(header_w);
            ui.spacing_mut().item_spacing.x = 7.0;
            if let Some((glyph, col)) = leading_icon {
                ui.label(icon_text(ui, glyph, "", 14.5, col));
            }
            ui.add(
                egui::Label::new(
                    RichText::new(title)
                        .size(15.0)
                        .strong()
                        .color(p.text_primary),
                )
                .truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (btn_rect, resp) =
                    ui.allocate_exact_size(Vec2::new(26.0, 26.0), Sense::click());
                if resp.hovered() {
                    ui.painter()
                        .rect_filled(btn_rect, CONTROL_RADIUS, p.ctrl_hover);
                }
                let fg = if resp.hovered() {
                    p.text_primary
                } else {
                    p.text_weak
                };
                let c = btn_rect.center();
                let s = Stroke::new(1.3_f32, fg);
                ui.painter().line_segment(
                    [Pos2::new(c.x - 4.0, c.y - 4.0), Pos2::new(c.x + 4.0, c.y + 4.0)],
                    s,
                );
                ui.painter().line_segment(
                    [Pos2::new(c.x + 4.0, c.y - 4.0), Pos2::new(c.x - 4.0, c.y + 4.0)],
                    s,
                );
                if resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Close (Esc)")
                    .clicked()
                {
                    close = true;
                }
            });
        },
    );
    let (div, _) = ui.allocate_exact_size(Vec2::new(header_w, 1.0), Sense::hover());
    ui.painter().rect_filled(div, 0.0, p.border_surf);
    close
}

/// Primary warm-orange button (`--accent-btn` `#99471f` -> `#af5323`).
pub fn primary_button(
    ui: &mut Ui,
    enabled: bool,
    glyph: Option<char>,
    label: &str,
) -> Response {
    let has_icons = has_icon_font(ui);
    ui.scope(|ui| {
        if enabled {
            let v = ui.visuals_mut();
            for (w, fill) in [
                (&mut v.widgets.inactive, ACCENT_BTN),
                (&mut v.widgets.hovered, ACCENT_BTN_HOVER),
                (&mut v.widgets.active, ACCENT_BTN_ACTIVE),
            ] {
                w.weak_bg_fill = fill;
                w.bg_fill = fill;
                w.bg_stroke = Stroke::new(1.0_f32, fill);
                w.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
            }
        }
        let mut job = egui::text::LayoutJob::default();
        let fg = if enabled {
            Color32::WHITE
        } else {
            ui.visuals().weak_text_color()
        };
        if let Some(g) = glyph
            && has_icons
        {
            job.append(
                &format!("{g}  "),
                0.0,
                egui::TextFormat {
                    font_id: FontId::new(12.5, FontFamily::Name(ICON_FONT.into())),
                    color: fg,
                    ..Default::default()
                },
            );
        }
        job.append(
            label,
            0.0,
            egui::TextFormat {
                font_id: FontId::proportional(12.5),
                color: fg,
                ..Default::default()
            },
        );
        ui.add_enabled(
            enabled,
            egui::Button::new(job).min_size(Vec2::new(0.0, 30.0)),
        )
    })
    .inner
}

/// Standard 30px ribbon action button with optional Fluent icon.
#[allow(dead_code)]
pub fn action_button(
    ui: &mut Ui,
    enabled: bool,
    glyph: Option<char>,
    icon_color: Option<Color32>,
    label: &str,
) -> Response {
    let has_icons = has_icon_font(ui);
    let fg = if enabled {
        ui.visuals().text_color()
    } else {
        ui.visuals().weak_text_color()
    };
    let mut job = egui::text::LayoutJob::default();
    if let Some(g) = glyph
        && has_icons
    {
        job.append(
            &format!("{g}  "),
            0.0,
            egui::TextFormat {
                font_id: FontId::new(12.5, FontFamily::Name(ICON_FONT.into())),
                color: if enabled {
                    icon_color.unwrap_or(fg)
                } else {
                    fg
                },
                ..Default::default()
            },
        );
    }
    job.append(
        label,
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(12.5),
            color: fg,
            ..Default::default()
        },
    );
    ui.add_enabled(
        enabled,
        egui::Button::new(job).min_size(Vec2::new(0.0, 30.0)),
    )
}

/// Frameless ghost ribbon button (Obsidian Studio style — transparent until hover).
pub fn ghost_action_button(
    ui: &mut Ui,
    enabled: bool,
    glyph: Option<char>,
    icon_color: Option<Color32>,
    label: &str,
    p: &Palette,
) -> Response {
    let has_icons = has_icon_font(ui);
    ui.scope(|ui| {
        let v = ui.visuals_mut();
        v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
        v.widgets.inactive.bg_fill = Color32::TRANSPARENT;
        v.widgets.inactive.bg_stroke = Stroke::NONE;
        v.widgets.hovered.weak_bg_fill = p.row_hover;
        v.widgets.hovered.bg_fill = p.row_hover;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_surf);
        v.widgets.active.weak_bg_fill = p.ctrl_active;
        v.widgets.active.bg_fill = p.ctrl_active;
        v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.5));

        let fg = if enabled {
            p.text_secondary
        } else {
            p.text_weak.gamma_multiply(0.6)
        };
        let mut job = egui::text::LayoutJob::default();
        if let Some(g) = glyph
            && has_icons
        {
            job.append(
                &format!("{g}  "),
                0.0,
                egui::TextFormat {
                    font_id: FontId::new(12.2, FontFamily::Name(ICON_FONT.into())),
                    color: if enabled {
                        icon_color.unwrap_or(fg)
                    } else {
                        fg
                    },
                    ..Default::default()
                },
            );
        }
        job.append(
            label,
            0.0,
            egui::TextFormat {
                font_id: FontId::proportional(12.3),
                color: fg,
                ..Default::default()
            },
        );
        ui.add_enabled(
            enabled,
            egui::Button::new(job)
                .corner_radius(CONTROL_RADIUS)
                .min_size(Vec2::new(0.0, 28.0)),
        )
    })
    .inner
}

/// Compact pill toggle button (used for Dual Pane, Transfers, and Inspector in Obsidian Studio).
pub fn pill_toggle_button(
    ui: &mut Ui,
    active: bool,
    glyph: char,
    badge: Option<&str>,
    p: &Palette,
) -> Response {
    let has_icons = has_icon_font(ui);
    ui.scope(|ui| {
        let v = ui.visuals_mut();
        let fill = if active {
            ACCENT.gamma_multiply(0.16)
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if active {
            Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.55))
        } else {
            Stroke::new(1.0_f32, p.border_surf)
        };
        v.widgets.inactive.weak_bg_fill = fill;
        v.widgets.inactive.bg_fill = fill;
        v.widgets.inactive.bg_stroke = stroke;
        v.widgets.hovered.weak_bg_fill = if active {
            ACCENT.gamma_multiply(0.22)
        } else {
            p.row_hover
        };
        v.widgets.hovered.bg_fill = v.widgets.hovered.weak_bg_fill;
        v.widgets.hovered.bg_stroke = if active {
            Stroke::new(1.0_f32, ACCENT)
        } else {
            Stroke::new(1.0_f32, p.border_ctrl)
        };

        let fg = if active { ACCENT } else { p.text_secondary };
        let mut job = egui::text::LayoutJob::default();
        if has_icons {
            job.append(
                &glyph.to_string(),
                0.0,
                egui::TextFormat {
                    font_id: FontId::new(12.5, FontFamily::Name(ICON_FONT.into())),
                    color: fg,
                    ..Default::default()
                },
            );
        }
        if let Some(txt) = badge {
            let prefix = if has_icons { " " } else { "" };
            job.append(
                &format!("{prefix}{txt}"),
                0.0,
                egui::TextFormat {
                    font_id: FontId::proportional(11.6),
                    color: fg,
                    ..Default::default()
                },
            );
        }
        ui.add(
            egui::Button::new(job)
                .corner_radius(CONTROL_RADIUS)
                .min_size(Vec2::new(28.0, 28.0)),
        )
    })
    .inner
}

/// Danger ghost ribbon button (turns red on hover).
pub fn danger_button(
    ui: &mut Ui,
    enabled: bool,
    glyph: Option<char>,
    label: &str,
    p: &Palette,
) -> Response {
    let resp = ghost_action_button(ui, enabled, glyph, Some(BAD), label, p);
    if enabled && resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CONTROL_RADIUS,
            Stroke::new(1.0_f32, BAD.gamma_multiply(0.7)),
            StrokeKind::Inside,
        );
    }
    resp
}

/// Segmented control option with a raised chip and 2.5px Housecat Orange bottom indicator.
pub fn segmented_option(ui: &mut Ui, selected: bool, label: &str, p: &Palette) -> Response {
    let font = FontId::proportional(12.0);
    let galley = ui.fonts_mut(|f| {
        f.layout_no_wrap(
            label.to_owned(),
            font.clone(),
            if selected { p.text_primary } else { p.text_weak },
        )
    });
    let desired = Vec2::new(galley.size().x + 20.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());

    if selected {
        ui.painter().rect(
            rect,
            CornerRadius::same(3),
            p.chip_bg,
            Stroke::new(1.0_f32, p.border_ctrl),
            StrokeKind::Inside,
        );
        let mark_w = (rect.width() * 0.45).clamp(14.0, 34.0);
        let mark = Rect::from_center_size(
            Pos2::new(rect.center().x, rect.bottom() - 2.0),
            Vec2::new(mark_w, 2.5),
        );
        ui.painter().rect_filled(mark, CornerRadius::same(2), ACCENT);
    } else if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(3), p.row_hover);
    }

    let text_color = if selected || resp.hovered() {
        p.text_primary
    } else {
        p.text_weak
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        text_color,
    );
    resp
}

/// Sidebar navigation button with 3px left Housecat Orange bar when active.
pub fn sidebar_nav_item(
    ui: &mut Ui,
    active: bool,
    collapsed: bool,
    glyph: char,
    icon_tint: Color32,
    label: &str,
    p: &Palette,
) -> Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());

    if active {
        ui.painter()
            .rect_filled(rect, CONTROL_RADIUS, p.selection_bg);
        let bar = Rect::from_min_max(
            Pos2::new(rect.left(), rect.top() + 5.0),
            Pos2::new(rect.left() + 3.0, rect.bottom() - 5.0),
        );
        ui.painter().rect_filled(bar, CornerRadius::same(2), ACCENT);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, CONTROL_RADIUS, p.ctrl_bg);
    }

    let fg = if active || resp.hovered() {
        p.text_primary
    } else {
        p.text_secondary
    };

    if collapsed {
        if has_icon_font(ui) {
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                glyph,
                FontId::new(14.0, FontFamily::Name(ICON_FONT.into())),
                if active { ACCENT } else { icon_tint },
            );
        } else {
            let ch = label.chars().next().unwrap_or('•');
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                ch,
                FontId::proportional(13.0),
                fg,
            );
        }
        return resp.on_hover_text(label);
    }

    let icon_x = rect.left() + 16.0;
    if has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(icon_x, rect.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(13.5, FontFamily::Name(ICON_FONT.into())),
            icon_tint,
        );
    }

    let text_left = rect.left() + 32.0;
    let max_text_w = (rect.right() - text_left - 6.0).max(10.0);
    let mut job = egui::text::LayoutJob::single_section(
        label.to_owned(),
        egui::TextFormat {
            font_id: FontId::proportional(12.8),
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_text_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(text_left, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    resp
}

/// Pill toggle switch (`36x19px`) matching `.toggle` / `.toggle.on` in `mockup/zipcat-mockup.html`.
pub fn toggle_switch(ui: &mut Ui, value: &mut bool, p: &Palette) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(36.0, 19.0), Sense::click());
    if resp.clicked() {
        *value = !*value;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(resp.id, *value);
    let bg = if *value { ACCENT_BTN } else { p.ctrl_bg };
    let border = if *value { ACCENT } else { p.border_ctrl };
    ui.painter().rect(
        rect,
        CornerRadius::same(10),
        bg,
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    let knob_x = egui::lerp((rect.left() + 9.5)..=(rect.right() - 9.5), t);
    let knob_col = if *value { Color32::WHITE } else { p.text_weak };
    ui.painter()
        .circle_filled(Pos2::new(knob_x, rect.center().y), 6.5, knob_col);
    resp
}

/// Small colored status dot (`7x7px`) used in the Archive Info Strip.
pub fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(8.0, 14.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// Card container (`window_bg`, `1px` `border_surf`, `8px` radius).
pub fn card_frame(p: &Palette, margin: Margin) -> egui::Frame {
    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, p.border_surf))
        .corner_radius(SURFACE_RADIUS)
        .inner_margin(margin)
}

/// Inspector key-value row (`kv-key` left weak, `kv-val` right primary).
pub fn kv_row(ui: &mut Ui, key: &str, value: &str, val_color: Option<Color32>, p: &Palette) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).size(12.2).color(p.text_weak));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(value)
                        .size(12.2)
                        .color(val_color.unwrap_or(p.text_primary)),
                )
                .truncate(),
            );
        });
    });
}
