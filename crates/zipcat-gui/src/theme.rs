//! Obsidian & Orange theme for ZipCat (Dark, True-Black OLED, and Light).

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Theme, Ui, Vec2};

/// Primary ZipCat Orange accent (`#f97316`).
pub const ACCENT: Color32 = Color32::from_rgb(249, 115, 22);
pub const PURPLE: Color32 = Color32::from_rgb(160, 108, 213);

pub const CONTROL_RADIUS: CornerRadius = CornerRadius::same(4);
pub const SURFACE_RADIUS: CornerRadius = CornerRadius::same(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum AppTheme {
    #[default]
    Dark,
    Oled,
    Light,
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

    pub fn apply(self, ctx: &egui::Context) {
        match self {
            Self::Light => ctx.set_theme(egui::ThemePreference::Light),
            Self::Dark | Self::Oled => ctx.set_theme(egui::ThemePreference::Dark),
        }
        apply_visuals(ctx, self);
    }
}

/// Load native Windows `Segoe UI` so ZipCat blends natively with Windows 10/11
/// without bundling bulky font files.
pub fn install_windows_fonts(ctx: &egui::Context) {
    let Some(windir) = std::env::var_os("WINDIR") else {
        return;
    };
    let segoe = std::path::Path::new(&windir)
        .join("Fonts")
        .join("segoeui.ttf");
    let Ok(bytes) = std::fs::read(segoe) else {
        return;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "Segoe UI".into(),
        std::sync::Arc::new(egui::FontData::from_owned(bytes)),
    );
    if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        prop.insert(0, "Segoe UI".into());
    }
    ctx.set_fonts(fonts);
}

fn apply_visuals(ctx: &egui::Context, mode: AppTheme) {
    let target = if mode == AppTheme::Light {
        Theme::Light
    } else {
        Theme::Dark
    };

    ctx.style_mut_of(target, |style| {
        let dark = mode != AppTheme::Light;
        let oled = mode == AppTheme::Oled;

        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.window_margin = Margin::symmetric(12, 10);
        style.spacing.interact_size.y = 28.0;

        let v = &mut style.visuals;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CONTROL_RADIUS;
        }
        v.window_corner_radius = SURFACE_RADIUS;
        v.menu_corner_radius = SURFACE_RADIUS;

        if oled {
            v.panel_fill = Color32::BLACK;
            v.window_fill = Color32::BLACK;
            v.extreme_bg_color = Color32::from_rgb(8, 8, 10);
            v.faint_bg_color = Color32::from_rgb(12, 12, 14);
            v.selection.bg_fill = Color32::from_rgb(61, 31, 15);
            v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
        } else if dark {
            v.panel_fill = Color32::from_rgb(22, 22, 24);
            v.window_fill = Color32::from_rgb(31, 31, 35);
            v.extreme_bg_color = Color32::from_rgb(17, 17, 20);
            v.faint_bg_color = Color32::from_rgb(36, 36, 42);
            v.selection.bg_fill = Color32::from_rgb(47, 40, 35);
            v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
        } else {
            v.panel_fill = Color32::from_rgb(243, 243, 243);
            v.window_fill = Color32::from_rgb(251, 251, 251);
            v.extreme_bg_color = Color32::WHITE;
            v.faint_bg_color = Color32::from_rgb(245, 245, 247);
            v.selection.bg_fill = Color32::from_rgb(255, 241, 228);
            v.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(35, 38, 45));
        }
    });
}

pub fn primary_button(ui: &mut Ui, label: &str) -> egui::Response {
    ui.scope(|ui| {
        let v = ui.visuals_mut();
        for (w, fill) in [
            (&mut v.widgets.inactive, Color32::from_rgb(153, 71, 31)),
            (&mut v.widgets.hovered, Color32::from_rgb(175, 83, 35)),
            (&mut v.widgets.active, Color32::from_rgb(132, 58, 25)),
        ] {
            w.weak_bg_fill = fill;
            w.bg_fill = fill;
            w.bg_stroke = Stroke::new(1.0_f32, fill);
            w.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
        }
        ui.button(RichText::new(label).strong())
    })
    .inner
}
