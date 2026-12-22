//! Windows look: light or dark follows the system (egui does that by itself), the accent color
//! comes from the user's personalization settings, text is Segoe UI.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, FontTweak, Stroke, TextStyle, Theme, Visuals,
};

use crate::win;

/// accent shades the way Windows 11 uses them
#[derive(Clone, Copy, PartialEq)]
pub struct Accent {
    /// buttons and focus on a dark background (AccentLight2)
    pub on_dark: Color32,
    /// buttons and focus on a light background (AccentDark1)
    pub on_light: Color32,
}

impl Accent {
    pub fn read() -> Accent {
        // 8 RGBA entries: light3 light2 light1 accent dark1 dark2 dark3 unused
        if let Some(p) = win::reg_binary(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent", "AccentPalette")
            && p.len() >= 32
        {
            let c = |i: usize| Color32::from_rgb(p[i * 4], p[i * 4 + 1], p[i * 4 + 2]);
            return Accent { on_dark: c(1), on_light: c(4) };
        }
        // 0xAABBGGRR
        let base = win::reg_dword(r"Software\Microsoft\Windows\DWM", "AccentColor")
            .map(|v| Color32::from_rgb(v as u8, (v >> 8) as u8, (v >> 16) as u8))
            .unwrap_or(Color32::from_rgb(0x00, 0x67, 0xc0));
        Accent { on_dark: mix(base, Color32::WHITE, 0.45), on_light: mix(base, Color32::BLACK, 0.1) }
    }

    pub fn for_theme(&self, dark: bool) -> Color32 {
        if dark { self.on_dark } else { self.on_light }
    }

    /// readable text on an accent filled button
    pub fn text(&self, dark: bool) -> Color32 {
        if dark { Color32::BLACK } else { Color32::WHITE }
    }

    /// button fill at rest, hovered and pressed: a bit darker each step
    pub fn fills(&self, dark: bool) -> [Color32; 3] {
        let a = self.for_theme(dark);
        [a, mix(a, Color32::BLACK, 0.2), mix(a, Color32::BLACK, 0.3)]
    }
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// state colors of Windows 11 (success, critical, caution) per theme
pub fn green(dark: bool) -> Color32 {
    if dark { Color32::from_rgb(0x6c, 0xcb, 0x5f) } else { Color32::from_rgb(0x0f, 0x7b, 0x0f) }
}

pub fn red(dark: bool) -> Color32 {
    if dark { Color32::from_rgb(0xff, 0x99, 0xa4) } else { Color32::from_rgb(0xc4, 0x2b, 0x1c) }
}

pub fn amber(dark: bool) -> Color32 {
    if dark { Color32::from_rgb(0xfc, 0xe1, 0x00) } else { Color32::from_rgb(0x9d, 0x5d, 0x00) }
}

pub fn apply(ctx: &egui::Context, accent: Accent) {
    for (theme, dark) in [(Theme::Dark, true), (Theme::Light, false)] {
        let a = accent.for_theme(dark);
        let mut v = if dark { Visuals::dark() } else { Visuals::light() };
        // Windows 11 window backgrounds
        v.panel_fill = if dark { Color32::from_rgb(0x20, 0x20, 0x20) } else { Color32::from_rgb(0xf3, 0xf3, 0xf3) };
        v.window_fill = v.panel_fill;
        v.selection.bg_fill = a.gamma_multiply(0.45);
        v.selection.stroke = Stroke::new(1.0, a);
        v.hyperlink_color = a;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, a);
        v.widgets.active.bg_stroke = Stroke::new(1.0, a);
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
            w.corner_radius = 4.into();
        }
        ctx.set_visuals_of(theme, v);
        ctx.style_mut_of(theme, |s| {
            s.spacing.item_spacing = egui::vec2(8.0, 8.0);
            s.spacing.button_padding = egui::vec2(12.0, 5.0);
            s.text_styles = [
                (TextStyle::Heading, FontId::proportional(20.0)),
                (TextStyle::Body, FontId::proportional(14.0)),
                (TextStyle::Button, FontId::proportional(14.0)),
                (TextStyle::Small, FontId::proportional(12.0)),
                (TextStyle::Monospace, FontId::monospace(14.0)),
            ]
            .into();
        });
    }
}

/// Segoe UI first, egui's own fonts stay as fallback, Lucide for the icons
pub fn fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let family = fonts.families.entry(FontFamily::Proportional).or_default();
    let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    if let Ok(bytes) = std::fs::read(format!(r"{dir}\Fonts\segoeui.ttf")) {
        fonts.font_data.insert("segoe".into(), Arc::new(FontData::from_owned(bytes)));
        family.insert(0, "segoe".into());
    }
    // egui centers icons in the line box, Segoe UI capitals and digits sit a bit lower
    let tweak = FontTweak { y_offset_factor: 0.064, ..Default::default() };
    let lucide = FontData::from_static(lucide_icons::LUCIDE_FONT_BYTES).tweak(tweak);
    fonts.font_data.insert("lucide".into(), Arc::new(lucide));
    family.push("lucide".into());
    ctx.set_fonts(fonts);
}
