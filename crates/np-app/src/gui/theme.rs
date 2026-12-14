//! Palette, typography and egui style for the NETWORKPANDA operations console.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals,
};
use std::sync::Arc;

// Core surfaces (deep-space cyberpunk).
pub const BG: Color32 = Color32::from_rgb(0x05, 0x07, 0x0E);
pub const DEEP: Color32 = Color32::from_rgb(0x03, 0x05, 0x0A);
pub const PANEL: Color32 = Color32::from_rgb(0x0A, 0x0F, 0x1C);
pub const PANEL2: Color32 = Color32::from_rgb(0x0B, 0x12, 0x20);
pub const RAISED: Color32 = Color32::from_rgb(0x0F, 0x17, 0x29);
pub const BORDER: Color32 = Color32::from_rgb(0x1B, 0x2A, 0x45);
pub const GRID: Color32 = Color32::from_rgb(0x0E, 0x1A, 0x2E);

// Text.
pub const TEXT: Color32 = Color32::from_rgb(0xE8, 0xF1, 0xFF);
pub const DIM: Color32 = Color32::from_rgb(0x82, 0x94, 0xB4);
pub const FAINT: Color32 = Color32::from_rgb(0x4E, 0x60, 0x7F);

// Neon accents.
pub const CYAN: Color32 = Color32::from_rgb(0x2D, 0xE2, 0xE6);
pub const MAGENTA: Color32 = Color32::from_rgb(0xFF, 0x2E, 0x97);
pub const LIME: Color32 = Color32::from_rgb(0xA6, 0xFF, 0x4D);
pub const AMBER: Color32 = Color32::from_rgb(0xFF, 0xB6, 0x27);
pub const RED: Color32 = Color32::from_rgb(0xFF, 0x3B, 0x5C);
pub const ORANGE: Color32 = Color32::from_rgb(0xFF, 0x6B, 0x3D);
pub const VIOLET: Color32 = Color32::from_rgb(0x9D, 0x6B, 0xFF);
pub const BLUE: Color32 = Color32::from_rgb(0x3D, 0x8B, 0xFF);
pub const SKY: Color32 = Color32::from_rgb(0x4F, 0xC3, 0xF7);
pub const MINT: Color32 = Color32::from_rgb(0x7C, 0xFF, 0xB2);

/// Fully transparent version of a colour, keeping RGB intact (safe for painter blending).
pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn display_family() -> FontFamily {
    FontFamily::Name("display".into())
}
fn mono_media_family() -> FontFamily {
    FontFamily::Name("mono_md".into())
}
fn mono_bold_family() -> FontFamily {
    FontFamily::Name("mono_bd".into())
}

/// Orbitron — logo, view titles, big KPI numbers.
pub fn display(size: f32) -> FontId {
    FontId::new(size, display_family())
}
/// JetBrains Mono Regular — body / data.
pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
/// JetBrains Mono Medium — labels / controls.
pub fn mono_md(size: f32) -> FontId {
    FontId::new(size, mono_media_family())
}
/// JetBrains Mono Bold — emphasis / numbers.
pub fn mono_bd(size: f32) -> FontId {
    FontId::new(size, mono_bold_family())
}

pub fn risk_color(level: np_core::model::RiskLevel) -> Color32 {
    use np_core::model::RiskLevel::*;
    match level {
        Ok => LIME,
        Watch => CYAN,
        Suspicious => AMBER,
        Critical => RED,
    }
}

pub fn severity_color(sev: np_core::model::Severity) -> Color32 {
    use np_core::model::Severity::*;
    match sev {
        Info => BLUE,
        Low => CYAN,
        Medium => AMBER,
        High => ORANGE,
        Critical => RED,
    }
}

/// Distinct colour per traffic class. Paired with a readable label everywhere.
pub fn class_color(label: &str) -> Color32 {
    match label.to_ascii_lowercase().as_str() {
        "web" => CYAN,
        "http" => BLUE,
        "dns" => VIOLET,
        "ssh" => LIME,
        "remote" => AMBER,
        "file-transfer" | "file_transfer" | "filetransfer" => SKY,
        "streaming" => MAGENTA,
        "voip" => MINT,
        "gaming" => RED,
        "chat" => Color32::from_rgb(0x4D, 0xE8, 0xD0),
        "p2p" => Color32::from_rgb(0xB4, 0x8C, 0xFF),
        "scanning" => Color32::from_rgb(0xFF, 0x4D, 0x6A),
        "iot" => Color32::from_rgb(0xC6, 0xFF, 0x7A),
        "email" => Color32::from_rgb(0xFF, 0xC9, 0x5C),
        _ => DIM,
    }
}

pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let orbitron = FontData::from_static(include_bytes!("../../../../assets/fonts/Orbitron.ttf"));
    let mono_regular =
        FontData::from_static(include_bytes!("../../../../assets/fonts/JetBrainsMono-Regular.ttf"));
    let mono_medium =
        FontData::from_static(include_bytes!("../../../../assets/fonts/JetBrainsMono-Medium.ttf"));
    let mono_bold =
        FontData::from_static(include_bytes!("../../../../assets/fonts/JetBrainsMono-Bold.ttf"));

    fonts
        .font_data
        .insert("np_display".to_owned(), Arc::new(orbitron));
    fonts.font_data.insert(
        "np_mono".to_owned(),
        Arc::new(mono_regular.clone()),
    );
    fonts
        .font_data
        .insert("np_mono_md".to_owned(), Arc::new(mono_medium));
    fonts
        .font_data
        .insert("np_mono_bd".to_owned(), Arc::new(mono_bold));

    // Only reference fallback faces that are actually registered; epaint
    // panics at layout time if a family names a missing font.
    let fallbacks: Vec<String> = [
        "Ubuntu-Light",
        "NotoEmoji-Regular",
        "emoji-icon-font",
        "egui-icons",
        "Hack",
    ]
    .iter()
    .filter(|name| fonts.font_data.contains_key(**name))
    .map(|name| (*name).to_owned())
    .collect();

    let chain = |primary: &str| -> Vec<String> {
        let mut v = vec![primary.to_owned()];
        for f in &fallbacks {
            if !v.contains(f) {
                v.push(f.clone());
            }
        }
        v
    };

    fonts
        .families
        .insert(FontFamily::Proportional, chain("np_mono"));
    fonts
        .families
        .insert(FontFamily::Monospace, chain("np_mono"));
    fonts
        .families
        .insert(display_family(), chain("np_display"));
    fonts
        .families
        .insert(mono_media_family(), chain("np_mono_md"));
    fonts
        .families
        .insert(mono_bold_family(), chain("np_mono_bd"));

    ctx.set_fonts(fonts);
}

pub fn apply_style(ctx: &Context) {
    let mut style = (*ctx.global_style()).clone();

    style.text_styles.insert(TextStyle::Body, mono(13.0));
    style
        .text_styles
        .insert(TextStyle::Button, mono_md(12.0));
    style
        .text_styles
        .insert(TextStyle::Small, mono(10.5));
    style
        .text_styles
        .insert(TextStyle::Monospace, mono(12.0));
    style
        .text_styles
        .insert(TextStyle::Heading, display(17.0));

    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.window_margin = Margin::same(0);
    style.spacing.menu_margin = Margin::same(6);
    style.spacing.indent = 12.0;
    style.spacing.interact_size = egui::vec2(32.0, 24.0);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = false;
    style.spacing.scroll.foreground_color = false;
    style.animation_time = 0.12;

    let mut v = Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT);
    v.panel_fill = BG;
    v.window_fill = PANEL2;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(3);
    v.extreme_bg_color = DEEP;
    v.faint_bg_color = RAISED;
    v.code.bg_color = PANEL;
    v.hyperlink_color = CYAN;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    v.selection.bg_fill = alpha(CYAN, 46);
    v.selection.stroke = Stroke::new(1.0, CYAN);
    v.text_edit_bg_color = Some(DEEP);

    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.weak_bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(2);

    v.widgets.inactive.bg_fill = Color32::from_rgb(0x22, 0x32, 0x50);
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.corner_radius = CornerRadius::same(2);

    v.widgets.hovered.bg_fill = Color32::from_rgb(0x2B, 0x41, 0x67);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x14, 0x24, 0x3D);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, alpha(CYAN, 200));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.hovered.corner_radius = CornerRadius::same(2);

    v.widgets.active.bg_fill = Color32::from_rgb(0x36, 0x51, 0x80);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x1A, 0x2E, 0x4D);
    v.widgets.active.bg_stroke = Stroke::new(1.0, CYAN);
    v.widgets.active.fg_stroke = Stroke::new(1.0, CYAN);
    v.widgets.active.corner_radius = CornerRadius::same(2);

    v.widgets.open.bg_fill = RAISED;
    v.widgets.open.weak_bg_fill = RAISED;
    v.widgets.open.bg_stroke = Stroke::new(1.0, alpha(CYAN, 160));
    v.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.open.corner_radius = CornerRadius::same(2);

    v.grid.stripe_fill = Some(alpha(RAISED, 120));
    style.visuals = v;

    ctx.set_global_style(style);
}

pub fn install(ctx: &Context) {
    install_fonts(ctx);
    apply_style(ctx);
}
