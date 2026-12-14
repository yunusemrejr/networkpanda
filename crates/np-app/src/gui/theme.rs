//! Packet-bench palette and typography for networkpanda.
//!
//! Ground: soldermask plum-black (`BG`) — a dark room instrument, not a grey
//! terminal. Trace: phosphor acid-lime (`CYAN`) for actions, selection and
//! download traffic; copper (`MAGENTA`) for upload. Bone text sits on tinted
//! plum surfaces with even hairlines instead of shadowed cards. Archivo is the
//! single family, weighted for structure; no monospace costume.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals,
};
use std::sync::Arc;

// Surfaces: plum-tinted darkness, stepped by lightness rather than shadow.
pub const BG: Color32 = Color32::from_rgb(0x12, 0x0D, 0x14);
pub const DEEP: Color32 = Color32::from_rgb(0x0C, 0x08, 0x0E);
pub const PANEL: Color32 = Color32::from_rgb(0x19, 0x12, 0x1C);
pub const PANEL2: Color32 = Color32::from_rgb(0x1E, 0x15, 0x21);
pub const RAISED: Color32 = Color32::from_rgb(0x29, 0x1D, 0x2C);
pub const BORDER: Color32 = Color32::from_rgb(0x3A, 0x2A, 0x3E);
pub const GRID: Color32 = Color32::from_rgb(0x2A, 0x1E, 0x2D);

// Ink: warm bone, never pure white.
pub const TEXT: Color32 = Color32::from_rgb(0xF2, 0xEB, 0xE6);
pub const DIM: Color32 = Color32::from_rgb(0xC4, 0xB3, 0xBD);
pub const FAINT: Color32 = Color32::from_rgb(0x9A, 0x84, 0x92);

// Signal inks. All pass AA on BG, PANEL and RAISED.
pub const CYAN: Color32 = Color32::from_rgb(0xD3, 0xF3, 0x6A); // acid lime: actions, links, download
pub const MAGENTA: Color32 = Color32::from_rgb(0xFF, 0x8E, 0x63); // copper: upload / streaming
pub const LIME: Color32 = Color32::from_rgb(0xA6, 0xDC, 0x7A); // ok
pub const AMBER: Color32 = Color32::from_rgb(0xF2, 0xC1, 0x4E); // watch / medium
pub const RED: Color32 = Color32::from_rgb(0xFF, 0x5C, 0x7A); // critical
pub const ORANGE: Color32 = Color32::from_rgb(0xFF, 0x7A, 0x5C); // high
pub const VIOLET: Color32 = Color32::from_rgb(0xB4, 0x9B, 0xF2); // dns
pub const BLUE: Color32 = Color32::from_rgb(0x8C, 0xB8, 0xE8); // info / web
pub const SKY: Color32 = Color32::from_rgb(0x6F, 0xC7, 0xB8); // file transfer
pub const MINT: Color32 = Color32::from_rgb(0x6F, 0xC7, 0xB8); // voip

/// Fully transparent version of a colour, keeping RGB intact (safe for painter blending).
pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn display_family() -> FontFamily {
    FontFamily::Name("display".into())
}
fn sans_family() -> FontFamily {
    FontFamily::Name("sans".into())
}
fn sans_md_family() -> FontFamily {
    FontFamily::Name("sans_md".into())
}
fn sans_sb_family() -> FontFamily {
    FontFamily::Name("sans_sb".into())
}
fn sans_bd_family() -> FontFamily {
    FontFamily::Name("sans_bd".into())
}
fn data_md_family() -> FontFamily {
    FontFamily::Name("data_md".into())
}
fn data_bd_family() -> FontFamily {
    FontFamily::Name("data_bd".into())
}

/// Archivo Bold — view titles and headline figures.
pub fn display(size: f32) -> FontId {
    FontId::new(size, display_family())
}
/// Archivo Regular — prose and table values.
pub fn sans(size: f32) -> FontId {
    FontId::new(size, sans_family())
}
/// Archivo Medium — controls and labels.
pub fn sans_md(size: f32) -> FontId {
    FontId::new(size, sans_md_family())
}
/// Archivo SemiBold — section titles and emphasis.
pub fn sans_sb(size: f32) -> FontId {
    FontId::new(size, sans_sb_family())
}
/// Archivo Bold — strong emphasis.
pub fn sans_bd(size: f32) -> FontId {
    FontId::new(size, sans_bd_family())
}
/// Archivo Medium — figures and addresses (kept under old call sites).
pub fn data(size: f32) -> FontId {
    FontId::new(size, sans_md_family())
}
/// Archivo SemiBold — emphasized figures.
pub fn data_md(size: f32) -> FontId {
    FontId::new(size, data_md_family())
}
/// Archivo Bold — headline figures.
pub fn data_bd(size: f32) -> FontId {
    FontId::new(size, data_bd_family())
}

pub fn risk_color(level: np_core::model::RiskLevel) -> Color32 {
    use np_core::model::RiskLevel::*;
    match level {
        Ok => LIME,
        Watch => BLUE,
        Suspicious => AMBER,
        Critical => RED,
    }
}

pub fn severity_color(sev: np_core::model::Severity) -> Color32 {
    use np_core::model::Severity::*;
    match sev {
        Info => BLUE,
        Low => SKY,
        Medium => AMBER,
        High => ORANGE,
        Critical => RED,
    }
}

/// Distinct colour per traffic class. Paired with a readable label everywhere.
pub fn class_color(label: &str) -> Color32 {
    match label.to_ascii_lowercase().as_str() {
        "web" => BLUE,
        "http" => Color32::from_rgb(0x9E, 0xC9, 0xF2),
        "dns" => VIOLET,
        "ssh" => LIME,
        "remote" => ORANGE,
        "file-transfer" | "file_transfer" | "filetransfer" => SKY,
        "streaming" => MAGENTA,
        "voip" => Color32::from_rgb(0x7D, 0xD8, 0xC4),
        "gaming" => Color32::from_rgb(0xF0, 0x9A, 0xB8),
        "chat" => Color32::from_rgb(0x8F, 0xCF, 0xD8),
        "p2p" => Color32::from_rgb(0xC3, 0xA6, 0xF5),
        "scanning" => Color32::from_rgb(0xFF, 0x8B, 0x6B),
        "iot" => Color32::from_rgb(0xE6, 0xC2, 0x5C),
        "email" => Color32::from_rgb(0xE0, 0xA8, 0x78),
        _ => DIM,
    }
}

pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let archivo_regular = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/Archivo-Regular.ttf"
    ));
    let archivo_medium = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/Archivo-Medium.ttf"
    ));
    let archivo_semibold = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/Archivo-SemiBold.ttf"
    ));
    let archivo_bold =
        FontData::from_static(include_bytes!("../../../../assets/fonts/Archivo-Bold.ttf"));

    fonts
        .font_data
        .insert("np_archivo".to_owned(), Arc::new(archivo_regular));
    fonts
        .font_data
        .insert("np_archivo_md".to_owned(), Arc::new(archivo_medium));
    fonts
        .font_data
        .insert("np_archivo_sb".to_owned(), Arc::new(archivo_semibold));
    fonts
        .font_data
        .insert("np_archivo_bd".to_owned(), Arc::new(archivo_bold));

    let fallbacks: Vec<String> = ["NotoEmoji-Regular", "emoji-icon-font", "egui-icons"]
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
        .insert(FontFamily::Proportional, chain("np_archivo"));
    fonts
        .families
        .insert(FontFamily::Monospace, chain("np_archivo_md"));
    fonts
        .families
        .insert(display_family(), chain("np_archivo_bd"));
    fonts.families.insert(sans_family(), chain("np_archivo"));
    fonts
        .families
        .insert(sans_md_family(), chain("np_archivo_md"));
    fonts
        .families
        .insert(sans_sb_family(), chain("np_archivo_sb"));
    fonts
        .families
        .insert(sans_bd_family(), chain("np_archivo_bd"));
    fonts
        .families
        .insert(data_md_family(), chain("np_archivo_sb"));
    fonts
        .families
        .insert(data_bd_family(), chain("np_archivo_bd"));

    ctx.set_fonts(fonts);
}

pub fn apply_style(ctx: &Context) {
    let mut style = (*ctx.global_style()).clone();

    style.text_styles.insert(TextStyle::Body, sans(13.0));
    style.text_styles.insert(TextStyle::Button, sans_md(12.0));
    style.text_styles.insert(TextStyle::Small, sans(10.5));
    style.text_styles.insert(TextStyle::Monospace, data(12.0));
    style.text_styles.insert(TextStyle::Heading, display(17.0));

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
    v.window_fill = PANEL;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(2);
    v.extreme_bg_color = DEEP;
    v.faint_bg_color = PANEL2;
    v.code.bg_color = DEEP;
    v.hyperlink_color = CYAN;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    v.selection.bg_fill = alpha(CYAN, 36);
    v.selection.stroke = Stroke::new(1.0, CYAN);
    v.text_edit_bg_color = Some(PANEL2);

    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.weak_bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(2);

    v.widgets.inactive.bg_fill = PANEL2;
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.corner_radius = CornerRadius::same(2);

    v.widgets.hovered.bg_fill = RAISED;
    v.widgets.hovered.weak_bg_fill = RAISED;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, alpha(CYAN, 180));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.hovered.corner_radius = CornerRadius::same(2);

    v.widgets.active.bg_fill = Color32::from_rgb(0x33, 0x24, 0x36);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x33, 0x24, 0x36);
    v.widgets.active.bg_stroke = Stroke::new(1.0, CYAN);
    v.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.active.corner_radius = CornerRadius::same(2);

    v.widgets.open.bg_fill = RAISED;
    v.widgets.open.weak_bg_fill = RAISED;
    v.widgets.open.bg_stroke = Stroke::new(1.0, alpha(CYAN, 160));
    v.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.open.corner_radius = CornerRadius::same(2);

    v.grid.stripe_fill = Some(alpha(RAISED, 140));
    style.visuals = v;

    ctx.set_global_style(style);
}

pub fn install(ctx: &Context) {
    install_fonts(ctx);
    apply_style(ctx);
}
