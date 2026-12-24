//! Packet-bench palette and typography for networkpanda.
//!
//! "Phosphor bench": a pine-black solder-mask ground (`BG`/`DEEP`) stepped up
//! through tinted panels, warm bone ink, acid-chartreuse signal (`ACCENT`) for
//! primary actions, selection and download traffic, and hot coral (`UPLOAD`)
//! for upload traffic. Glow belongs to marks and live traces, never to text,
//! fields or panels.
//!
//! Type: Sora for display figures and view titles, Archivo for prose and
//! controls, DM Mono only for fixed-width data (addresses, rates, timestamps,
//! keyboard keys).

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals,
};
use std::sync::Arc;

// Surfaces: pine-tinted darkness, stepped by lightness rather than shadow.
pub const BG: Color32 = Color32::from_rgb(0x09, 0x0D, 0x0C);
pub const DEEP: Color32 = Color32::from_rgb(0x06, 0x09, 0x08);
pub const PANEL: Color32 = Color32::from_rgb(0x0F, 0x15, 0x13);
pub const PANEL2: Color32 = Color32::from_rgb(0x14, 0x1D, 0x1A);
pub const RAISED: Color32 = Color32::from_rgb(0x1C, 0x28, 0x23);
pub const BORDER: Color32 = Color32::from_rgb(0x27, 0x38, 0x30);
pub const GRID: Color32 = Color32::from_rgb(0x1B, 0x2B, 0x25);
pub const ERROR_BG: Color32 = Color32::from_rgb(0x2A, 0x11, 0x17);
pub const NOTICE_BG: Color32 = Color32::from_rgb(0x26, 0x1F, 0x0E);

// Ink: warm bone, never pure white.
pub const TEXT: Color32 = Color32::from_rgb(0xEE, 0xF4, 0xEE);
pub const DIM: Color32 = Color32::from_rgb(0xBC, 0xCB, 0xC2);
pub const FAINT: Color32 = Color32::from_rgb(0x8E, 0xA3, 0x98);

// Job-named signal inks. Every one of these passes AA on BG, PANEL and PANEL2.
pub const ACCENT: Color32 = Color32::from_rgb(0xC8, 0xFF, 0x4D); // primary action, selection, download
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0xDB, 0xFF, 0x86); // hover of the primary action
pub const UPLOAD: Color32 = Color32::from_rgb(0xFF, 0x7B, 0x59); // upload / streaming
pub const OK: Color32 = Color32::from_rgb(0x7E, 0xE7, 0x87); // healthy / risk ok
pub const WARN: Color32 = Color32::from_rgb(0xFF, 0xC8, 0x57); // watch / medium
pub const CRITICAL: Color32 = Color32::from_rgb(0xFF, 0x4D, 0x6D); // critical
pub const HIGH: Color32 = Color32::from_rgb(0xFF, 0x9A, 0x55); // high
pub const DNS: Color32 = Color32::from_rgb(0xB7, 0x9C, 0xFF); // dns / p2p
pub const INFO: Color32 = Color32::from_rgb(0x69, 0xB7, 0xFF); // informational / web
pub const FILE: Color32 = Color32::from_rgb(0x5C, 0xD8, 0xC8); // file transfer / voip
pub const VOIP: Color32 = FILE;

/// Fully transparent version of a colour, keeping RGB intact (safe for painter blending).
pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn display_family() -> FontFamily {
    FontFamily::Name("display".into())
}
fn display_sb_family() -> FontFamily {
    FontFamily::Name("display_sb".into())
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
fn data_family() -> FontFamily {
    FontFamily::Name("data".into())
}
fn data_md_family() -> FontFamily {
    FontFamily::Name("data_md".into())
}

/// Sora Bold — view titles and headline figures.
pub fn display(size: f32) -> FontId {
    FontId::new(size, display_family())
}
/// Sora SemiBold — compact headings and section titles.
pub fn display_sb(size: f32) -> FontId {
    FontId::new(size, display_sb_family())
}
/// Archivo Regular — prose and secondary values.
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
/// DM Mono Regular — fixed-width data: addresses, rates, timestamps.
pub fn data(size: f32) -> FontId {
    FontId::new(size, data_family())
}
/// DM Mono Medium — emphasized fixed-width data.
pub fn data_md(size: f32) -> FontId {
    FontId::new(size, data_md_family())
}
/// DM Mono Medium — headline fixed-width figures.
pub fn data_bd(size: f32) -> FontId {
    FontId::new(size, data_md_family())
}

pub fn risk_color(level: np_core::model::RiskLevel) -> Color32 {
    use np_core::model::RiskLevel::*;
    match level {
        Ok => OK,
        Watch => INFO,
        Suspicious => WARN,
        Critical => CRITICAL,
    }
}

pub fn severity_color(sev: np_core::model::Severity) -> Color32 {
    use np_core::model::Severity::*;
    match sev {
        Info => INFO,
        Low => FILE,
        Medium => WARN,
        High => HIGH,
        Critical => CRITICAL,
    }
}

/// Distinct colour per traffic class. Paired with a readable label everywhere.
pub fn class_color(label: &str) -> Color32 {
    match label.to_ascii_lowercase().as_str() {
        "web" => INFO,
        "http" => Color32::from_rgb(0x96, 0xCE, 0xFF),
        "dns" => DNS,
        "ssh" => OK,
        "remote" => HIGH,
        "file-transfer" | "file_transfer" | "filetransfer" => FILE,
        "streaming" => UPLOAD,
        "voip" => VOIP,
        "gaming" => Color32::from_rgb(0xF0, 0x8F, 0xC0),
        "chat" => Color32::from_rgb(0x8B, 0xD4, 0xE0),
        "p2p" => Color32::from_rgb(0xC8, 0xAA, 0xFF),
        "scanning" => Color32::from_rgb(0xFF, 0xA0, 0x6B),
        "iot" => Color32::from_rgb(0xE8, 0xC8, 0x5E),
        "email" => Color32::from_rgb(0xE3, 0xAE, 0x7E),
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
    let sora_semibold =
        FontData::from_static(include_bytes!("../../../../assets/fonts/Sora-SemiBold.ttf"));
    let sora_bold = FontData::from_static(include_bytes!("../../../../assets/fonts/Sora-Bold.ttf"));
    let dm_mono_regular =
        FontData::from_static(include_bytes!("../../../../assets/fonts/DMMono-Regular.ttf"));
    let dm_mono_medium =
        FontData::from_static(include_bytes!("../../../../assets/fonts/DMMono-Medium.ttf"));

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
    fonts
        .font_data
        .insert("np_sora_sb".to_owned(), Arc::new(sora_semibold));
    fonts
        .font_data
        .insert("np_sora_bd".to_owned(), Arc::new(sora_bold));
    fonts
        .font_data
        .insert("np_dm_mono".to_owned(), Arc::new(dm_mono_regular));
    fonts
        .font_data
        .insert("np_dm_mono_md".to_owned(), Arc::new(dm_mono_medium));

    // Archivo carries ↓ ↑, but Sora and DM Mono do not; epaint's bundled
    // `Hack` covers all four arrows (↓ ↑ → ↔) and `Ubuntu-Light` covers √
    // and friends. Emoji/icon faces stay after them so symbol text renders as
    // glyphs, not colour emoji.
    let fallbacks: Vec<String> = [
        "Hack",
        "Ubuntu-Light",
        "NotoEmoji-Regular",
        "emoji-icon-font",
        "egui-icons",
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
        .insert(FontFamily::Proportional, chain("np_archivo"));
    fonts
        .families
        .insert(FontFamily::Monospace, chain("np_dm_mono"));
    fonts
        .families
        .insert(display_family(), chain("np_sora_bd"));
    fonts
        .families
        .insert(display_sb_family(), chain("np_sora_sb"));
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
    fonts.families.insert(data_family(), chain("np_dm_mono"));
    fonts
        .families
        .insert(data_md_family(), chain("np_dm_mono_md"));

    ctx.set_fonts(fonts);
}

pub fn apply_style(ctx: &Context) {
    let mut style = (*ctx.global_style()).clone();

    style.text_styles.insert(TextStyle::Body, sans(13.0));
    style.text_styles.insert(TextStyle::Button, sans_md(12.0));
    style.text_styles.insert(TextStyle::Small, sans(11.0));
    style.text_styles.insert(TextStyle::Monospace, data(12.0));
    style.text_styles.insert(TextStyle::Heading, display(20.0));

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
    v.window_corner_radius = CornerRadius::same(4);
    v.extreme_bg_color = DEEP;
    v.faint_bg_color = PANEL2;
    v.code.bg_color = DEEP;
    v.hyperlink_color = ACCENT;
    v.warn_fg_color = WARN;
    v.error_fg_color = CRITICAL;
    v.selection.bg_fill = alpha(ACCENT, 36);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.text_edit_bg_color = Some(PANEL2);

    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.weak_bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(3);

    v.widgets.inactive.bg_fill = PANEL2;
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.corner_radius = CornerRadius::same(3);

    v.widgets.hovered.bg_fill = RAISED;
    v.widgets.hovered.weak_bg_fill = RAISED;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, alpha(ACCENT, 170));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.hovered.corner_radius = CornerRadius::same(3);

    v.widgets.active.bg_fill = Color32::from_rgb(0x26, 0x36, 0x2F);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x26, 0x36, 0x2F);
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.active.corner_radius = CornerRadius::same(3);

    v.widgets.open.bg_fill = RAISED;
    v.widgets.open.weak_bg_fill = RAISED;
    v.widgets.open.bg_stroke = Stroke::new(1.0, alpha(ACCENT, 150));
    v.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.open.corner_radius = CornerRadius::same(3);

    v.grid.stripe_fill = Some(alpha(RAISED, 140));
    style.visuals = v;

    ctx.set_global_style(style);
}

pub fn install(ctx: &Context) {
    install_fonts(ctx);
    apply_style(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(c: u8) -> f32 {
        let v = c as f32 / 255.0;
        if v <= 0.039_28 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }

    fn luminance(c: Color32) -> f32 {
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn body_ink_passes_aa_on_every_surface() {
        for surface in [BG, DEEP, PANEL, PANEL2, RAISED] {
            for ink in [TEXT, DIM, FAINT] {
                let ratio = contrast(ink, surface);
                assert!(
                    ratio >= 4.5,
                    "contrast {ratio:.2} below AA for {ink:?} on {surface:?}"
                );
            }
        }
    }

    #[test]
    fn signal_inks_pass_aa_on_surfaces() {
        for surface in [BG, DEEP, PANEL, PANEL2] {
            for ink in [
                ACCENT, UPLOAD, OK, WARN, CRITICAL, HIGH, DNS, INFO, FILE,
            ] {
                let ratio = contrast(ink, surface);
                assert!(
                    ratio >= 4.5,
                    "signal contrast {ratio:.2} below AA for {ink:?} on {surface:?}"
                );
            }
        }
    }

    #[test]
    fn dark_ink_passes_on_bright_fills() {
        // Primary and verdict buttons use DEEP ink on bright signal fills.
        for fill in [ACCENT, UPLOAD, OK, WARN, CRITICAL, HIGH, INFO, FILE] {
            let ratio = contrast(DEEP, fill);
            assert!(
                ratio >= 4.5,
                "button contrast {ratio:.2} below AA for DEEP on {fill:?}"
            );
        }
    }

    #[test]
    fn risk_levels_use_distinct_semantic_inks() {
        use np_core::model::RiskLevel::*;
        assert_eq!(risk_color(Ok), OK);
        assert_eq!(risk_color(Watch), INFO);
        assert_eq!(risk_color(Suspicious), WARN);
        assert_eq!(risk_color(Critical), CRITICAL);
    }
}
