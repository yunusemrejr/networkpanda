//! Instrument palette and typography for networkpanda.
//!
//! Three calibrated palettes derived from precision spectrum-analyzer materials:
//! - **Obsidian** (default): warm sumi-inkstone surfaces stepped by +0.04 OKLCH
//!   lightness, chalk-bone ink, etched bamboo-citrine (`accent`) for primary
//!   actions and selection, warm amber (`warn`) for caution, glacier cerulean
//!   (`download`) for inbound flux, and signal vermilion-coral (`upload`) for
//!   outbound flux. Every semantic role is separated by hue and luminance.
//! - **Alabaster** (daylight bench): anodized warm aluminum ground with deep
//!   bamboo-olive accent and high-contrast cobalt/vermilion/crimson semantics.
//! - **HighContrast**: deep obsidian ground with boosted borders and AAA ink.
//!
//! Type: Host Grotesk Bold for display titles and KPI numerals, Nunito Sans
//! (400 / 600 / 700 / 800) for proportional UI prose and hierarchy, and
//! JetBrains Mono (400 / 500) strictly for fixed-width data (addresses, rates,
//! timestamps, keycaps). Host Grotesk is first in the fallback chain so
//! directional arrows (`↓ ↑ → ↔`) and Turkish glyphs render natively.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals,
};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Obsidian,
    Alabaster,
    HighContrast,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Obsidian => "Obsidian",
            ThemeMode::Alabaster => "Alabaster",
            ThemeMode::HighContrast => "High contrast",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            ThemeMode::Obsidian => "obsidian",
            ThemeMode::Alabaster => "alabaster",
            ThemeMode::HighContrast => "high-contrast",
        }
    }
    pub fn next(self) -> Self {
        match self {
            ThemeMode::Obsidian => ThemeMode::Alabaster,
            ThemeMode::Alabaster => ThemeMode::HighContrast,
            ThemeMode::HighContrast => ThemeMode::Obsidian,
        }
    }
    pub fn from_name(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "alabaster" | "light" | "daylight" => ThemeMode::Alabaster,
            "high-contrast" | "high_contrast" | "hc" => ThemeMode::HighContrast,
            _ => ThemeMode::Obsidian,
        }
    }
    pub fn is_light(self) -> bool {
        matches!(self, ThemeMode::Alabaster)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: Color32,
    pub deep: Color32,
    pub panel: Color32,
    pub panel2: Color32,
    pub raised: Color32,
    pub border: Color32,
    pub grid: Color32,
    pub error_bg: Color32,
    pub notice_bg: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub on_accent: Color32,
    pub download: Color32,
    pub upload: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub critical: Color32,
    pub high: Color32,
    pub dns: Color32,
    pub info: Color32,
    pub file: Color32,
    pub light: bool,
}

/// Sumi-inkstone dark instrument palette (default).
pub const OBSIDIAN: Palette = Palette {
    bg: Color32::from_rgb(0x13, 0x10, 0x15),
    deep: Color32::from_rgb(0x0D, 0x0B, 0x0E),
    panel: Color32::from_rgb(0x1B, 0x17, 0x1E),
    panel2: Color32::from_rgb(0x24, 0x1F, 0x28),
    raised: Color32::from_rgb(0x2E, 0x27, 0x34),
    border: Color32::from_rgb(0x43, 0x3A, 0x4B),
    grid: Color32::from_rgb(0x2B, 0x25, 0x31),
    error_bg: Color32::from_rgb(0x2F, 0x14, 0x1D),
    notice_bg: Color32::from_rgb(0x2D, 0x22, 0x12),
    text: Color32::from_rgb(0xF3, 0xEF, 0xE9),
    dim: Color32::from_rgb(0xCE, 0xC5, 0xD1),
    faint: Color32::from_rgb(0xA9, 0x9D, 0xB0),
    accent: Color32::from_rgb(0xD8, 0xF2, 0x5A),       // etched bamboo-citrine (primary action & selection)
    accent_hover: Color32::from_rgb(0xE6, 0xFA, 0x8A),
    on_accent: Color32::from_rgb(0x13, 0x10, 0x15),
    download: Color32::from_rgb(0x67, 0xB8, 0xF7),     // glacier cerulean (download flux)
    upload: Color32::from_rgb(0xF5, 0x7B, 0x62),       // signal vermilion-coral (upload flux)
    ok: Color32::from_rgb(0x5F, 0xD3, 0x95),           // jade (healthy / resolved)
    warn: Color32::from_rgb(0xF5, 0xB7, 0x42),         // warm amber (suspicious / medium)
    critical: Color32::from_rgb(0xFA, 0x66, 0x82),     // signal crimson (critical)
    high: Color32::from_rgb(0xF6, 0x94, 0x54),         // tangerine (high)
    dns: Color32::from_rgb(0xB9, 0x9E, 0xFF),          // iris-lavender (DNS / ML)
    info: Color32::from_rgb(0x78, 0xC2, 0xFA),         // sky-cerulean (watch / web)
    file: Color32::from_rgb(0x5A, 0xD4, 0xC8),         // aqua-teal (file transfer / scan)
    light: false,
};

/// Kronberg-inspired anodized aluminum daylight palette.
pub const ALABASTER: Palette = Palette {
    bg: Color32::from_rgb(0xEC, 0xEA, 0xE4),
    deep: Color32::from_rgb(0xE2, 0xE0, 0xD9),
    panel: Color32::from_rgb(0xF6, 0xF5, 0xF0),
    panel2: Color32::from_rgb(0xE9, 0xE7, 0xE0),
    raised: Color32::from_rgb(0xDF, 0xDD, 0xD5),
    border: Color32::from_rgb(0xB5, 0xB2, 0xA8),
    grid: Color32::from_rgb(0xD7, 0xD5, 0xCC),
    error_bg: Color32::from_rgb(0xF8, 0xE4, 0xE6),
    notice_bg: Color32::from_rgb(0xF8, 0xEE, 0xD8),
    text: Color32::from_rgb(0x18, 0x16, 0x1A),
    dim: Color32::from_rgb(0x3F, 0x3B, 0x42),
    faint: Color32::from_rgb(0x55, 0x50, 0x5A),
    accent: Color32::from_rgb(0x2B, 0x5B, 0x0E),       // deep bamboo-olive (distinct from warn ochre & upload rust)
    accent_hover: Color32::from_rgb(0x21, 0x48, 0x0A),
    on_accent: Color32::from_rgb(0xF8, 0xF7, 0xF4),
    download: Color32::from_rgb(0x15, 0x57, 0x96),
    upload: Color32::from_rgb(0xA8, 0x32, 0x18),
    ok: Color32::from_rgb(0x1A, 0x68, 0x3E),
    warn: Color32::from_rgb(0x86, 0x52, 0x00),
    critical: Color32::from_rgb(0xB2, 0x1F, 0x3B),
    high: Color32::from_rgb(0xA6, 0x44, 0x0A),
    dns: Color32::from_rgb(0x5E, 0x38, 0xA6),
    info: Color32::from_rgb(0x1A, 0x5D, 0x9E),
    file: Color32::from_rgb(0x0F, 0x6A, 0x65),
    light: true,
};

/// High-contrast dark console palette for bright rooms or low-vision operators.
pub const HIGH_CONTRAST: Palette = Palette {
    bg: Color32::from_rgb(0x08, 0x07, 0x0A),
    deep: Color32::from_rgb(0x03, 0x03, 0x05),
    panel: Color32::from_rgb(0x11, 0x0F, 0x14),
    panel2: Color32::from_rgb(0x1A, 0x17, 0x20),
    raised: Color32::from_rgb(0x25, 0x21, 0x2D),
    border: Color32::from_rgb(0x6E, 0x64, 0x7A),
    grid: Color32::from_rgb(0x2E, 0x28, 0x36),
    error_bg: Color32::from_rgb(0x38, 0x10, 0x1C),
    notice_bg: Color32::from_rgb(0x36, 0x26, 0x0D),
    text: Color32::from_rgb(0xFD, 0xFB, 0xF7),
    dim: Color32::from_rgb(0xE2, 0xDC, 0xE6),
    faint: Color32::from_rgb(0xBD, 0xB3, 0xC6),
    accent: Color32::from_rgb(0xE4, 0xFF, 0x66),
    accent_hover: Color32::from_rgb(0xF0, 0xFF, 0x99),
    on_accent: Color32::from_rgb(0x08, 0x07, 0x0A),
    download: Color32::from_rgb(0x7A, 0xCC, 0xFF),
    upload: Color32::from_rgb(0xFF, 0x8C, 0x73),
    ok: Color32::from_rgb(0x6E, 0xED, 0xA8),
    warn: Color32::from_rgb(0xFF, 0xC9, 0x52),
    critical: Color32::from_rgb(0xFF, 0x7A, 0x93),
    high: Color32::from_rgb(0xFF, 0xA6, 0x66),
    dns: Color32::from_rgb(0xCC, 0xB3, 0xFF),
    info: Color32::from_rgb(0x8C, 0xD2, 0xFF),
    file: Color32::from_rgb(0x6E, 0xE8, 0xDC),
    light: false,
};

static ACTIVE_MODE: AtomicU8 = AtomicU8::new(0);

#[inline]
pub fn mode() -> ThemeMode {
    match ACTIVE_MODE.load(Ordering::Relaxed) {
        1 => ThemeMode::Alabaster,
        2 => ThemeMode::HighContrast,
        _ => ThemeMode::Obsidian,
    }
}

#[inline]
pub fn is_light() -> bool {
    mode().is_light()
}

pub fn set_mode(m: ThemeMode) {
    let code = match m {
        ThemeMode::Obsidian => 0,
        ThemeMode::Alabaster => 1,
        ThemeMode::HighContrast => 2,
    };
    ACTIVE_MODE.store(code, Ordering::Relaxed);
}

#[inline]
pub fn palette() -> &'static Palette {
    match mode() {
        ThemeMode::Obsidian => &OBSIDIAN,
        ThemeMode::Alabaster => &ALABASTER,
        ThemeMode::HighContrast => &HIGH_CONTRAST,
    }
}

#[inline] pub fn bg() -> Color32 { palette().bg }
#[inline] pub fn deep() -> Color32 { palette().deep }
#[inline] pub fn panel() -> Color32 { palette().panel }
#[inline] pub fn panel2() -> Color32 { palette().panel2 }
#[inline] pub fn raised() -> Color32 { palette().raised }
#[inline] pub fn border() -> Color32 { palette().border }
#[inline] pub fn grid() -> Color32 { palette().grid }
#[inline] pub fn error_bg() -> Color32 { palette().error_bg }
#[inline] pub fn notice_bg() -> Color32 { palette().notice_bg }
#[inline] pub fn text() -> Color32 { palette().text }
#[inline] pub fn dim() -> Color32 { palette().dim }
#[inline] pub fn faint() -> Color32 { palette().faint }
#[inline] pub fn accent() -> Color32 { palette().accent }
#[inline] pub fn accent_hover() -> Color32 { palette().accent_hover }
#[inline] pub fn on_accent() -> Color32 { palette().on_accent }
#[inline] pub fn download() -> Color32 { palette().download }
#[inline] pub fn upload() -> Color32 { palette().upload }
#[inline] pub fn ok() -> Color32 { palette().ok }
#[inline] pub fn warn() -> Color32 { palette().warn }
#[inline] pub fn critical() -> Color32 { palette().critical }
#[inline] pub fn high() -> Color32 { palette().high }
#[inline] pub fn dns() -> Color32 { palette().dns }
#[inline] pub fn info() -> Color32 { palette().info }
#[inline] pub fn file() -> Color32 { palette().file }
#[inline] pub fn voip() -> Color32 { palette().file }

/// Fully transparent version of a colour, keeping RGB intact (safe for painter blending).
#[inline]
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

/// Host Grotesk Bold — view titles and headline KPI figures.
pub fn display(size: f32) -> FontId {
    FontId::new(size, display_family())
}
/// Host Grotesk Regular — refined sub-display headings.
pub fn display_sb(size: f32) -> FontId {
    FontId::new(size, display_sb_family())
}
/// Nunito Sans 400 — prose and secondary values.
pub fn sans(size: f32) -> FontId {
    FontId::new(size, sans_family())
}
/// Nunito Sans 600 — controls and labels.
pub fn sans_md(size: f32) -> FontId {
    FontId::new(size, sans_md_family())
}
/// Nunito Sans 700 — section titles and active emphasis.
pub fn sans_sb(size: f32) -> FontId {
    FontId::new(size, sans_sb_family())
}
/// Nunito Sans 800 — high-priority labels and primary buttons.
pub fn sans_bd(size: f32) -> FontId {
    FontId::new(size, sans_bd_family())
}
/// JetBrains Mono Regular — fixed-width data: addresses, rates, timestamps.
pub fn data(size: f32) -> FontId {
    FontId::new(size, data_family())
}
/// JetBrains Mono Medium — emphasized fixed-width data.
pub fn data_md(size: f32) -> FontId {
    FontId::new(size, data_md_family())
}
/// JetBrains Mono Medium — headline fixed-width figures.
pub fn data_bd(size: f32) -> FontId {
    FontId::new(size, data_md_family())
}

pub fn risk_color(level: np_core::model::RiskLevel) -> Color32 {
    use np_core::model::RiskLevel::*;
    match level {
        Ok => ok(),
        Watch => info(),
        Suspicious => warn(),
        Critical => critical(),
    }
}

pub fn severity_color(sev: np_core::model::Severity) -> Color32 {
    use np_core::model::Severity::*;
    match sev {
        Info => info(),
        Low => file(),
        Medium => warn(),
        High => high(),
        Critical => critical(),
    }
}

/// Distinct colour per traffic class. Paired with a readable label everywhere.
pub fn class_color(label: &str) -> Color32 {
    let light = is_light();
    match label.to_ascii_lowercase().as_str() {
        "web" => info(),
        "http" => if light { Color32::from_rgb(0x28, 0x62, 0x99) } else { Color32::from_rgb(0x8D, 0xCE, 0xFF) },
        "dns" => dns(),
        "ssh" => ok(),
        "remote" => high(),
        "file-transfer" | "file_transfer" | "filetransfer" => file(),
        "streaming" => upload(),
        "voip" => voip(),
        "gaming" => if light { Color32::from_rgb(0x9E, 0x2A, 0x6B) } else { Color32::from_rgb(0xF2, 0x8B, 0xC2) },
        "chat" => if light { Color32::from_rgb(0x1E, 0x6B, 0x7A) } else { Color32::from_rgb(0x7E, 0xD2, 0xDF) },
        "p2p" => if light { Color32::from_rgb(0x6D, 0x45, 0xA8) } else { Color32::from_rgb(0xC9, 0xAC, 0xFF) },
        "scanning" => if light { Color32::from_rgb(0xAE, 0x45, 0x16) } else { Color32::from_rgb(0xFF, 0x9E, 0x6D) },
        "iot" => if light { Color32::from_rgb(0x82, 0x5B, 0x05) } else { Color32::from_rgb(0xEB, 0xCA, 0x62) },
        "email" => if light { Color32::from_rgb(0x8C, 0x4E, 0x1C) } else { Color32::from_rgb(0xE6, 0xB0, 0x7D) },
        _ => dim(),
    }
}

pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let hg_regular = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/HostGrotesk-Regular.ttf"
    ));
    let hg_bold = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/HostGrotesk-Bold.ttf"
    ));
    let nu_400 = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/nunito-400.ttf"
    ));
    let nu_600 = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/nunito-600.ttf"
    ));
    let nu_700 = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/nunito-700.ttf"
    ));
    let nu_800 = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/nunito-800.ttf"
    ));
    let jbm_regular = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/JetBrainsMono-Regular.ttf"
    ));
    let jbm_medium = FontData::from_static(include_bytes!(
        "../../../../assets/fonts/JetBrainsMono-Medium.ttf"
    ));

    fonts.font_data.insert("np_hg_reg".to_owned(), Arc::new(hg_regular));
    fonts.font_data.insert("np_hg_bd".to_owned(), Arc::new(hg_bold));
    fonts.font_data.insert("np_nu_400".to_owned(), Arc::new(nu_400));
    fonts.font_data.insert("np_nu_600".to_owned(), Arc::new(nu_600));
    fonts.font_data.insert("np_nu_700".to_owned(), Arc::new(nu_700));
    fonts.font_data.insert("np_nu_800".to_owned(), Arc::new(nu_800));
    fonts.font_data.insert("np_jbm_reg".to_owned(), Arc::new(jbm_regular));
    fonts.font_data.insert("np_jbm_md".to_owned(), Arc::new(jbm_medium));

    // Host Grotesk natively covers ↓ ↑ → ↔ and Turkish (ğ ş ı İ ö ü ç),
    // so placing it first in the fallback chain keeps every directional arrow
    // and non-ASCII hostname sharp without tofu boxes.
    let fallbacks: Vec<String> = [
        "np_hg_reg",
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

    fonts.families.insert(FontFamily::Proportional, chain("np_nu_400"));
    fonts.families.insert(FontFamily::Monospace, chain("np_jbm_reg"));
    fonts.families.insert(display_family(), chain("np_hg_bd"));
    fonts.families.insert(display_sb_family(), chain("np_hg_reg"));
    fonts.families.insert(sans_family(), chain("np_nu_400"));
    fonts.families.insert(sans_md_family(), chain("np_nu_600"));
    fonts.families.insert(sans_sb_family(), chain("np_nu_700"));
    fonts.families.insert(sans_bd_family(), chain("np_nu_800"));
    fonts.families.insert(data_family(), chain("np_jbm_reg"));
    fonts.families.insert(data_md_family(), chain("np_jbm_md"));

    ctx.set_fonts(fonts);
}

pub fn apply_style(ctx: &Context) {
    let p = palette();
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

    let mut v = if p.light { Visuals::light() } else { Visuals::dark() };
    v.dark_mode = !p.light;
    v.override_text_color = Some(p.text);
    v.panel_fill = p.bg;
    v.window_fill = p.panel;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(4);
    v.extreme_bg_color = p.deep;
    v.faint_bg_color = p.panel2;
    v.code.bg_color = p.deep;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.critical;
    v.selection.bg_fill = alpha(p.accent, 36);
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.text_edit_bg_color = Some(p.panel2);

    v.widgets.noninteractive.bg_fill = p.panel;
    v.widgets.noninteractive.weak_bg_fill = p.panel;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(3);

    v.widgets.inactive.bg_fill = p.panel2;
    v.widgets.inactive.weak_bg_fill = p.raised;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.corner_radius = CornerRadius::same(3);

    v.widgets.hovered.bg_fill = p.raised;
    v.widgets.hovered.weak_bg_fill = p.raised;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, alpha(p.accent, 175));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = CornerRadius::same(3);

    let active_bg = if p.light {
        Color32::from_rgb(0xD3, 0xD0, 0xC7)
    } else {
        Color32::from_rgb(0x38, 0x30, 0x3F)
    };
    v.widgets.active.bg_fill = active_bg;
    v.widgets.active.weak_bg_fill = active_bg;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.corner_radius = CornerRadius::same(3);

    v.widgets.open.bg_fill = p.raised;
    v.widgets.open.weak_bg_fill = p.raised;
    v.widgets.open.bg_stroke = Stroke::new(1.0, alpha(p.accent, 155));
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.corner_radius = CornerRadius::same(3);

    v.grid.stripe_fill = Some(alpha(p.raised, 140));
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
    fn body_ink_passes_aa_on_every_surface_in_all_themes() {
        for (name, p) in [
            ("obsidian", &OBSIDIAN),
            ("alabaster", &ALABASTER),
            ("high-contrast", &HIGH_CONTRAST),
        ] {
            for surface in [p.bg, p.deep, p.panel, p.panel2, p.raised] {
                for ink in [p.text, p.dim, p.faint] {
                    let ratio = contrast(ink, surface);
                    assert!(
                        ratio >= 4.5,
                        "{name}: contrast {ratio:.2} below AA for {ink:?} on {surface:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn signal_inks_pass_aa_and_separate_roles_in_all_themes() {
        for (name, p) in [
            ("obsidian", &OBSIDIAN),
            ("alabaster", &ALABASTER),
            ("high-contrast", &HIGH_CONTRAST),
        ] {
            assert_ne!(p.accent, p.warn, "{name}: accent must stay distinct from warn");
            assert_ne!(p.accent, p.download, "{name}: accent must stay distinct from download");
            assert_ne!(p.download, p.upload, "{name}: download must stay distinct from upload");
            for surface in [p.bg, p.deep, p.panel, p.panel2] {
                for ink in [
                    p.accent,
                    p.download,
                    p.upload,
                    p.ok,
                    p.warn,
                    p.critical,
                    p.high,
                    p.dns,
                    p.info,
                    p.file,
                ] {
                    let ratio = contrast(ink, surface);
                    assert!(
                        ratio >= 4.5,
                        "{name}: signal contrast {ratio:.2} below AA for {ink:?} on {surface:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn button_ink_passes_aa_on_accent_fills_in_all_themes() {
        for (name, p) in [
            ("obsidian", &OBSIDIAN),
            ("alabaster", &ALABASTER),
            ("high-contrast", &HIGH_CONTRAST),
        ] {
            let ratio = contrast(p.on_accent, p.accent);
            assert!(
                ratio >= 4.5,
                "{name}: button contrast {ratio:.2} below AA for on_accent on accent"
            );
        }
    }

    #[test]
    fn risk_levels_use_distinct_semantic_inks() {
        use np_core::model::RiskLevel::*;
        set_mode(ThemeMode::Obsidian);
        assert_eq!(risk_color(Ok), ok());
        assert_eq!(risk_color(Watch), info());
        assert_eq!(risk_color(Suspicious), warn());
        assert_eq!(risk_color(Critical), critical());
    }

    #[test]
    fn bundled_fonts_are_valid_sfnt_and_install_cleanly() {
        let ctx = Context::default();
        install(&ctx);
        // Force epaint to parse every bundled font family immediately.
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let p = ui.painter();
            for font in [
                display(16.0),
                display_sb(14.0),
                sans(12.0),
                sans_md(12.0),
                sans_sb(12.0),
                sans_bd(12.0),
                data(11.0),
                data_md(11.0),
            ] {
                let g = p.layout_no_wrap("192.168.140.1 ↓ ↑ → ↔ ğşİöüç".to_owned(), font, text());
                assert!(g.size().x > 0.0 && g.size().y > 0.0);
            }
        });
        out.textures_delta.clear();
    }
}
