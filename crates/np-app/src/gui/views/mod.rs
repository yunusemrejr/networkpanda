//! Screen views for the NETWORKPANDA console.

pub mod devices;
pub mod network;
pub mod overview;
pub mod threats;
pub mod traffic;

use crate::gui::{theme, widgets as w};
use egui::{Color32, Pos2, Rect, Stroke, Ui};

/// Dark single-line search field with a magnifier glyph. Returns true on edit.
pub fn search_box(
    ui: &mut Ui,
    rect: Rect,
    text: &mut String,
    hint: &str,
    focus: &mut bool,
) -> bool {
    if rect.width() < 40.0 || rect.height() < 16.0 {
        return false;
    }
    let painter = ui.painter().with_clip_rect(rect);
    w::panel_bg(&painter, rect, theme::DEEP, theme::BORDER);
    let cx = rect.left() + 14.0;
    let cy = rect.center().y;
    painter.circle_stroke(
        Pos2::new(cx - 1.0, cy - 1.0),
        4.0,
        Stroke::new(1.3, theme::FAINT),
    );
    painter.line_segment(
        [Pos2::new(cx + 2.0, cy + 2.0), Pos2::new(cx + 5.5, cy + 5.5)],
        Stroke::new(1.3, theme::FAINT),
    );
    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + 25.0, rect.top() + 2.0),
        Pos2::new(rect.right() - 8.0, rect.bottom() - 2.0),
    );
    let mut changed = false;
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
        let resp = egui::TextEdit::singleline(text)
            .hint_text(
                egui::RichText::new(hint)
                    .color(theme::FAINT)
                    .font(theme::mono(11.0)),
            )
            .frame(egui::Frame::NONE)
            .desired_width(inner.width())
            .font(theme::mono(11.0))
            .text_color(theme::TEXT)
            .margin(egui::Margin::symmetric(0, 4))
            .show(ui);
        if *focus {
            resp.response.request_focus();
            *focus = false;
        }
        changed = resp.response.changed();
    });
    changed
}

/// Small painted status dot with optional soft halo.
pub fn status_dot(painter: &egui::Painter, center: Pos2, color: Color32, glow: bool) {
    if glow {
        painter.circle_filled(center, 6.0, theme::alpha(color, 34));
    }
    painter.circle_filled(center, 2.6, color);
}
