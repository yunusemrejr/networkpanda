//! Screen views for the networkpanda console.

pub mod dashboards;
pub mod devices;
pub mod network;
pub mod overview;
pub mod patterns;
pub mod threats;
pub mod timeline;
pub mod traffic;

use crate::gui::theme;
use egui::{Pos2, Rect, Stroke, Ui};

/// Flat underlined search field with a magnifier glyph. Returns true on edit.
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
    painter.rect_filled(rect, egui::CornerRadius::ZERO, theme::panel());
    painter.line_segment(
        [
            Pos2::new(rect.left(), rect.bottom() - 0.5),
            Pos2::new(rect.right(), rect.bottom() - 0.5),
        ],
        Stroke::new(1.0, theme::border()),
    );
    let cx = rect.left() + 9.0;
    let cy = rect.center().y;
    painter.circle_stroke(
        Pos2::new(cx - 1.0, cy - 1.0),
        4.0,
        Stroke::new(1.3, theme::faint()),
    );
    painter.line_segment(
        [Pos2::new(cx + 2.0, cy + 2.0), Pos2::new(cx + 5.5, cy + 5.5)],
        Stroke::new(1.3, theme::faint()),
    );
    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + 21.0, rect.top() + 2.0),
        Pos2::new(rect.right() - 8.0, rect.bottom() - 2.0),
    );
    let mut changed = false;
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
        let resp = egui::TextEdit::singleline(text)
            .hint_text(
                egui::RichText::new(hint)
                    .color(theme::dim())
                    .font(theme::sans(12.0)),
            )
            .frame(egui::Frame::NONE)
            .desired_width(inner.width())
            .font(theme::sans(12.0))
            .text_color(theme::text())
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
