//! Reusable painting widgets and formatting helpers.

use crate::gui::theme::{self, alpha};
use egui::{
    Align2, Color32, CornerRadius, FontId, Mesh, Painter, Pos2, Rect, Response, Sense, Shape,
    Stroke, StrokeKind, Ui, Vec2,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Human-readable byte size using 1024-based units.
pub fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB", "TB", "PB"];
    let mut value = b / KIB;
    let mut idx = 0usize;
    while value >= 1024.0 && idx + 1 < units.len() {
        value /= KIB;
        idx += 1;
    }
    let precision = if value < 10.0 {
        2
    } else if value < 100.0 {
        1
    } else {
        0
    };
    format!("{value:.precision$} {}", units[idx])
}

/// Format a rate in Mbps without the unit suffix. Non-finite/negative values clamp to 0.
pub fn mbps(v: f32) -> String {
    let v = if v.is_finite() && v > 0.0 { v } else { 0.0 };
    if v >= 100.0 {
        format!("{v:.0}")
    } else if v >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}

/// Compact relative age from a duration in seconds ("now", "2s", "4m", "2h", "3d").
pub fn age(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 1.0 {
        return "now".to_owned();
    }
    let s = seconds.floor() as u64;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86_400)
    }
}

/// Relative age from a timestamp to `now`.
pub fn age_from(ts: f64, now: f64) -> String {
    age((now - ts).max(0.0))
}

/// UTC clock HH:MM:SS from a unix timestamp.
pub fn utc_hms(unix: f64) -> String {
    if !unix.is_finite() {
        return "--:--:--".to_owned();
    }
    let total = unix.max(0.0) as u64;
    let day = total % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

/// UTC date/time HH:MM:SS DD Mon YYYY.
pub fn utc_datetime(unix: f64) -> String {
    if !unix.is_finite() || unix <= 0.0 {
        return "never".to_owned();
    }
    let total = unix as u64;
    let days = total / 86_400;
    let day = total % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS
        .get((m as usize).saturating_sub(1))
        .copied()
        .unwrap_or("?");
    format!(
        "{:02}:{:02}:{:02} {d:02} {mon} {y}",
        day / 3600,
        (day % 3600) / 60,
        day % 60
    )
}

/// Format millisecond latency cleanly (`1.8 ms`, `14 ms`, `—`).
pub fn format_ms(ms: Option<f32>) -> String {
    match ms {
        Some(v) if v.is_finite() && v >= 0.0 => {
            if v >= 100.0 {
                format!("{v:.0} ms")
            } else if v >= 10.0 {
                format!("{v:.1} ms")
            } else {
                format!("{v:.2} ms")
            }
        }
        _ => "—".to_owned(),
    }
}

/// Compact count: 932, 18.4k, 2.31M.
pub fn compact_count(n: u64) -> String {
    if n < 1_000 {
        format!("{n}")
    } else if n < 1_000_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else if n < 1_000_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    }
}

/// Shorten a string to at most `max_chars` characters, appending an ellipsis when clipped.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn text_width(painter: &Painter, text: &str, font: &FontId) -> f32 {
    painter
        .layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x
}

/// Fit a string to a pixel width, appending an ellipsis when clipped.
pub fn fit_text(painter: &Painter, text: &str, font: &FontId, max_width: f32) -> String {
    if max_width <= 2.0 || text.is_empty() {
        return String::new();
    }
    if text_width(painter, text, font) <= max_width {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let candidate: String = chars[..mid.min(chars.len())].iter().collect::<String>() + "…";
        if text_width(painter, &candidate, font) <= max_width {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if lo == 0 {
        "…".to_owned()
    } else {
        let mut out: String = chars[..lo].iter().collect();
        out.push('…');
        out
    }
}

// ---------------------------------------------------------------------------
// Basic painting primitives
// ---------------------------------------------------------------------------

/// Small sentence-case label above a value.
pub fn caption(painter: &Painter, pos: Pos2, text: &str, color: Color32) {
    painter.text(pos, Align2::LEFT_TOP, text, theme::sans_md(11.0), color);
}

/// Column label for tables.
pub fn table_header(painter: &Painter, pos: Pos2, text: &str, color: Color32) {
    painter.text(pos, Align2::LEFT_TOP, text, theme::sans_md(10.5), color);
}

/// Flat sheet with an even hairline frame.
pub fn panel_bg(painter: &Painter, rect: Rect, fill: Color32, border: Color32) {
    if rect.width() <= 1.0 || rect.height() <= 1.0 {
        return;
    }
    painter.rect_filled(rect, CornerRadius::ZERO, fill);
    painter.rect_stroke(
        rect,
        CornerRadius::ZERO,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
}

/// Draw a flat pane with a ruled header. Returns the content rect below the header.
pub fn panel_with_header(
    painter: &Painter,
    rect: Rect,
    title: &str,
    right_label: Option<&str>,
    accent: Color32,
) -> Rect {
    panel_bg(painter, rect, theme::panel(), theme::border());
    if rect.width() < 80.0 || rect.height() < 30.0 {
        return rect.shrink(4.0);
    }
    let x = rect.left() + 14.0;
    let y = rect.top() + 12.0;
    let _ = accent;
    painter.text(
        Pos2::new(x, y),
        Align2::LEFT_TOP,
        title,
        theme::sans_sb(13.0),
        theme::text(),
    );
    if let Some(right) = right_label {
        let f = theme::sans(10.5);
        let max_w = (rect.width() - 120.0).max(20.0);
        if max_w > 20.0 {
            let fitted = fit_text(painter, right, &f, max_w);
            let w = text_width(painter, &fitted, &f);
            painter.text(
                Pos2::new(rect.right() - 14.0 - w, y + 2.5),
                Align2::LEFT_TOP,
                fitted,
                f,
                theme::faint(),
            );
        }
    }
    painter.rect_filled(
        Rect::from_min_max(
            Pos2::new(rect.left(), rect.top() + 39.0),
            Pos2::new(rect.right(), rect.top() + 40.0),
        ),
        CornerRadius::ZERO,
        theme::alpha(theme::border(), 200),
    );
    Rect::from_min_max(
        Pos2::new(rect.left() + 14.0, rect.top() + 50.0),
        Pos2::new(rect.right() - 14.0, rect.bottom() - 12.0),
    )
}

/// Colored inline label. No pill container; returns its painted width.
pub fn paint_chip(
    painter: &Painter,
    pos: Pos2,
    text: &str,
    color: Color32,
    _strong: bool,
    max_width: Option<f32>,
) -> f32 {
    let font = theme::sans_md(10.5);
    let label = match max_width {
        Some(w) => fit_text(painter, text, &font, (w - 2.0).max(4.0)),
        None => text.to_owned(),
    };
    let w = text_width(painter, &label, &font) + 2.0;
    if !label.is_empty() {
        painter.text(pos, Align2::LEFT_TOP, label, font, color);
    }
    w
}

/// Width for a chip label.
pub fn chip_width(painter: &Painter, text: &str, _dot: bool) -> f32 {
    let font = theme::sans_md(10.5);
    text_width(painter, text, &font) + 2.0
}

/// Underlined filter tab. Returns click response.
pub fn chip_widget(
    ui: &mut Ui,
    label: &str,
    color: Color32,
    selected: bool,
    _dot: bool,
    tooltip: Option<&str>,
) -> Response {
    let font = theme::sans_md(11.0);
    let text_w = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), theme::text())
        .size()
        .x;
    let w = text_w + 18.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 26.0), Sense::click());
    let hovered = resp.hovered();
    let painter = ui.painter();
    if hovered && !selected {
        painter.rect_filled(rect, CornerRadius::ZERO, theme::alpha(theme::raised(), 150));
    }
    let txt_color = if selected || hovered {
        theme::text()
    } else {
        theme::dim()
    };
    let g = painter.layout_no_wrap(label.to_owned(), font, txt_color);
    painter.galley(
        Pos2::new(rect.left() + 9.0, rect.center().y - 1.0 - g.size().y * 0.5),
        g,
        txt_color,
    );
    if selected {
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left() + 4.0, rect.bottom() - 2.0),
                Vec2::new(rect.width() - 8.0, 2.0),
            ),
            CornerRadius::ZERO,
            color,
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if let Some(tip) = tooltip {
        resp.on_hover_text(tip)
    } else {
        resp
    }
}

// ---------------------------------------------------------------------------
// Sparkline & charts
// ---------------------------------------------------------------------------

fn sanitize(data: &[f32]) -> Vec<f32> {
    data.iter()
        .map(|v| if v.is_finite() { v.max(0.0) } else { 0.0 })
        .collect()
}

/// Tiny inline sparkline.
pub fn sparkline(painter: &Painter, rect: Rect, data: &[f32], color: Color32) {
    if rect.width() < 4.0 || rect.height() < 2.0 {
        return;
    }
    let vals = sanitize(data);
    if vals.len() < 2 {
        painter.line_segment(
            [
                Pos2::new(rect.left(), rect.bottom() - 1.0),
                Pos2::new(rect.right(), rect.bottom() - 1.0),
            ],
            Stroke::new(1.0, alpha(color, 70)),
        );
        return;
    }
    let max = vals.iter().fold(0.0f32, |a, b| a.max(*b)).max(0.05);
    let mut pts = Vec::with_capacity(vals.len());
    let n = vals.len() as f32;
    for (i, v) in vals.iter().enumerate() {
        let x = rect.left() + rect.width() * (i as f32 / (n - 1.0));
        let y = rect.bottom() - (v / max).clamp(0.0, 1.0) * (rect.height() - 1.0);
        pts.push(Pos2::new(
            x.min(rect.right()),
            y.clamp(rect.top(), rect.bottom()),
        ));
    }
    painter.add(Shape::line(pts, Stroke::new(1.2, color)));
}

pub struct BandwidthChart<'a> {
    pub down: &'a [Vec<f32>],
    pub up: &'a [Vec<f32>],
    pub seconds: f32,
    pub empty_msg: &'a str,
}

/// Area + line chart used for overview, device detail and traffic view.
pub fn bandwidth_chart(painter: &Painter, rect: Rect, data: &BandwidthChart<'_>) {
    if rect.width() < 40.0 || rect.height() < 30.0 {
        return;
    }
    let clean = |series: &[Vec<f32>]| -> Vec<Vec<f32>> {
        series
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.iter()
                    .map(|v| if v.is_finite() { v.max(0.0) } else { 0.0 })
                    .collect()
            })
            .collect()
    };
    let down = clean(data.down);
    let up = clean(data.up);

    let left_gutter = 48.0;
    let bottom_gutter = 17.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + left_gutter, rect.top() + 13.0),
        Pos2::new(rect.right() - 4.0, rect.bottom() - bottom_gutter),
    );
    if plot.width() <= 10.0 || plot.height() <= 10.0 {
        return;
    }

    // Backplate
    painter.rect_filled(plot, CornerRadius::ZERO, alpha(theme::deep(), 255));

    let raw_max = down
        .iter()
        .chain(up.iter())
        .flat_map(|s| s.iter().copied())
        .fold(0.0f32, f32::max);
    let empty = down.is_empty() && up.is_empty();

    // Y grid + labels
    let top_value = nice_ceiling(raw_max.max(0.5));
    let step = top_value / 4.0;
    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        let grid_color = if i == 0 {
            alpha(theme::faint(), 130)
        } else {
            alpha(theme::grid(), 255)
        };
        painter.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0, grid_color),
        );
        let val = step * i as f32;
        let label = if top_value < 1.0 {
            format!("{val:.2}")
        } else if top_value < 10.0 {
            format!("{val:.1}")
        } else {
            format!("{val:.0}")
        };
        painter.text(
            Pos2::new(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            label,
            theme::data(9.5),
            theme::faint(),
        );
    }
    // Y unit caption cleanly above top tick
    painter.text(
        Pos2::new(plot.left(), rect.top()),
        Align2::LEFT_TOP,
        "Mbps",
        theme::sans_md(9.0),
        theme::faint(),
    );
    // X axis labels
    let secs = data.seconds.max(1.0);
    let labels = 5;
    for i in 0..labels {
        let frac = i as f32 / (labels - 1) as f32;
        let x = plot.left() + frac * plot.width();
        let label = if i == labels - 1 {
            "now".to_owned()
        } else {
            format!("-{:.0}s", secs * (1.0 - frac))
        };
        let galley = painter.layout_no_wrap(label, theme::data(9.5), theme::faint());
        let w = galley.size().x;
        let tx = (x - w * if i == 0 {
            0.0
        } else if i == labels - 1 {
            1.0
        } else {
            0.5
        })
        .clamp(rect.left(), rect.right() - w);
        painter.galley(Pos2::new(tx, plot.bottom() + 4.0), galley, theme::faint());
    }
    // Plot border
    painter.line_segment(
        [
            Pos2::new(plot.left(), plot.top()),
            Pos2::new(plot.left(), plot.bottom()),
        ],
        Stroke::new(1.0, alpha(theme::border(), 170)),
    );
    painter.line_segment(
        [
            Pos2::new(plot.left(), plot.bottom()),
            Pos2::new(plot.right(), plot.bottom()),
        ],
        Stroke::new(1.0, alpha(theme::faint(), 140)),
    );

    if empty {
        let g = painter.layout_no_wrap(data.empty_msg.to_owned(), theme::sans(11.0), theme::faint());
        painter.galley(plot.center() - g.size() * 0.5, g, theme::faint());
        return;
    }

    let draw_series = |vals: &[f32], color: Color32, fill: bool, width: f32| {
        if vals.is_empty() {
            return;
        }
        let n = vals.len();
        let points: Vec<Pos2> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let x = if n <= 1 {
                    plot.right()
                } else {
                    plot.left() + plot.width() * (i as f32 / (n - 1) as f32)
                };
                let y = plot.bottom() - (v / top_value).clamp(0.0, 1.0) * plot.height();
                Pos2::new(
                    x.clamp(plot.left(), plot.right()),
                    y.clamp(plot.top(), plot.bottom()),
                )
            })
            .collect();
        if fill && points.len() >= 2 {
            let mut mesh = Mesh::default();
            for p in &points {
                mesh.colored_vertex(*p, alpha(color, 34));
                mesh.colored_vertex(Pos2::new(p.x, plot.bottom()), alpha(color, 4));
            }
            for i in 0..(points.len() - 1) {
                let a = (i * 2) as u32;
                let b = a + 1;
                let c = a + 2;
                let d = a + 3;
                mesh.add_triangle(a, b, c);
                mesh.add_triangle(b, d, c);
            }
            painter.add(Shape::mesh(mesh));
        }
        if points.len() >= 2 {
            painter.add(Shape::line(points.clone(), Stroke::new(width, color)));
        } else {
            let p = points[0];
            painter.circle_filled(p, 2.5, color);
        }
    };

    for (idx, series) in up.iter().enumerate() {
        draw_series(series, theme::upload(), idx == 0, 1.5);
    }
    for (idx, series) in down.iter().enumerate() {
        draw_series(series, theme::download(), idx == 0, 1.8);
    }

    // Last-point markers
    if let Some(last) = up.iter().rev().flat_map(|s| s.last()).next() {
        if last.is_finite() {
            let y = plot.bottom() - (*last / top_value).clamp(0.0, 1.0) * plot.height();
            painter.circle_filled(Pos2::new(plot.right(), y), 2.5, theme::upload());
        }
    }
    if let Some(last) = down.iter().rev().flat_map(|s| s.last()).next() {
        if last.is_finite() {
            let y = plot.bottom() - (*last / top_value).clamp(0.0, 1.0) * plot.height();
            painter.circle_filled(Pos2::new(plot.right(), y), 3.0, theme::download());
        }
    }
}

fn nice_ceiling(raw: f32) -> f32 {
    if !raw.is_finite() || raw <= 0.0 {
        return 1.0;
    }
    let target = raw / 4.0;
    let exp = target.log10().floor();
    let base = 10f32.powf(exp);
    let n = target / base;
    let candidates = [1.0f32, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0];
    let mult = candidates
        .iter()
        .copied()
        .find(|c| *c >= n - 1e-4)
        .unwrap_or(10.0);
    let step = base * mult;
    let divisions = (raw / step).ceil().max(1.0);
    step * divisions
}

/// Thin horizontal progress/usage bar with a track. `frac` in 0..=1.
pub fn usage_bar(painter: &Painter, rect: Rect, frac: f32, color: Color32) {
    if rect.width() < 2.0 || rect.height() < 1.0 {
        return;
    }
    let frac = if frac.is_finite() {
        frac.clamp(0.0, 1.0)
    } else {
        0.0
    };
    painter.rect_filled(rect, CornerRadius::same(1), alpha(theme::grid(), 255));
    if frac > 0.0 {
        let w = (rect.width() * frac).max(1.0);
        let fill = Rect::from_min_size(rect.min, Vec2::new(w, rect.height()));
        painter.rect_filled(fill, CornerRadius::same(1), color);
    }
}

/// Painted legend swatch + label. Returns advanced x.
pub fn legend_item(
    painter: &Painter,
    pos: Pos2,
    color: Color32,
    label: &str,
    font: FontId,
    text_color: Color32,
) -> f32 {
    painter.rect_filled(
        Rect::from_min_size(pos + Vec2::new(0.0, 2.0), Vec2::new(8.0, 8.0)),
        CornerRadius::same(1),
        color,
    );
    let g = painter.layout_no_wrap(label.to_owned(), font, text_color);
    let w = g.size().x;
    painter.galley(pos + Vec2::new(13.0, 0.0), g, text_color);
    13.0 + w
}

/// Convenience for callers that have a string and need its painted width.
pub fn measure(painter: &Painter, text: &str, font: &FontId) -> f32 {
    text_width(painter, text, font)
}

/// Wrap text into at most two lines, ellipsizing the second when it overflows.
pub fn wrap_two_lines(painter: &Painter, text: &str, font: &FontId, max_width: f32) -> Vec<String> {
    let mut lines = Vec::new();
    if max_width <= 2.0 || text.is_empty() {
        return lines;
    }
    if text_width(painter, text, font) <= max_width {
        return vec![text.to_owned()];
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut first = String::new();
    let mut idx = 0usize;
    while idx < words.len() {
        let trial = if first.is_empty() {
            words[idx].to_owned()
        } else {
            format!("{first} {}", words[idx])
        };
        if text_width(painter, &trial, font) > max_width && !first.is_empty() {
            break;
        }
        first = trial;
        idx += 1;
    }
    if idx >= words.len() {
        return vec![first];
    }
    let rest = words[idx..].join(" ");
    lines.push(first);
    lines.push(fit_text(painter, &rest, font, max_width));
    lines
}

/// Wrap text into at most `max_lines` lines, ellipsizing the last line when it overflows.
pub fn wrap_lines(
    painter: &Painter,
    text: &str,
    font: &FontId,
    max_width: f32,
    max_lines: usize,
) -> Vec<String> {
    if max_lines == 0 || max_width <= 2.0 || text.is_empty() {
        return Vec::new();
    }
    if max_lines == 1 {
        return vec![fit_text(painter, text, font, max_width)];
    }
    if text_width(painter, text, font) <= max_width {
        return vec![text.to_owned()];
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut idx = 0usize;
    while idx < words.len() {
        let trial = if cur.is_empty() {
            words[idx].to_owned()
        } else {
            format!("{cur} {}", words[idx])
        };
        if text_width(painter, &trial, font) > max_width && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
            if lines.len() >= max_lines - 1 {
                break;
            }
        } else {
            cur = trial;
            idx += 1;
        }
    }
    if idx < words.len() {
        let rest = words[idx..].join(" ");
        lines.push(fit_text(painter, &rest, font, max_width));
    } else if !cur.is_empty() {
        lines.push(cur);
    }
    lines.truncate(max_lines);
    lines
}

/// Draw text clipped to `rect` via the painter's clip rect, with caller-provided layout.
pub fn clipped_text(
    painter: &Painter,
    pos: Pos2,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> f32 {
    let fitted = fit_text(painter, text, &font, max_width);
    let w = measure(painter, &fitted, &font);
    if !fitted.is_empty() {
        painter.text(pos, Align2::LEFT_TOP, fitted, font, color);
    }
    w
}

/// Subtle etched clear-filters button (draw only when at least one filter is active).
pub fn clear_filters_button(ui: &mut Ui, painter: &Painter, rect: Rect, id_salt: &str) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id_salt), Sense::click());
    let hov = resp.hovered();
    painter.rect_filled(
        rect,
        CornerRadius::same(2),
        if hov { theme::alpha(theme::warn(), 30) } else { theme::panel() },
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0, if hov { theme::warn() } else { theme::border() }),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        "Clear filters",
        theme::sans_md(11.0),
        if hov { theme::warn() } else { theme::dim() },
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Flat architectural toggle tab (zero decorative pills or dots).
pub fn filter_tab(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    label: &str,
    active: bool,
    accent: Color32,
    id_salt: &str,
) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id_salt), Sense::click());
    let hov = resp.hovered();
    let fill = if active {
        theme::alpha(accent, if theme::is_light() { 26 } else { 24 })
    } else if hov {
        theme::raised()
    } else {
        theme::panel()
    };
    let stroke = if active || hov {
        theme::alpha(accent, 185)
    } else {
        theme::border()
    };
    painter.rect_filled(rect, CornerRadius::same(2), fill);
    painter.rect_stroke(rect, CornerRadius::same(2), Stroke::new(1.0, stroke), StrokeKind::Inside);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        fit_text(painter, label, &theme::sans_md(11.0), (rect.width() - 8.0).max(8.0)),
        if active { theme::sans_sb(11.0) } else { theme::sans_md(11.0) },
        if active {
            accent
        } else if hov {
            theme::text()
        } else {
            theme::dim()
        },
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Flat architectural preset/navigation tab with active bottom accent bar (zero pills/dots).
pub fn tab_item(
    ui: &mut Ui,
    label: &str,
    active: bool,
    accent: Color32,
    tooltip: Option<&str>,
) -> Response {
    let font = if active { theme::sans_sb(11.5) } else { theme::sans_md(11.5) };
    let tw = measure(ui.painter(), label, &font);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new((tw + 20.0).max(52.0), 26.0), Sense::click());
    let hov = resp.hovered();
    let painter = ui.painter();
    if active {
        painter.rect_filled(rect, CornerRadius::same(2), theme::alpha(accent, if theme::is_light() { 20 } else { 18 }));
        painter.line_segment(
            [Pos2::new(rect.left() + 1.0, rect.bottom() - 1.0), Pos2::new(rect.right() - 1.0, rect.bottom() - 1.0)],
            Stroke::new(2.0, accent),
        );
    } else if hov {
        painter.rect_filled(rect, CornerRadius::same(2), theme::raised());
    }
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font,
        if active {
            accent
        } else if hov {
            theme::text()
        } else {
            theme::dim()
        },
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if let Some(tip) = tooltip {
        resp.on_hover_text(tip)
    } else {
        resp
    }
}

/// Centered honest empty-state notice inside a card or view.
pub fn empty_state(painter: &Painter, rect: Rect, title: &str, detail: &str) {
    let cy = rect.center().y;
    painter.text(
        Pos2::new(rect.center().x, cy - 8.0),
        Align2::CENTER_CENTER,
        fit_text(painter, title, &theme::sans_sb(12.5), (rect.width() - 24.0).max(40.0)),
        theme::sans_sb(12.5),
        theme::dim(),
    );
    if !detail.is_empty() {
        painter.text(
            Pos2::new(rect.center().x, cy + 10.0),
            Align2::CENTER_CENTER,
            fit_text(painter, detail, &theme::sans(11.0), (rect.width() - 24.0).max(40.0)),
            theme::sans(11.0),
            theme::faint(),
        );
    }
}

/// `Arc<Galley>` helper re-exported for views building wrapped layouts.
pub fn layout_wrapped(
    painter: &Painter,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<egui::Galley> {
    painter.layout(text.to_owned(), font, color, max_width.max(10.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.00 KB");
        assert_eq!(human_bytes(1_536), "1.50 KB");
        assert_eq!(human_bytes(65_400_000), "62.4 MB");
        assert_eq!(human_bytes(1_970_000_000), "1.83 GB");
    }

    #[test]
    fn formats_mbps() {
        assert_eq!(mbps(0.0), "0.00");
        assert_eq!(mbps(-4.0), "0.00");
        assert_eq!(mbps(f32::NAN), "0.00");
        assert_eq!(mbps(0.123), "0.12");
        assert_eq!(mbps(6.242), "6.24");
        assert_eq!(mbps(22.4), "22.4");
        assert_eq!(mbps(240.0), "240");
    }

    #[test]
    fn formats_age() {
        assert_eq!(age(0.0), "now");
        assert_eq!(age(0.8), "now");
        assert_eq!(age(2.4), "2s");
        assert_eq!(age(59.9), "59s");
        assert_eq!(age(60.0), "1m");
        assert_eq!(age(3_700.0), "1h");
        assert_eq!(age(180_000.0), "2d");
        assert_eq!(age(f64::NAN), "now");
    }

    #[test]
    fn formats_counts_and_time() {
        assert_eq!(compact_count(932), "932");
        assert_eq!(compact_count(18_432), "18.4k");
        assert_eq!(compact_count(2_310_000), "2.31M");
        assert_eq!(utc_hms(3_661.0), "01:01:01");
        assert_eq!(truncate_chars("panda-workstation", 8), "panda-w…");
        assert_eq!(truncate_chars("short", 8), "short");
    }
}
