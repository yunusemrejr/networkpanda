//! Interactive telemetry charts for the networkpanda console.
//!
//! Chart invariants:
//! - Explicit units, labeled time windows, zero-based magnitude axes, and readable scales.
//! - Distinct download (`theme::download()`) vs upload (`theme::upload()`) channels.
//! - Interactive hover crosshairs with real UTC timestamps and click-to-drill actions.

use crate::gui::{theme, widgets as w};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, Mesh, Painter, Pos2, Rect, Sense, Shape,
    Stroke, StrokeKind, Ui, Vec2,
};
use np_core::model::{
    ClassHistorySample, ClassTotal, EventItem, FrequencyBucket, LanMatrixEntry, NetworkPattern,
    TrafficSample,
};
use std::collections::HashMap;

/// Slice a chronological sample series to the trailing `window_secs` (0 = all).
pub fn slice_window<T, F>(samples: &[T], now: f64, window_secs: u16, ts: F) -> &[T]
where
    F: Fn(&T) -> f64,
{
    if window_secs == 0 || samples.len() <= 2 {
        return samples;
    }
    let cutoff = now - window_secs as f64;
    let first_ts = ts(&samples[0]);
    let last_ts = ts(&samples[samples.len() - 1]);
    if last_ts <= 0.0 || first_ts > last_ts {
        let keep = (window_secs as usize).clamp(2, samples.len());
        return &samples[samples.len() - keep..];
    }
    let idx = samples.partition_point(|s| ts(s) < cutoff);
    if idx >= samples.len().saturating_sub(2) {
        let keep = (window_secs as usize).clamp(2, samples.len());
        &samples[samples.len() - keep..]
    } else {
        &samples[idx..]
    }
}

/// Format a relative chart tick offset cleanly (`−45s`, `−2m`, `−2m30s`, `−10m`).
pub fn format_time_offset(secs: f32) -> String {
    let s = secs.max(0.0).round() as u64;
    if s == 0 {
        "now".to_owned()
    } else if s < 60 {
        format!("−{s}s")
    } else if s.is_multiple_of(60) {
        format!("−{}m", s / 60)
    } else {
        format!("−{}m{}s", s / 60, s % 60)
    }
}

/// Format an overall window duration (`1m`, `5m`, `10m`, `2m`).
pub fn format_window_span(secs: f32) -> String {
    let s = secs.max(1.0).round() as u64;
    if s < 60 {
        format!("{s}s")
    } else if s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{}m{}s", s / 60, s % 60)
    }
}

/// Rhythm color mapped consistently across charts and tables.
pub fn rhythm_color(rhythm: &str) -> Color32 {
    match rhythm {
        "streaming" => theme::upload(),
        "periodic" => theme::info(),
        "beacon" => theme::warn(),
        "bursty" => theme::accent(),
        "interactive" => theme::file(),
        "probe" => theme::critical(),
        _ => theme::faint(),
    }
}

pub(crate) fn nice_ceil(v: f32) -> f32 {
    let v = v.max(0.1);
    let mag = 10_f32.powf(v.log10().floor());
    let norm = v / mag;
    let step = if norm <= 1.0 {
        1.0
    } else if norm <= 1.5 {
        1.5
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 3.0 {
        3.0
    } else if norm <= 5.0 {
        5.0
    } else if norm <= 8.0 {
        8.0
    } else {
        10.0
    };
    step * mag
}

pub(crate) fn percentile(vals: &[f32], q: f32) -> f32 {
    let mut clean: Vec<f32> = vals
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if clean.is_empty() {
        return 0.0;
    }
    clean.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((clean.len() - 1) as f32 * q.clamp(0.0, 1.0)).round() as usize;
    clean[idx.min(clean.len() - 1)]
}

fn draw_dashed_hline(painter: &Painter, x0: f32, x1: f32, y: f32, stroke: Stroke, dash: f32, gap: f32) {
    let mut x = x0;
    let step = (dash + gap).max(2.0);
    while x < x1 {
        let end = (x + dash).min(x1);
        painter.line_segment([Pos2::new(x, y), Pos2::new(end, y)], stroke);
        x += step;
    }
}

/// Interactive dual-series throughput oscilloscope with P95 reference line,
/// incident event ticks, gradient area fills, and live hover crosshair.
#[allow(clippy::too_many_arguments)]
pub fn throughput_oscilloscope(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    history: &[TrafficSample],
    events: &[EventItem],
    now: f64,
    seconds: f32,
    id_salt: &str,
) {
    if rect.width() < 80.0 || rect.height() < 50.0 {
        return;
    }
    let axis_l = 46.0;
    let axis_t = 13.0;
    let axis_b = 18.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + axis_t),
        Pos2::new(rect.right() - 6.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 30.0 {
        return;
    }

    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(
        plot,
        CornerRadius::same(2),
        Stroke::new(1.0, theme::alpha(theme::border(), 140)),
        StrokeKind::Inside,
    );

    if history.len() < 2 {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Waiting for traffic samples…",
            theme::sans(11.0),
            theme::faint(),
        );
        return;
    }

    let n = history.len();
    let down: Vec<f32> = history.iter().map(|s| s.down_mbps.max(0.0)).collect();
    let up: Vec<f32> = history.iter().map(|s| s.up_mbps.max(0.0)).collect();
    let totals: Vec<f32> = down.iter().zip(&up).map(|(d, u)| d + u).collect();
    let peak = down
        .iter()
        .chain(&up)
        .copied()
        .fold(0.0_f32, f32::max)
        .max(0.4);
    let y_max = nice_ceil(peak * 1.15);
    let p95_down = percentile(&down, 0.95);

    // Horizontal grid + Y labels.
    for step in 0..=4 {
        let frac = step as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        let col = if step == 0 {
            theme::alpha(theme::border(), 190)
        } else {
            theme::grid()
        };
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, col));
        let val = y_max * frac;
        let lbl = if y_max < 2.0 {
            format!("{val:.2}")
        } else if y_max < 10.0 {
            format!("{val:.1}")
        } else {
            format!("{val:.0}")
        };
        painter.text(
            Pos2::new(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            lbl,
            theme::data(9.5),
            theme::faint(),
        );
    }
    painter.text(
        Pos2::new(plot.left(), rect.top()),
        Align2::LEFT_TOP,
        "Mbps",
        theme::sans_md(9.0),
        theme::faint(),
    );

    // Vertical subtle quarter guides + X labels.
    let x_labels = 5;
    for i in 0..x_labels {
        let frac = i as f32 / (x_labels - 1) as f32;
        let x = plot.left() + frac * plot.width();
        if i > 0 && i < x_labels - 1 {
            painter.line_segment(
                [Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())],
                Stroke::new(1.0, theme::alpha(theme::grid(), 140)),
            );
        }
        let lbl = if i == x_labels - 1 {
            "now".to_owned()
        } else {
            format_time_offset(seconds * (1.0 - frac))
        };
        let align = if i == 0 {
            Align2::LEFT_TOP
        } else if i == x_labels - 1 {
            Align2::RIGHT_TOP
        } else {
            Align2::CENTER_TOP
        };
        painter.text(Pos2::new(x, plot.bottom() + 4.0), align, lbl, theme::data(9.5), theme::faint());
    }

    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };

    // Dashed P95 download baseline for instant anomaly context.
    if p95_down > 0.2 && p95_down < y_max * 0.94 {
        let py = y_at(p95_down);
        draw_dashed_hline(
            painter,
            plot.left() + 2.0,
            plot.right() - 2.0,
            py,
            Stroke::new(1.0, theme::alpha(theme::download(), 105)),
            4.0,
            4.0,
        );
        painter.text(
            Pos2::new(plot.right() - 4.0, (py - 8.0).max(plot.top() + 8.0)),
            Align2::RIGHT_CENTER,
            format!("p95 {}", w::mbps(p95_down)),
            theme::data(8.5),
            theme::alpha(theme::download(), 175),
        );
    }

    // Draw smooth area + crisp line for Upload then Download.
    let draw_area_line = |vals: &[f32], col: Color32, fill_top: u8, stroke_w: f32| {
        let pts: Vec<Pos2> = vals
            .iter()
            .enumerate()
            .map(|(i, &v)| Pos2::new(x_at(i), y_at(v)))
            .collect();
        let mut mesh = Mesh::default();
        for pt in &pts {
            mesh.colored_vertex(*pt, theme::alpha(col, fill_top));
            mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), theme::alpha(col, 4));
        }
        for i in 0..(pts.len() - 1) {
            let a = (i * 2) as u32;
            mesh.add_triangle(a, a + 1, a + 2);
            mesh.add_triangle(a + 1, a + 3, a + 2);
        }
        painter.add(Shape::mesh(mesh));
        painter.add(Shape::line(pts, Stroke::new(stroke_w, col)));
    };
    draw_area_line(&up, theme::upload(), 38, 1.5);
    draw_area_line(&down, theme::download(), 42, 1.9);

    // Recent threat event tick marks along the bottom edge of the plot.
    let win_start = now - seconds as f64;
    for ev in events {
        if ev.finding_id.is_some() && ev.kind != "resolved" && ev.t >= win_start && ev.t <= now {
            let frac = ((ev.t - win_start) / seconds.max(1.0) as f64).clamp(0.0, 1.0) as f32;
            let ex = plot.left() + frac * plot.width();
            let col = theme::severity_color(ev.severity);
            painter.line_segment(
                [Pos2::new(ex, plot.bottom() - 9.0), Pos2::new(ex, plot.bottom())],
                Stroke::new(2.0, col),
            );
        }
    }

    // Interactive hover crosshair + readout.
    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        let s = &history[idx];
        painter.line_segment(
            [Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())],
            Stroke::new(1.0, theme::alpha(theme::text(), 110)),
        );
        painter.circle_filled(Pos2::new(hx, y_at(down[idx])), 3.5, theme::download());
        painter.circle_filled(Pos2::new(hx, y_at(up[idx])), 3.5, theme::upload());

        let ts = if s.t > 1_000_000.0 {
            w::utc_hms(s.t)
        } else {
            format_time_offset(seconds * (1.0 - frac))
        };
        let line1 = format!("{ts} · {} pkt/s", w::compact_count(s.pps.max(0.0).round() as u64));
        let line2 = format!(
            "↓ {}  ↑ {}  Σ {} Mbps",
            w::mbps(down[idx]),
            w::mbps(up[idx]),
            w::mbps(totals[idx])
        );
        let w1 = w::measure(painter, &line1, &theme::data(9.5));
        let w2 = w::measure(painter, &line2, &theme::data_md(10.0));
        let box_w = w1.max(w2) + 16.0;
        let box_h = 34.0;
        let bx = (hx + 10.0).min(plot.right() - box_w - 4.0).max(plot.left() + 4.0);
        let tr = Rect::from_min_size(Pos2::new(bx, plot.top() + 6.0), Vec2::new(box_w, box_h));
        painter.rect_filled(tr, CornerRadius::same(3), theme::alpha(theme::panel(), 242));
        painter.rect_stroke(tr, CornerRadius::same(3), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 10.0), Align2::LEFT_CENTER, line1, theme::data(9.5), theme::faint());
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 24.0), Align2::LEFT_CENTER, line2, theme::data_md(10.0), theme::text());
    }
}

/// Interactive packet-rate (pkt/s) chart for spotting SYN sweeps & small-packet floods.
pub fn packet_rate_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    history: &[TrafficSample],
    seconds: f32,
    id_salt: &str,
) {
    if rect.width() < 80.0 || rect.height() < 50.0 {
        return;
    }
    let axis_l = 46.0;
    let axis_b = 18.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + 6.0),
        Pos2::new(rect.right() - 6.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 30.0 {
        return;
    }
    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(
        plot,
        CornerRadius::same(2),
        Stroke::new(1.0, theme::alpha(theme::border(), 140)),
        StrokeKind::Inside,
    );
    if history.len() < 2 {
        painter.text(plot.center(), Align2::CENTER_CENTER, "Collecting packet rate samples…", theme::sans(11.0), theme::faint());
        return;
    }
    let n = history.len();
    let vals: Vec<f32> = history.iter().map(|s| s.pps.max(0.0)).collect();
    let peak = vals.iter().copied().fold(100.0_f32, f32::max);
    let avg = vals.iter().sum::<f32>() / n as f32;
    let y_max = nice_ceil(peak * 1.15);
    let col = theme::dns();

    for step in 0..=4 {
        let frac = step as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, theme::grid()));
        let lbl = w::compact_count((y_max * frac).round() as u64);
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, lbl, theme::data(9.5), theme::faint());
    }
    painter.text(Pos2::new(rect.left(), plot.top() - 2.0), Align2::LEFT_TOP, "pkt/s", theme::sans_md(9.5), theme::faint());
    painter.text(Pos2::new(plot.left(), plot.bottom() + 4.0), Align2::LEFT_TOP, format_time_offset(seconds), theme::data(9.5), theme::faint());
    painter.text(Pos2::new(plot.right(), plot.bottom() + 4.0), Align2::RIGHT_TOP, "now", theme::data(9.5), theme::faint());

    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };

    let ay = y_at(avg);
    draw_dashed_hline(painter, plot.left() + 2.0, plot.right() - 2.0, ay, Stroke::new(1.0, theme::alpha(col, 110)), 4.0, 4.0);
    painter.text(Pos2::new(plot.right() - 4.0, (ay - 8.0).max(plot.top() + 8.0)), Align2::RIGHT_CENTER, format!("avg {}", w::compact_count(avg.round() as u64)), theme::data(8.5), theme::alpha(col, 185));

    let pts: Vec<Pos2> = vals.iter().enumerate().map(|(i, &v)| Pos2::new(x_at(i), y_at(v))).collect();
    let mut mesh = Mesh::default();
    for pt in &pts {
        mesh.colored_vertex(*pt, theme::alpha(col, 48));
        mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), theme::alpha(col, 6));
    }
    for i in 0..(pts.len() - 1) {
        let a = (i * 2) as u32;
        mesh.add_triangle(a, a + 1, a + 2);
        mesh.add_triangle(a + 1, a + 3, a + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.add(Shape::line(pts, Stroke::new(1.8, col)));

    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 100)));
        painter.circle_filled(Pos2::new(hx, y_at(vals[idx])), 3.5, col);
        let tip = format!("{} · {} pkt/s", w::utc_hms(history[idx].t), w::compact_count(vals[idx].round() as u64));
        let tw = w::measure(painter, &tip, &theme::data(10.0)) + 14.0;
        let tx = (hx + 8.0).min(plot.right() - tw - 4.0).max(plot.left() + 4.0);
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 6.0), Vec2::new(tw, 20.0));
        painter.rect_filled(tr, CornerRadius::same(2), theme::alpha(theme::panel(), 240));
        painter.rect_stroke(tr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(tr.center(), Align2::CENTER_CENTER, tip, theme::data(10.0), theme::text());
    }
}

/// Horizontal proportional class-mix bar; clicking a segment returns its class label.
pub fn class_mix_strip(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    totals: &[ClassTotal],
) -> Option<String> {
    if rect.width() < 100.0 || rect.height() < 12.0 {
        return None;
    }
    let mut ranked: Vec<&ClassTotal> = totals.iter().filter(|c| c.rate_mbps > 0.0 || c.bytes > 0).collect();
    ranked.sort_by(|a, b| {
        b.rate_mbps
            .partial_cmp(&a.rate_mbps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.bytes.cmp(&a.bytes))
    });
    let total_rate: f32 = ranked.iter().map(|c| c.rate_mbps.max(0.0)).sum();
    let use_bytes = total_rate <= 0.01;
    let denom: f32 = if use_bytes {
        ranked.iter().map(|c| c.bytes as f32).sum::<f32>().max(1.0)
    } else {
        total_rate
    };
    if ranked.is_empty() {
        return None;
    }

    let bar_h = 7.0;
    let bar_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), bar_h));
    painter.rect_filled(bar_rect, CornerRadius::same(2), theme::grid());

    let mut clicked = None;
    let mut x = bar_rect.left();
    let mut lx = rect.left();
    let ly = bar_rect.bottom() + 9.0;
    let show_labels = rect.height() >= 20.0;

    for (idx, c) in ranked.iter().take(6).enumerate() {
        let val = if use_bytes { c.bytes as f32 } else { c.rate_mbps.max(0.0) };
        let share = (val / denom).clamp(0.0, 1.0);
        let seg_w = (bar_rect.width() * share).max(if share > 0.01 { 3.0 } else { 0.0 });
        if seg_w <= 0.5 || x >= bar_rect.right() {
            continue;
        }
        let w_clamped = seg_w.min(bar_rect.right() - x);
        let seg = Rect::from_min_size(Pos2::new(x, bar_rect.top()), Vec2::new(w_clamped, bar_h));
        let col = theme::class_color(&c.label);
        painter.rect_filled(seg, CornerRadius::ZERO, col);
        let resp = ui.interact(seg, ui.scope_id().with(("class_mix", idx, &c.label)), Sense::click());
        if resp.hovered() {
            painter.rect_stroke(seg, CornerRadius::ZERO, Stroke::new(1.0, theme::text()), StrokeKind::Inside);
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let tip = format!("{} · {} Mbps ({:.0}%)", c.label, w::mbps(c.rate_mbps), share * 100.0);
        let resp = resp.on_hover_text(tip);
        if resp.clicked() {
            clicked = Some(c.label.clone());
        }
        x += w_clamped + 1.0;

        if show_labels && idx < 5 {
            let lbl = format!("{} {:.0}%", c.label, share * 100.0);
            let lw = w::measure(painter, &lbl, &theme::sans_md(9.5));
            if lx + lw + 16.0 <= rect.right() {
                painter.rect_filled(Rect::from_min_size(Pos2::new(lx, ly - 3.5), Vec2::new(6.0, 6.0)), CornerRadius::same(1), col);
                painter.text(Pos2::new(lx + 9.0, ly), Align2::LEFT_CENTER, lbl, theme::sans_md(9.5), theme::dim());
                lx += lw + 20.0;
            }
        }
    }
    clicked
}

/// Calibrated 0–100 risk trajectory chart with Watch / Suspicious / Critical
/// threshold bands and interactive hover readout.
pub fn risk_trajectory_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    history: &[f32],
    risk_col: Color32,
    id_salt: &str,
) {
    if rect.width() < 80.0 || rect.height() < 42.0 {
        return;
    }
    let axis_l = 28.0;
    let axis_b = 14.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + 4.0),
        Pos2::new(rect.right() - 4.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 24.0 {
        return;
    }
    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(plot, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::border(), 130)), StrokeKind::Inside);

    // Reference threshold lines at 25 / 50 / 75 / 100.
    for (val, col) in [
        (25.0_f32, theme::info()),
        (50.0_f32, theme::warn()),
        (75.0_f32, theme::critical()),
    ] {
        let y = plot.bottom() - (val / 100.0) * plot.height();
        draw_dashed_hline(painter, plot.left(), plot.right(), y, Stroke::new(1.0, theme::alpha(col, 65)), 3.0, 4.0);
    }
    for val in [0.0_f32, 50.0, 100.0] {
        let y = plot.bottom() - (val / 100.0) * plot.height();
        painter.text(Pos2::new(plot.left() - 4.0, y), Align2::RIGHT_CENTER, format!("{val:.0}"), theme::data(8.5), theme::faint());
    }
    let span_lbl = format_risk_span(history.len());
    painter.text(Pos2::new(plot.left(), plot.bottom() + 2.0), Align2::LEFT_TOP, span_lbl, theme::data(8.5), theme::faint());
    painter.text(Pos2::new(plot.right(), plot.bottom() + 2.0), Align2::RIGHT_TOP, "now", theme::data(8.5), theme::faint());

    if history.len() < 2 {
        painter.text(plot.center(), Align2::CENTER_CENTER, "Collecting risk history…", theme::sans(10.0), theme::faint());
        return;
    }
    let n = history.len();
    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v.clamp(0.0, 100.0) / 100.0) * plot.height() };
    let pts: Vec<Pos2> = history.iter().enumerate().map(|(i, &v)| Pos2::new(x_at(i), y_at(v))).collect();

    let mut mesh = Mesh::default();
    for pt in &pts {
        mesh.colored_vertex(*pt, theme::alpha(risk_col, 42));
        mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), theme::alpha(risk_col, 5));
    }
    for i in 0..(pts.len() - 1) {
        let a = (i * 2) as u32;
        mesh.add_triangle(a, a + 1, a + 2);
        mesh.add_triangle(a + 1, a + 3, a + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.add(Shape::line(pts.clone(), Stroke::new(1.7, risk_col)));
    if let Some(&last) = pts.last() {
        painter.circle_filled(last, 2.8, risk_col);
    }

    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        let val = history[idx].clamp(0.0, 100.0);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 95)));
        painter.circle_filled(Pos2::new(hx, y_at(val)), 3.2, risk_col);
        let secs_ago = ((n - 1 - idx) * 5) as u32;
        let tip = if secs_ago == 0 {
            format!("now · risk {val:.0}/100")
        } else {
            format!("−{secs_ago}s · risk {val:.0}/100")
        };
        let tw = w::measure(painter, &tip, &theme::data(9.0)) + 12.0;
        let tx = (hx + 6.0).min(plot.right() - tw - 2.0).max(plot.left() + 2.0);
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 3.0), Vec2::new(tw, 17.0));
        painter.rect_filled(tr, CornerRadius::same(2), theme::alpha(theme::panel(), 240));
        painter.rect_stroke(tr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(tr.center(), Align2::CENTER_CENTER, tip, theme::data(9.0), theme::text());
    }
}

/// Download vs Upload proportional split bar with explicit percentage labels.
pub fn direction_split_bar(painter: &Painter, rect: Rect, bytes_down: u64, bytes_up: u64) {
    if rect.width() < 80.0 || rect.height() < 14.0 {
        return;
    }
    let total = (bytes_down + bytes_up).max(1) as f32;
    let down_frac = (bytes_down as f32 / total).clamp(0.0, 1.0);
    let up_frac = (bytes_up as f32 / total).clamp(0.0, 1.0);
    let bar = Rect::from_min_size(Pos2::new(rect.left(), rect.top() + 14.0), Vec2::new(rect.width(), 6.0));
    painter.text(
        Pos2::new(rect.left(), rect.top() + 5.0),
        Align2::LEFT_CENTER,
        format!("↓ {:.0}% ({})", down_frac * 100.0, w::human_bytes(bytes_down)),
        theme::data(9.5),
        theme::download(),
    );
    painter.text(
        Pos2::new(rect.right(), rect.top() + 5.0),
        Align2::RIGHT_CENTER,
        format!("↑ {:.0}% ({})", up_frac * 100.0, w::human_bytes(bytes_up)),
        theme::data(9.5),
        theme::upload(),
    );
    painter.rect_filled(bar, CornerRadius::same(2), theme::grid());
    let dw = (bar.width() * down_frac).round();
    if dw > 0.5 {
        painter.rect_filled(Rect::from_min_size(bar.min, Vec2::new(dw, bar.height())), CornerRadius::same(1), theme::download());
    }
    let uw = (bar.width() - dw - 1.0).max(0.0);
    if uw > 0.5 && bytes_up > 0 {
        painter.rect_filled(Rect::from_min_size(Pos2::new(bar.left() + dw + 1.0, bar.top()), Vec2::new(uw, bar.height())), CornerRadius::same(1), theme::upload());
    }
}

/// Compact chronological event-burst strip for Timeline.
pub fn timeline_density_strip(painter: &Painter, rect: Rect, events: &[EventItem], now: f64) {
    if rect.width() < 120.0 || rect.height() < 18.0 || events.is_empty() {
        return;
    }
    painter.rect_filled(rect, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(rect, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::border(), 140)), StrokeKind::Inside);
    let min_t = events.iter().map(|e| e.t).fold(now - 60.0, f64::min).min(now - 30.0);
    let span = (now - min_t).max(30.0);
    let buckets = 28usize;
    let mut threat_c = vec![0u32; buckets];
    let mut other_c = vec![0u32; buckets];
    for ev in events {
        let frac = ((ev.t - min_t) / span).clamp(0.0, 0.9999);
        let b = (frac * buckets as f64) as usize;
        if ev.finding_id.is_some() && ev.kind != "resolved" {
            threat_c[b] += 1;
        } else {
            other_c[b] += 1;
        }
    }
    let max_c = (0..buckets).map(|i| threat_c[i] + other_c[i]).max().unwrap_or(1).max(1) as f32;
    let show_span = rect.width() >= 240.0;
    let (pad_l, pad_r) = if show_span { (38.0, 30.0) } else { (6.0, 6.0) };
    if show_span {
        let start_lbl = format!("−{}", w::age(span));
        painter.text(
            Pos2::new(rect.left() + 6.0, rect.center().y),
            Align2::LEFT_CENTER,
            start_lbl,
            theme::data(8.5),
            theme::faint(),
        );
        painter.text(
            Pos2::new(rect.right() - 6.0, rect.center().y),
            Align2::RIGHT_CENTER,
            "now",
            theme::data(8.5),
            theme::faint(),
        );
    }
    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + pad_l, rect.top() + 3.0),
        Pos2::new(rect.right() - pad_r, rect.bottom() - 3.0),
    );
    let bw = (inner.width() / buckets as f32).max(2.0);
    for i in 0..buckets {
        let x = inner.left() + i as f32 * bw;
        let o_h = (other_c[i] as f32 / max_c) * inner.height();
        let t_h = (threat_c[i] as f32 / max_c) * inner.height();
        if o_h > 0.5 {
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x + 1.0, inner.bottom() - o_h), Vec2::new((bw - 2.0).max(1.5), o_h)),
                CornerRadius::same(1),
                theme::alpha(theme::info(), 170),
            );
        }
        if t_h > 0.5 {
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x + 1.0, inner.bottom() - o_h - t_h), Vec2::new((bw - 2.0).max(1.5), t_h)),
                CornerRadius::same(1),
                theme::critical(),
            );
        }
    }
}

/// Multi-class stacked area chart over `class_history` (top 5 classes + Other).
pub fn stacked_class_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    history: &[ClassHistorySample],
    totals: &[ClassTotal],
) {
    let mut ranked: Vec<&ClassTotal> = totals.iter().filter(|c| c.bytes > 0 || c.rate_mbps > 0.0).collect();
    ranked.sort_by(|a, b| {
        b.rate_mbps
            .partial_cmp(&a.rate_mbps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.bytes.cmp(&a.bytes))
    });
    let series: Vec<String> = ranked.iter().take(5).map(|c| c.label.clone()).collect();
    let legend_h = 18.0;
    let axis_l = 46.0;
    let axis_b = 18.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + legend_h + 6.0),
        Pos2::new(rect.right() - 6.0, rect.bottom() - axis_b),
    );
    if plot.width() < 60.0 || plot.height() < 40.0 {
        return;
    }

    // Legend row at top.
    let mut lx = rect.left();
    let ly = rect.top() + 8.0;
    for name in &series {
        let col = theme::class_color(name);
        let text_w = painter.layout_no_wrap(name.clone(), theme::sans_md(10.0), theme::dim()).size().x;
        if lx + 14.0 + text_w > rect.right() {
            break;
        }
        painter.rect_filled(Rect::from_min_size(Pos2::new(lx, ly - 3.5), Vec2::new(8.0, 7.0)), CornerRadius::same(1), col);
        painter.text(Pos2::new(lx + 11.0, ly), Align2::LEFT_CENTER, name, theme::sans_md(10.0), theme::dim());
        lx += 11.0 + text_w + 12.0;
    }
    if lx + 42.0 <= rect.right() {
        painter.rect_filled(Rect::from_min_size(Pos2::new(lx, ly - 3.5), Vec2::new(8.0, 7.0)), CornerRadius::same(1), theme::alpha(theme::faint(), 150));
        painter.text(Pos2::new(lx + 11.0, ly), Align2::LEFT_CENTER, "other", theme::sans_md(10.0), theme::faint());
    }

    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(plot, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::border(), 140)), StrokeKind::Inside);

    if history.len() < 2 || series.is_empty() {
        painter.text(plot.center(), Align2::CENTER_CENTER, "Collecting class trend samples…", theme::sans(11.5), theme::faint());
        return;
    }

    let n = history.len();
    let layers = series.len() + 1;
    let mut stacks: Vec<Vec<f32>> = vec![vec![0.0; n]; layers];
    let mut peak = 0.05_f32;
    for (i, sample) in history.iter().enumerate() {
        let mut other = 0.0_f32;
        let mut acc = 0.0_f32;
        for (label, val) in &sample.classes {
            let v = val.max(0.0);
            if let Some(pos) = series.iter().position(|s| s == label) {
                stacks[pos][i] += v;
            } else {
                other += v;
            }
        }
        stacks[layers - 1][i] = other;
        for layer in &mut stacks {
            acc += layer[i];
            layer[i] = acc;
        }
        peak = peak.max(acc);
    }
    let y_max = nice_ceil(peak * 1.12);

    for step in 0..=3 {
        let f = step as f32 / 3.0;
        let y = plot.bottom() - f * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, theme::grid()));
        let val = y_max * f;
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, w::mbps(val), theme::data(9.5), theme::faint());
    }
    painter.text(Pos2::new(rect.left(), plot.top() - 2.0), Align2::LEFT_TOP, "Mbps", theme::sans_md(9.5), theme::faint());

    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };
    for l in (0..layers).rev() {
        let col = if l < series.len() { theme::class_color(&series[l]) } else { theme::faint() };
        let fill = theme::alpha(col, if l < series.len() { 84 } else { 42 });
        let mut top_pts = Vec::with_capacity(n);
        let mut mesh = egui::Mesh::default();
        for (i, &val_top) in stacks[l].iter().enumerate() {
            let x = x_at(i);
            let y_top = y_at(val_top);
            let y_bot = if l == 0 { plot.bottom() } else { y_at(stacks[l - 1][i]) };
            top_pts.push(Pos2::new(x, y_top));
            let base = mesh.vertices.len() as u32;
            mesh.colored_vertex(Pos2::new(x, y_top), fill);
            mesh.colored_vertex(Pos2::new(x, y_bot), fill);
            if i > 0 {
                mesh.add_triangle(base - 2, base, base - 1);
                mesh.add_triangle(base - 1, base, base + 1);
            }
        }
        painter.add(Shape::mesh(mesh));
        painter.add(Shape::line(top_pts, Stroke::new(1.3, theme::alpha(col, 220))));
    }

    let span_s = (history.last().unwrap().t - history.first().unwrap().t).max(0.0).round() as u64;
    painter.text(Pos2::new(plot.left(), plot.bottom() + 4.0), Align2::LEFT_TOP, format!("−{span_s}s"), theme::data(9.0), theme::faint());
    painter.text(Pos2::new(plot.right(), plot.bottom() + 4.0), Align2::RIGHT_TOP, "now", theme::data(9.0), theme::faint());

    let resp = ui.interact(plot, ui.scope_id().with("stacked_class_chart"), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 100)));
        let s = &history[idx];
        let total: f32 = s.classes.iter().map(|(_, v)| v.max(0.0)).sum();
        let mut top_s: Vec<(&str, f32)> = s.classes.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        top_s.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let line1 = format!("{} · Σ {} Mbps", w::utc_hms(s.t), w::mbps(total));
        let line2 = top_s
            .iter()
            .take(3)
            .map(|(k, v)| format!("{k} {}", w::mbps(*v)))
            .collect::<Vec<_>>()
            .join(" · ");
        let tip_w = w::measure(painter, &line1, &theme::data_md(9.5))
            .max(w::measure(painter, &line2, &theme::data(9.0)))
            + 16.0;
        let tx = (hx + 8.0).min(plot.right() - tip_w - 4.0).max(plot.left() + 4.0);
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 5.0), Vec2::new(tip_w, 33.0));
        painter.rect_filled(tr, CornerRadius::same(3), theme::alpha(theme::panel(), 242));
        painter.rect_stroke(tr, CornerRadius::same(3), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 10.0), Align2::LEFT_CENTER, line1, theme::data_md(9.5), theme::text());
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 23.0), Align2::LEFT_CENTER, line2, theme::data(9.0), theme::dim());
    }
}

/// Annotated rate-trend chart for a selected autonomous pattern.
pub fn pattern_trend_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    trend: &[f32],
    col: Color32,
    id_salt: &str,
) {
    if rect.width() < 100.0 || rect.height() < 46.0 {
        return;
    }
    let axis_l = 42.0;
    let axis_t = 13.0;
    let axis_b = 14.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + axis_t),
        Pos2::new(rect.right() - 4.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 22.0 {
        return;
    }
    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(plot, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::border(), 130)), StrokeKind::Inside);
    if trend.len() < 2 {
        painter.text(plot.center(), Align2::CENTER_CENTER, "Collecting pattern cadence samples…", theme::sans(10.0), theme::faint());
        return;
    }
    let n = trend.len();
    let vals: Vec<f32> = trend.iter().map(|v| if v.is_finite() { v.max(0.0) } else { 0.0 }).collect();
    let peak = vals.iter().copied().fold(0.1_f32, f32::max);
    let avg = vals.iter().sum::<f32>() / n as f32;
    let y_max = nice_ceil(peak * 1.18);

    painter.text(Pos2::new(plot.left(), rect.top()), Align2::LEFT_TOP, "Rate (Mbps)", theme::sans_md(8.5), theme::faint());
    painter.text(
        Pos2::new(plot.right(), rect.top()),
        Align2::RIGHT_TOP,
        format!("avg {} · peak {}", w::mbps(avg), w::mbps(peak)),
        theme::data(8.5),
        theme::alpha(col, 215),
    );
    for step in 0..=2 {
        let f = step as f32 / 2.0;
        let y = plot.bottom() - f * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, theme::grid()));
        painter.text(Pos2::new(plot.left() - 5.0, y), Align2::RIGHT_CENTER, w::mbps(y_max * f), theme::data(8.5), theme::faint());
    }
    painter.text(Pos2::new(plot.left(), plot.bottom() + 2.0), Align2::LEFT_TOP, "earlier", theme::data(8.5), theme::faint());
    painter.text(Pos2::new(plot.right(), plot.bottom() + 2.0), Align2::RIGHT_TOP, "now", theme::data(8.5), theme::faint());

    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };

    let ay = y_at(avg);
    draw_dashed_hline(painter, plot.left() + 2.0, plot.right() - 2.0, ay, Stroke::new(1.0, theme::alpha(col, 110)), 3.0, 3.0);

    let pts: Vec<Pos2> = vals.iter().enumerate().map(|(i, &v)| Pos2::new(x_at(i), y_at(v))).collect();
    let mut mesh = Mesh::default();
    for pt in &pts {
        mesh.colored_vertex(*pt, theme::alpha(col, 48));
        mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), theme::alpha(col, 6));
    }
    for i in 0..(pts.len() - 1) {
        let a = (i * 2) as u32;
        mesh.add_triangle(a, a + 1, a + 2);
        mesh.add_triangle(a + 1, a + 3, a + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.add(Shape::line(pts.clone(), Stroke::new(1.6, col)));
    if let Some(&last) = pts.last() {
        painter.circle_filled(last, 2.8, col);
    }

    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 95)));
        painter.circle_filled(Pos2::new(hx, y_at(vals[idx])), 3.2, col);
        let tip = format!("{} Mbps", w::mbps(vals[idx]));
        let tw = w::measure(painter, &tip, &theme::data(9.0)) + 10.0;
        let tx = (hx + 6.0).min(plot.right() - tw - 2.0).max(plot.left() + 2.0);
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 3.0), Vec2::new(tw, 17.0));
        painter.rect_filled(tr, CornerRadius::same(2), theme::alpha(theme::panel(), 240));
        painter.rect_stroke(tr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(tr.center(), Align2::CENTER_CENTER, tip, theme::data(9.0), theme::text());
    }
}

/// Horizontal distribution bars of flow traffic rhythms/frequencies.
/// Clicking a rhythm row returns its label so Patterns can filter interactively.
pub fn frequency_distribution_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    buckets: &[FrequencyBucket],
    active_rhythm: Option<&str>,
) -> Option<String> {
    if rect.width() < 80.0 || rect.height() < 36.0 {
        return None;
    }
    if buckets.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No rhythm samples yet", theme::sans(11.0), theme::faint());
        return None;
    }
    let max_flows = buckets.iter().map(|b| b.flows).max().unwrap_or(1).max(1) as f32;
    let n = buckets.len().max(1) as f32;
    let row_h = (rect.height() / n).min(30.0);
    let bar_h = (row_h * 0.44).clamp(4.0, 10.0);
    let font_sz = if row_h < 16.0 { 9.0 } else { 11.0 };
    let val_sz = if row_h < 16.0 { 8.5 } else { 10.0 };
    let label_w = 78.0;
    let value_w = 78.0;
    let bar_x = rect.left() + label_w;
    let bar_max_w = (rect.width() - label_w - value_w - 8.0).max(20.0);
    let mut clicked = None;
    for (i, b) in buckets.iter().enumerate() {
        let y = rect.top() + i as f32 * row_h;
        let row_rect = Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), row_h));
        let resp = ui.interact(row_rect, ui.scope_id().with(("freq_row", &b.label)), Sense::click());
        let selected = active_rhythm == Some(b.label.as_str());
        if selected {
            painter.rect_filled(row_rect, CornerRadius::same(2), theme::alpha(theme::accent(), 20));
        } else if resp.hovered() {
            painter.rect_filled(row_rect, CornerRadius::same(2), theme::alpha(theme::raised(), 130));
        }
        let cy = y + row_h * 0.5;
        let col = rhythm_color(&b.label);
        painter.text(
            Pos2::new(rect.left() + 3.0, cy),
            Align2::LEFT_CENTER,
            &b.label,
            if selected { theme::sans_sb(font_sz) } else { theme::sans_md(font_sz) },
            if selected { theme::text() } else { theme::dim() },
        );
        let track = Rect::from_min_size(Pos2::new(bar_x, cy - bar_h * 0.5), Vec2::new(bar_max_w, bar_h));
        painter.rect_filled(track, CornerRadius::same(2), theme::panel2());
        let frac = (b.flows as f32 / max_flows).clamp(0.0, 1.0);
        if b.flows > 0 {
            let fill_w = (bar_max_w * frac).max(3.0);
            painter.rect_filled(Rect::from_min_size(track.min, Vec2::new(fill_w, bar_h)), CornerRadius::same(2), theme::alpha(col, 225));
        }
        let pct = (b.share * 100.0).round() as u32;
        let meta = format!("{} · {}%", b.flows, pct);
        painter.text(Pos2::new(rect.right() - 2.0, cy), Align2::RIGHT_CENTER, meta, theme::data(val_sz), if b.flows > 0 { theme::text() } else { theme::faint() });
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let tip = format!("{} · {} flows · {} ({pct}%)\nClick to filter patterns", b.label, b.flows, w::human_bytes(b.bytes));
        if resp.on_hover_text(tip).clicked() {
            clicked = Some(b.label.clone());
        }
    }
    clicked
}

fn format_risk_span(sample_count: usize) -> String {
    let secs = sample_count.saturating_sub(1) * 5;
    if secs == 0 {
        "now".to_owned()
    } else if secs < 60 {
        format!("−{secs}s")
    } else if secs.is_multiple_of(60) {
        format!("−{}m", secs / 60)
    } else {
        format!("−{}m{}s", secs / 60, secs % 60)
    }
}

fn short_service_label(owner: &str) -> String {
    match owner {
        "Unverified external" => "Unverified".to_owned(),
        "Camera Cloud" => "Cam Cloud".to_owned(),
        "Local Network" => "Local".to_owned(),
        other => other.to_owned(),
    }
}

/// Interactive device x service-owner activity matrix in Mbps.
/// Clicking a populated cell returns its pattern id.
pub fn device_service_heatmap(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    patterns: &[NetworkPattern],
    selected_pattern: Option<&str>,
) -> Option<String> {
    if rect.width() < 120.0 || rect.height() < 36.0 {
        return None;
    }
    if patterns.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No service patterns attributed yet", theme::sans(11.0), theme::faint());
        return None;
    }
    let header_h = 20.0;
    let max_devs = ((rect.height() - header_h) / 18.0).floor().clamp(2.0, 6.0) as usize;
    let mut devs: Vec<String> = Vec::new();
    let mut cell_info: HashMap<(String, String), (f32, String, u64, String)> = HashMap::new();
    for p in patterns {
        if !devs.contains(&p.device_name) && devs.len() < max_devs {
            devs.push(p.device_name.clone());
        }
        if devs.contains(&p.device_name) {
            let k = (p.device_name.clone(), p.service_owner.clone());
            let e = cell_info.entry(k).or_insert_with(|| (0.0, p.id.clone(), 0, p.rhythm.clone()));
            e.0 += p.rate_mbps.max(0.0);
            e.2 += p.bytes;
        }
    }
    let label_w = 104.0_f32.min(rect.width() * 0.32);
    let max_svcs = ((rect.width() - label_w) / 56.0).floor().clamp(2.0, 6.0) as usize;
    let mut svcs: Vec<String> = Vec::new();
    for p in patterns {
        if devs.contains(&p.device_name) && !svcs.contains(&p.service_owner) && svcs.len() < max_svcs {
            svcs.push(p.service_owner.clone());
        }
    }
    devs.retain(|d| svcs.iter().any(|s| cell_info.contains_key(&(d.clone(), s.clone()))));
    if devs.is_empty() || svcs.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No service patterns attributed yet", theme::sans(11.0), theme::faint());
        return None;
    }
    let cols = svcs.len().max(1);
    let rows = devs.len().max(1);
    let cell_w = ((rect.width() - label_w) / cols as f32).max(28.0);
    let cell_h = ((rect.height() - header_h) / rows as f32).clamp(15.0, 24.0);
    let max_val = cell_info.values().map(|v| v.0).fold(0.1_f32, f32::max);

    for (c, svc) in svcs.iter().enumerate() {
        let x = rect.left() + label_w + c as f32 * cell_w;
        let short = short_service_label(svc);
        let lbl = w::fit_text(painter, &short, &theme::sans_md(9.5), cell_w - 4.0);
        painter.text(Pos2::new(x + cell_w * 0.5, rect.top() + 9.0), Align2::CENTER_CENTER, lbl, theme::sans_md(9.5), theme::faint());
    }
    let mut clicked = None;
    for (r, dev) in devs.iter().enumerate() {
        let y = rect.top() + header_h + r as f32 * cell_h;
        let lbl = w::fit_text(painter, dev, &theme::sans(10.0), label_w - 8.0);
        painter.text(Pos2::new(rect.left(), y + cell_h * 0.5), Align2::LEFT_CENTER, lbl, theme::sans(10.0), theme::dim());
        for (c, svc) in svcs.iter().enumerate() {
            let x = rect.left() + label_w + c as f32 * cell_w;
            let cell = Rect::from_min_size(Pos2::new(x + 1.5, y + 1.5), Vec2::new((cell_w - 3.0).max(4.0), (cell_h - 3.0).max(4.0)));
            let k = (dev.clone(), svc.clone());
            if let Some((rate, pid, bytes, rhythm)) = cell_info.get(&k) {
                let intensity = (rate.max(0.05) / max_val).sqrt().clamp(0.24, 1.0);
                let base = if intensity > 0.72 {
                    theme::upload()
                } else if intensity > 0.45 {
                    theme::warn()
                } else {
                    theme::download()
                };
                let is_sel = selected_pattern == Some(pid.as_str());
                let resp = ui.interact(cell, ui.scope_id().with(("hm_cell", r, c)), Sense::click());
                let fill_alpha = if theme::is_light() {
                    (35.0 + intensity * 75.0) as u8
                } else {
                    (42.0 + intensity * 135.0) as u8
                };
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(base, fill_alpha));
                painter.rect_stroke(
                    cell,
                    CornerRadius::same(2),
                    Stroke::new(if is_sel || resp.hovered() { 1.5 } else { 1.0 }, if is_sel { theme::accent() } else { theme::alpha(base, 170) }),
                    StrokeKind::Inside,
                );
                let cell_lbl = if *rate >= 0.05 {
                    format!("{rate:.1}")
                } else {
                    "<0.1".to_owned()
                };
                painter.text(cell.center(), Align2::CENTER_CENTER, cell_lbl, theme::data(9.0), theme::text());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                let tip = format!("{dev} → {svc}\n{:.2} Mbps · {} · {rhythm}", rate, w::human_bytes(*bytes));
                if resp.on_hover_text(tip).clicked() {
                    clicked = Some(pid.clone());
                }
            } else {
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(theme::panel2(), 180));
            }
        }
    }
    clicked
}

/// Input series for `multi_series_chart`.
pub struct SeriesInput<'a> {
    pub label: &'a str,
    pub color: Color32,
    pub values: &'a [f32],
    pub fill_alpha: u8,
    pub stroke_width: f32,
}

/// Generic 1-to-3 series interactive time-series chart with Y units, optional dashed
/// reference line, and hover crosshair showing real UTC timestamp + series values.
#[allow(clippy::too_many_arguments)]
pub fn multi_series_chart(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    timestamps: &[f64],
    series: &[SeriesInput<'_>],
    unit: &str,
    seconds: f32,
    ref_line: Option<(f32, &str, Color32)>,
    id_salt: &str,
) {
    if rect.width() < 80.0 || rect.height() < 50.0 {
        return;
    }
    let axis_l = 44.0;
    let axis_t = 14.0;
    let axis_b = 18.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + axis_t),
        Pos2::new(rect.right() - 6.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 28.0 {
        return;
    }
    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(
        plot,
        CornerRadius::same(2),
        Stroke::new(1.0, theme::alpha(theme::border(), 140)),
        StrokeKind::Inside,
    );
    let n = timestamps.len();
    if n < 2 || series.is_empty() || series.iter().all(|s| s.values.len() < 2) {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Waiting for samples…",
            theme::sans(11.0),
            theme::faint(),
        );
        return;
    }
    let mut peak = 0.0_f32;
    for s in series {
        for &v in s.values.iter().take(n) {
            if v.is_finite() && v > peak {
                peak = v;
            }
        }
    }
    if let Some((rv, _, _)) = ref_line {
        if rv.is_finite() && rv > peak {
            peak = rv;
        }
    }
    let y_max = nice_ceil((peak * 1.15).max(0.5));

    for step in 0..=4 {
        let frac = step as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        let col = if step == 0 {
            theme::alpha(theme::border(), 190)
        } else {
            theme::grid()
        };
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, col));
        let val = y_max * frac;
        let lbl = if y_max < 2.0 {
            format!("{val:.2}")
        } else if y_max < 10.0 {
            format!("{val:.1}")
        } else {
            format!("{val:.0}")
        };
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, lbl, theme::data(9.5), theme::faint());
    }
    painter.text(Pos2::new(plot.left(), rect.top()), Align2::LEFT_TOP, unit, theme::sans_md(9.0), theme::faint());

    // Legend at top-right above plot.
    let mut lx = plot.right();
    for s in series.iter().rev() {
        let tw = w::measure(painter, s.label, &theme::sans(9.5));
        painter.text(Pos2::new(lx, rect.top() + 5.0), Align2::RIGHT_CENTER, s.label, theme::sans(9.5), theme::dim());
        lx -= tw + 4.0;
        painter.line_segment([Pos2::new(lx - 10.0, rect.top() + 5.0), Pos2::new(lx, rect.top() + 5.0)], Stroke::new(2.0, s.color));
        lx -= 18.0;
    }

    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let x = plot.left() + frac * plot.width();
        if i > 0 && i < 4 {
            painter.line_segment([Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::grid(), 140)));
        }
        let lbl = if i == 4 { "now".to_owned() } else { format_time_offset(seconds * (1.0 - frac)) };
        let align = if i == 0 { Align2::LEFT_TOP } else if i == 4 { Align2::RIGHT_TOP } else { Align2::CENTER_TOP };
        painter.text(Pos2::new(x, plot.bottom() + 4.0), align, lbl, theme::data(9.5), theme::faint());
    }

    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };

    if let Some((rv, rlbl, rcol)) = ref_line {
        if rv > 0.0 && rv < y_max * 0.96 {
            let ry = y_at(rv);
            draw_dashed_hline(painter, plot.left() + 2.0, plot.right() - 2.0, ry, Stroke::new(1.0, theme::alpha(rcol, 130)), 4.0, 4.0);
            painter.text(Pos2::new(plot.right() - 4.0, (ry - 7.0).max(plot.top() + 8.0)), Align2::RIGHT_CENTER, rlbl, theme::data(8.5), theme::alpha(rcol, 200));
        }
    }

    for s in series {
        let m = s.values.len().min(n);
        if m < 2 {
            continue;
        }
        let pts: Vec<Pos2> = (0..m)
            .map(|i| {
                let v = s.values[i];
                let clean = if v.is_finite() && v > 0.0 { v } else { 0.0 };
                Pos2::new(x_at(i), y_at(clean))
            })
            .collect();
        if s.fill_alpha > 0 {
            let mut mesh = Mesh::default();
            for pt in &pts {
                mesh.colored_vertex(*pt, theme::alpha(s.color, s.fill_alpha));
                mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), theme::alpha(s.color, 4));
            }
            for i in 0..(pts.len() - 1) {
                let a = (i * 2) as u32;
                mesh.add_triangle(a, a + 1, a + 2);
                mesh.add_triangle(a + 1, a + 3, a + 2);
            }
            painter.add(Shape::mesh(mesh));
        }
        painter.add(Shape::line(pts, Stroke::new(s.stroke_width, s.color)));
    }

    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 110)));
        let mut parts = Vec::with_capacity(series.len());
        for s in series {
            if let Some(&v) = s.values.get(idx) {
                let clean = if v.is_finite() && v > 0.0 { v } else { 0.0 };
                painter.circle_filled(Pos2::new(hx, y_at(clean)), 3.2, s.color);
                let num = if clean >= 100.0 { format!("{clean:.0}") } else if clean >= 10.0 { format!("{clean:.1}") } else { format!("{clean:.2}") };
                parts.push(format!("{} {num}", s.label));
            }
        }
        let ts = if timestamps[idx] > 1_000_000.0 {
            w::utc_hms(timestamps[idx])
        } else {
            format_time_offset(seconds * (1.0 - frac))
        };
        let line1 = format!("{ts} · {unit}");
        let line2 = parts.join("  ·  ");
        let w1 = w::measure(painter, &line1, &theme::data(9.5));
        let w2 = w::measure(painter, &line2, &theme::data_md(10.0));
        let box_w = w1.max(w2) + 16.0;
        let box_h = 34.0;
        let bx = (hx + 10.0).min(plot.right() - box_w - 4.0).max(plot.left() + 4.0);
        let tr = Rect::from_min_size(Pos2::new(bx, plot.top() + 6.0), Vec2::new(box_w, box_h));
        painter.rect_filled(tr, CornerRadius::same(3), theme::alpha(theme::panel(), 242));
        painter.rect_stroke(tr, CornerRadius::same(3), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 10.0), Align2::LEFT_CENTER, line1, theme::data(9.5), theme::faint());
        painter.text(Pos2::new(tr.left() + 8.0, tr.top() + 24.0), Align2::LEFT_CENTER, line2, theme::data_md(10.0), theme::text());
    }
}

/// Time-bucketed stacked bar chart for anomaly/event counts (SYN/RST/Retrans, DNS rcodes).
#[allow(clippy::too_many_arguments)]
pub fn stacked_event_bars(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    timestamps: &[f64],
    series: &[(&str, Color32, Vec<u32>)],
    unit: &str,
    seconds: f32,
    id_salt: &str,
) {
    if rect.width() < 80.0 || rect.height() < 50.0 {
        return;
    }
    let axis_l = 40.0;
    let axis_t = 14.0;
    let axis_b = 18.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + axis_t),
        Pos2::new(rect.right() - 6.0, rect.bottom() - axis_b),
    );
    if plot.width() < 40.0 || plot.height() < 28.0 {
        return;
    }
    painter.rect_filled(plot, CornerRadius::same(2), theme::deep());
    painter.rect_stroke(plot, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::border(), 140)), StrokeKind::Inside);

    let n = timestamps.len();
    if n == 0 || series.is_empty() {
        painter.text(plot.center(), Align2::CENTER_CENTER, "No events recorded in window", theme::sans(11.0), theme::faint());
        return;
    }
    // Downsample into <= 48 crisp bars so 600s windows remain readable.
    let buckets = n.clamp(1, 48);
    let mut agg: Vec<Vec<u32>> = vec![vec![0; buckets]; series.len()];
    let mut b_ts = vec![0.0_f64; buckets];
    for (i, &ts) in timestamps.iter().enumerate() {
        let b = (i * buckets / n).min(buckets - 1);
        b_ts[b] = ts;
        for (si, (_, _, vals)) in series.iter().enumerate() {
            if let Some(&v) = vals.get(i) {
                agg[si][b] = agg[si][b].saturating_add(v);
            }
        }
    }
    let mut max_sum = 1u32;
    for b in 0..buckets {
        let sum: u32 = agg.iter().map(|col| col[b]).sum();
        max_sum = max_sum.max(sum);
    }
    let y_max = nice_ceil((max_sum as f32 * 1.15).max(1.0));

    for step in 0..=4 {
        let frac = step as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, theme::grid()));
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, w::compact_count((y_max * frac).round() as u64), theme::data(9.5), theme::faint());
    }
    painter.text(Pos2::new(plot.left(), rect.top()), Align2::LEFT_TOP, unit, theme::sans_md(9.0), theme::faint());

    let mut lx = plot.right();
    for (lbl, col, _) in series.iter().rev() {
        let tw = w::measure(painter, lbl, &theme::sans(9.5));
        painter.text(Pos2::new(lx, rect.top() + 5.0), Align2::RIGHT_CENTER, *lbl, theme::sans(9.5), theme::dim());
        lx -= tw + 4.0;
        painter.rect_filled(Rect::from_center_size(Pos2::new(lx - 4.0, rect.top() + 5.0), Vec2::new(7.0, 7.0)), CornerRadius::same(1), *col);
        lx -= 14.0;
    }

    painter.text(Pos2::new(plot.left(), plot.bottom() + 4.0), Align2::LEFT_TOP, format_time_offset(seconds), theme::data(9.5), theme::faint());
    painter.text(Pos2::new(plot.right(), plot.bottom() + 4.0), Align2::RIGHT_TOP, "now", theme::data(9.5), theme::faint());

    let slot = plot.width() / buckets as f32;
    let bar_w = (slot - 1.5).max(1.5);
    for b in 0..buckets {
        let x = plot.left() + b as f32 * slot + (slot - bar_w) * 0.5;
        let mut base_y = plot.bottom();
        for ((_, col, _), col_vals) in series.iter().zip(agg.iter()) {
            let v = col_vals[b];
            if v == 0 {
                continue;
            }
            let h = ((v as f32 / y_max) * plot.height()).max(1.5).min(base_y - plot.top());
            let br = Rect::from_min_max(Pos2::new(x, base_y - h), Pos2::new(x + bar_w, base_y));
            painter.rect_filled(br, CornerRadius::ZERO, theme::alpha(*col, 210));
            base_y -= h;
        }
    }

    let resp = ui.interact(plot, ui.scope_id().with(id_salt), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let b = (((pos.x - plot.left()) / slot).floor() as usize).min(buckets - 1);
        let hx = plot.left() + (b as f32 + 0.5) * slot;
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::text(), 100)));
        let mut parts = Vec::new();
        for (si, (lbl, _, _)) in series.iter().enumerate() {
            parts.push(format!("{lbl} {}", agg[si][b]));
        }
        let ts = if b_ts[b] > 1_000_000.0 { w::utc_hms(b_ts[b]) } else { format_time_offset(seconds * (1.0 - b as f32 / buckets.max(1) as f32)) };
        let tip = format!("{ts} · {}", parts.join(" · "));
        let tw = w::measure(painter, &tip, &theme::data(9.5)) + 14.0;
        let tx = (hx + 8.0).min(plot.right() - tw - 4.0).max(plot.left() + 4.0);
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 6.0), Vec2::new(tw, 20.0));
        painter.rect_filled(tr, CornerRadius::same(2), theme::alpha(theme::panel(), 242));
        painter.rect_stroke(tr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(tr.center(), Align2::CENTER_CENTER, tip, theme::data(9.5), theme::text());
    }
}

/// Row specification for `horizontal_bar_list`.
pub struct RankBarRow {
    pub label: String,
    pub detail: String,
    pub value_text: String,
    pub value: f32,
    pub color: Color32,
}

/// Ranked horizontal bar list with zero-based magnitude bars and click-to-drill.
pub fn horizontal_bar_list(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    rows: &[RankBarRow],
    empty_msg: &str,
    id_salt: &str,
) -> Option<usize> {
    if rect.width() < 80.0 || rect.height() < 24.0 {
        return None;
    }
    if rows.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, empty_msg, theme::sans(11.0), theme::faint());
        return None;
    }
    let max_val = rows.iter().map(|r| r.value.max(0.0)).fold(0.001_f32, f32::max);
    let row_h = 26.0;
    let max_rows = ((rect.height() / row_h).floor() as usize).max(1);
    let mut clicked = None;
    for (idx, row) in rows.iter().take(max_rows).enumerate() {
        let y = rect.top() + idx as f32 * row_h;
        let r = Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), row_h - 2.0));
        let resp = ui.interact(r, ui.scope_id().with((id_salt, idx)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(r, CornerRadius::same(2), theme::alpha(theme::raised(), 180));
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let val_font = theme::data(10.0);
        let vw = w::measure(painter, &row.value_text, &val_font);
        let text_max = (r.width() - vw - 14.0).max(40.0);
        let label_fit = w::fit_text(painter, &row.label, &theme::sans_md(11.0), text_max * 0.62);
        let lw = w::measure(painter, &label_fit, &theme::sans_md(11.0));
        painter.text(Pos2::new(r.left() + 4.0, r.top() + 8.0), Align2::LEFT_CENTER, label_fit, theme::sans_md(11.0), theme::text());
        if !row.detail.is_empty() && text_max - lw > 48.0 {
            let det_fit = w::fit_text(painter, &row.detail, &theme::sans(10.0), text_max - lw - 10.0);
            painter.text(Pos2::new(r.left() + 10.0 + lw, r.top() + 8.0), Align2::LEFT_CENTER, det_fit, theme::sans(10.0), theme::faint());
        }
        painter.text(Pos2::new(r.right() - 4.0, r.top() + 8.0), Align2::RIGHT_CENTER, &row.value_text, val_font, theme::dim());

        let track = Rect::from_min_size(Pos2::new(r.left() + 4.0, r.bottom() - 5.0), Vec2::new((r.width() - 8.0).max(4.0), 3.0));
        painter.rect_filled(track, CornerRadius::same(1), theme::grid());
        let frac = (row.value / max_val).clamp(0.0, 1.0);
        if frac > 0.0 {
            let fill = Rect::from_min_size(track.min, Vec2::new((track.width() * frac).max(2.0), track.height()));
            painter.rect_filled(fill, CornerRadius::same(1), row.color);
        }
        if resp.clicked() {
            clicked = Some(idx);
        }
    }
    clicked
}

/// Interactive east-west LAN communication matrix heatmap.
/// Returns `Some((src_ip, dst_ip))` when a populated cell is clicked.
pub fn lan_matrix_heatmap(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    entries: &[LanMatrixEntry],
    id_salt: &str,
) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    if rect.width() < 140.0 || rect.height() < 60.0 {
        return None;
    }
    if entries.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No east-west LAN pairs observed yet", theme::sans(11.0), theme::faint());
        return None;
    }
    let mut hosts: Vec<(std::net::Ipv4Addr, String)> = Vec::new();
    let mut lookup: HashMap<(std::net::Ipv4Addr, std::net::Ipv4Addr), &LanMatrixEntry> = HashMap::new();
    let max_hosts = ((rect.height() - 24.0) / 22.0).floor().clamp(3.0, 8.0) as usize;
    for e in entries {
        if !hosts.iter().any(|(ip, _)| *ip == e.src_ip) && hosts.len() < max_hosts {
            hosts.push((e.src_ip, e.src_name.clone()));
        }
        if !hosts.iter().any(|(ip, _)| *ip == e.dst_ip) && hosts.len() < max_hosts {
            hosts.push((e.dst_ip, e.dst_name.clone()));
        }
        lookup.insert((e.src_ip, e.dst_ip), e);
    }
    let n = hosts.len().max(1);
    let label_w = 108.0_f32.min(rect.width() * 0.28);
    let header_h = 22.0;
    let cell_w = ((rect.width() - label_w) / n as f32).max(28.0);
    let cell_h = ((rect.height() - header_h) / n as f32).clamp(16.0, 28.0);
    let max_bytes = entries.iter().map(|e| e.bytes).max().unwrap_or(1).max(1) as f32;

    for (c, (_, name)) in hosts.iter().enumerate() {
        let x = rect.left() + label_w + c as f32 * cell_w;
        let lbl = w::fit_text(painter, name, &theme::sans_md(9.5), cell_w - 4.0);
        painter.text(Pos2::new(x + cell_w * 0.5, rect.top() + 10.0), Align2::CENTER_CENTER, lbl, theme::sans_md(9.5), theme::faint());
    }
    let mut clicked = None;
    for (r, (rip, rname)) in hosts.iter().enumerate() {
        let y = rect.top() + header_h + r as f32 * cell_h;
        let lbl = w::fit_text(painter, rname, &theme::sans(10.0), label_w - 8.0);
        painter.text(Pos2::new(rect.left(), y + cell_h * 0.5), Align2::LEFT_CENTER, lbl, theme::sans(10.0), theme::dim());
        for (c, (cip, cname)) in hosts.iter().enumerate() {
            let x = rect.left() + label_w + c as f32 * cell_w;
            let cell = Rect::from_min_size(Pos2::new(x + 1.5, y + 1.5), Vec2::new((cell_w - 3.0).max(4.0), (cell_h - 3.0).max(4.0)));
            if rip == cip {
                painter.rect_filled(cell, CornerRadius::same(1), theme::alpha(theme::grid(), 120));
                continue;
            }
            if let Some(entry) = lookup.get(&(*rip, *cip)) {
                let intensity = ((entry.bytes as f32).sqrt() / max_bytes.sqrt()).clamp(0.25, 1.0);
                let base = if entry.top_port == 23 || entry.top_port == 445 {
                    theme::warn()
                } else if intensity > 0.7 {
                    theme::upload()
                } else {
                    theme::download()
                };
                let alpha_v = if theme::is_light() { (35.0 + intensity * 85.0) as u8 } else { (40.0 + intensity * 145.0) as u8 };
                let resp = ui.interact(cell, ui.scope_id().with((id_salt, r, c)), Sense::click());
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(base, alpha_v));
                painter.rect_stroke(cell, CornerRadius::same(2), Stroke::new(if resp.hovered() { 1.5 } else { 1.0 }, theme::alpha(base, 180)), StrokeKind::Inside);
                let txt = if entry.top_port > 0 { format!(":{}", entry.top_port) } else { w::human_bytes(entry.bytes) };
                painter.text(cell.center(), Align2::CENTER_CENTER, w::fit_text(painter, &txt, &theme::data(8.5), cell.width() - 4.0), theme::data(8.5), theme::text());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                let tip = format!("{rname} → {cname}\n{} ({} Mbps) · {} flows · {}/{}", w::human_bytes(entry.bytes), w::mbps(entry.rate_mbps), entry.flows, entry.top_proto, entry.top_port);
                if resp.on_hover_text(tip).clicked() {
                    clicked = Some((*rip, *cip));
                }
            } else {
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(theme::panel2(), 170));
            }
        }
    }
    clicked
}

/// Interactive dual-series bandwidth oscilloscope for a single device (down/up Mbps).
pub fn device_bandwidth_oscilloscope(
    ui: &mut Ui,
    painter: &Painter,
    rect: Rect,
    down: &[f32],
    up: &[f32],
    now: f64,
    id_salt: &str,
) {
    let n = down.len().max(up.len());
    if n < 2 {
        w::empty_state(painter, rect, "Collecting device history…", "");
        return;
    }
    let span = (n.saturating_sub(1)) as f32;
    let ts: Vec<f64> = (0..n).map(|i| now - (n - 1 - i) as f64).collect();
    let series = [
        SeriesInput { label: "Up", color: theme::upload(), values: up, fill_alpha: 36, stroke_width: 1.5 },
        SeriesInput { label: "Down", color: theme::download(), values: down, fill_alpha: 42, stroke_width: 1.8 },
    ];
    multi_series_chart(ui, painter, rect, &ts, &series, "Mbps", span, None, id_salt);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_handles_unsorted_and_empty() {
        assert_eq!(percentile(&[], 0.95), 0.0);
        let vals = [10.0, 2.0, 8.0, 4.0, 6.0, 20.0];
        assert!(percentile(&vals, 0.95) >= 10.0);
        assert!(percentile(&vals, 0.50) >= 6.0);
    }

    #[test]
    fn short_service_labels_prevent_clipping() {
        assert_eq!(short_service_label("Unverified external"), "Unverified");
        assert_eq!(short_service_label("Netflix"), "Netflix");
    }

    #[test]
    fn risk_span_reflects_actual_sample_count() {
        assert_eq!(format_risk_span(1), "now");
        assert_eq!(format_risk_span(2), "−5s");
        assert_eq!(format_risk_span(10), "−45s");
        assert_eq!(format_risk_span(60), "−4m55s");
        assert_eq!(format_risk_span(61), "−5m");
    }

    #[test]
    fn time_window_slicing_and_labels_are_exact() {
        let samples: Vec<(f64, f32)> = (0..600).map(|i| (1000.0 + i as f64, i as f32)).collect();
        let now = 1599.0;
        assert_eq!(slice_window(&samples, now, 0, |s| s.0).len(), 600);
        assert_eq!(slice_window(&samples, now, 60, |s| s.0).len(), 61);
        assert_eq!(slice_window(&samples, now, 300, |s| s.0).len(), 301);
        assert_eq!(slice_window(&samples, now, 600, |s| s.0).len(), 600);
        assert_eq!(format_time_offset(0.0), "now");
        assert_eq!(format_time_offset(45.0), "−45s");
        assert_eq!(format_time_offset(120.0), "−2m");
        assert_eq!(format_time_offset(150.0), "−2m30s");
        assert_eq!(format_time_offset(600.0), "−10m");
        assert_eq!(format_window_span(60.0), "1m");
        assert_eq!(format_window_span(300.0), "5m");
        assert_eq!(format_window_span(600.0), "10m");
    }
}
