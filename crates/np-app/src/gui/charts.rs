//! Reusable data-visualization charts for the phosphor-bench console.

use crate::gui::{theme, widgets as w};
use eframe::egui::{self, Align2, Color32, CornerRadius, Painter, Pos2, Rect, Sense, Shape, Stroke, StrokeKind, Ui, Vec2};
use np_core::model::{ClassHistorySample, ClassTotal, FrequencyBucket, NetworkPattern};
use std::collections::HashMap;

/// Rhythm color mapped consistently across charts and tables.
pub fn rhythm_color(rhythm: &str) -> Color32 {
    match rhythm {
        "streaming" => theme::UPLOAD,
        "periodic" => theme::INFO,
        "beacon" => theme::WARN,
        "bursty" => theme::ACCENT,
        "interactive" => theme::FILE,
        "probe" => theme::CRITICAL,
        _ => theme::FAINT,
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
    ranked.sort_by(|a, b| b.rate_mbps.partial_cmp(&a.rate_mbps).unwrap_or(std::cmp::Ordering::Equal).then_with(|| b.bytes.cmp(&a.bytes)));
    let series: Vec<String> = ranked.iter().take(5).map(|c| c.label.clone()).collect();
    let legend_h = 18.0;
    let axis_l = 44.0;
    let axis_b = 16.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + axis_l, rect.top() + legend_h + 6.0),
        Pos2::new(rect.right() - 8.0, rect.bottom() - axis_b),
    );
    if plot.width() < 60.0 || plot.height() < 40.0 {
        return;
    }

    // Legend row at top.
    let mut lx = rect.left();
    let ly = rect.top() + 8.0;
    for name in &series {
        let col = theme::class_color(name);
        let text_w = painter.layout_no_wrap(name.clone(), theme::sans_md(10.0), theme::DIM).size().x;
        if lx + 14.0 + text_w > rect.right() {
            break;
        }
        painter.rect_filled(Rect::from_min_size(Pos2::new(lx, ly - 3.5), Vec2::new(8.0, 7.0)), CornerRadius::same(1), col);
        painter.text(Pos2::new(lx + 11.0, ly), Align2::LEFT_CENTER, name, theme::sans_md(10.0), theme::DIM);
        lx += 11.0 + text_w + 12.0;
    }
    if lx + 42.0 <= rect.right() {
        painter.rect_filled(Rect::from_min_size(Pos2::new(lx, ly - 3.5), Vec2::new(8.0, 7.0)), CornerRadius::same(1), theme::alpha(theme::FAINT, 150));
        painter.text(Pos2::new(lx + 11.0, ly), Align2::LEFT_CENTER, "other", theme::sans_md(10.0), theme::FAINT);
    }

    if history.len() < 2 || series.is_empty() {
        painter.rect_stroke(plot, CornerRadius::same(2), Stroke::new(1.0, theme::GRID), StrokeKind::Inside);
        painter.text(plot.center(), Align2::CENTER_CENTER, "Collecting class trend samples…", theme::sans(11.5), theme::FAINT);
        return;
    }

    // Build stacked columns.
    let n = history.len();
    let layers = series.len() + 1; // + other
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
        for l in 0..layers {
            acc += stacks[l][i];
            stacks[l][i] = acc;
        }
        peak = peak.max(acc);
    }
    let y_max = nice_ceil(peak * 1.12);

    // Grid & Y labels.
    for step in 0..=3 {
        let f = step as f32 / 3.0;
        let y = plot.bottom() - f * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0, theme::GRID));
        let val = y_max * f;
        painter.text(Pos2::new(plot.left() - 6.0, y), Align2::RIGHT_CENTER, w::mbps(val), theme::data(9.5), theme::FAINT);
    }

    // Draw stacked bands top-to-bottom so upper bands never overwrite lower lines.
    let x_at = |i: usize| -> f32 { plot.left() + (i as f32 / (n - 1) as f32) * plot.width() };
    let y_at = |v: f32| -> f32 { plot.bottom() - (v / y_max).clamp(0.0, 1.0) * plot.height() };
    for l in (0..layers).rev() {
        let col = if l < series.len() { theme::class_color(&series[l]) } else { theme::FAINT };
        let fill = theme::alpha(col, if l < series.len() { 78 } else { 42 });
        let mut top_pts = Vec::with_capacity(n);
        let mut mesh = egui::Mesh::default();
        for i in 0..n {
            let x = x_at(i);
            let y_top = y_at(stacks[l][i]);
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
        painter.add(Shape::line(top_pts, Stroke::new(1.2, theme::alpha(col, 210))));
    }

    // X-axis span labels.
    let span_s = (history.last().unwrap().t - history.first().unwrap().t).max(0.0).round() as u64;
    painter.text(Pos2::new(plot.left(), plot.bottom() + 9.0), Align2::LEFT_CENTER, format!("−{span_s}s"), theme::data(9.0), theme::FAINT);
    painter.text(Pos2::new(plot.right(), plot.bottom() + 9.0), Align2::RIGHT_CENTER, "now", theme::data(9.0), theme::FAINT);

    // Interactive hover crosshair.
    let resp = ui.interact(plot, ui.scope_id().with("stacked_class_chart"), Sense::hover());
    if let Some(pos) = resp.hover_pos() {
        let frac = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
        let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
        let hx = x_at(idx);
        painter.line_segment([Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())], Stroke::new(1.0, theme::alpha(theme::TEXT, 90)));
        let s = &history[idx];
        let total: f32 = s.classes.iter().map(|(_, v)| v.max(0.0)).sum();
        let tip = format!("{} · {} Mbps", w::utc_hms(s.t), w::mbps(total));
        let tip_w = painter.layout_no_wrap(tip.clone(), theme::data(10.0), theme::TEXT).size().x + 12.0;
        let tx = (hx + 8.0).min(plot.right() - tip_w).max(plot.left());
        let tr = Rect::from_min_size(Pos2::new(tx, plot.top() + 4.0), Vec2::new(tip_w, 19.0));
        painter.rect_filled(tr, CornerRadius::same(2), theme::alpha(theme::DEEP, 235));
        painter.rect_stroke(tr, CornerRadius::same(2), Stroke::new(1.0, theme::BORDER), StrokeKind::Inside);
        painter.text(tr.center(), Align2::CENTER_CENTER, tip, theme::data(10.0), theme::TEXT);
    }
}

fn nice_ceil(v: f32) -> f32 {
    let v = v.max(0.1);
    let mag = 10_f32.powf(v.log10().floor());
    let norm = v / mag;
    let step = if norm <= 1.0 { 1.0 } else if norm <= 2.0 { 2.0 } else if norm <= 5.0 { 5.0 } else { 10.0 };
    step * mag
}

/// Horizontal distribution bars of flow traffic rhythms/frequencies.
pub fn frequency_distribution_chart(
    painter: &Painter,
    rect: Rect,
    buckets: &[FrequencyBucket],
) {
    if rect.width() < 80.0 || rect.height() < 36.0 {
        return;
    }
    if buckets.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No rhythm samples yet", theme::sans(11.0), theme::FAINT);
        return;
    }
    let max_flows = buckets.iter().map(|b| b.flows).max().unwrap_or(1).max(1) as f32;
    let n = buckets.len().max(1) as f32;
    let row_h = (rect.height() / n).min(30.0);
    let bar_h = (row_h * 0.44).clamp(4.0, 10.0);
    let font_sz = if row_h < 16.0 { 9.0 } else { 11.0 };
    let val_sz = if row_h < 16.0 { 8.5 } else { 10.0 };
    let label_w = 78.0;
    let value_w = 74.0;
    let bar_x = rect.left() + label_w;
    let bar_max_w = (rect.width() - label_w - value_w - 8.0).max(20.0);
    for (i, b) in buckets.iter().enumerate() {
        let y = rect.top() + i as f32 * row_h;
        let cy = y + row_h * 0.5;
        let col = rhythm_color(&b.label);
        painter.text(Pos2::new(rect.left(), cy), Align2::LEFT_CENTER, &b.label, theme::sans_md(font_sz), theme::DIM);
        let track = Rect::from_min_size(Pos2::new(bar_x, cy - bar_h * 0.5), Vec2::new(bar_max_w, bar_h));
        painter.rect_filled(track, CornerRadius::same(2), theme::PANEL2);
        let frac = (b.flows as f32 / max_flows).clamp(0.0, 1.0);
        if b.flows > 0 {
            let fill_w = (bar_max_w * frac).max(3.0);
            painter.rect_filled(Rect::from_min_size(track.min, Vec2::new(fill_w, bar_h)), CornerRadius::same(2), theme::alpha(col, 215));
        }
        let pct = (b.share * 100.0).round() as u32;
        let meta = format!("{} · {}%", b.flows, pct);
        painter.text(Pos2::new(rect.right(), cy), Align2::RIGHT_CENTER, meta, theme::data(val_sz), if b.flows > 0 { theme::TEXT } else { theme::FAINT });
    }
}

/// Compact device x service-owner activity matrix in Mbps (single unambiguous unit).
/// Columns are derived strictly from visible device rows so no column is empty.
pub fn device_service_heatmap(
    painter: &Painter,
    rect: Rect,
    patterns: &[NetworkPattern],
) {
    if rect.width() < 120.0 || rect.height() < 36.0 {
        return;
    }
    if patterns.is_empty() {
        painter.text(rect.center(), Align2::CENTER_CENTER, "No service patterns attributed yet", theme::sans(11.0), theme::FAINT);
        return;
    }
    let header_h = 20.0;
    let max_devs = ((rect.height() - header_h) / 18.0).floor().clamp(2.0, 6.0) as usize;
    let mut devs: Vec<String> = Vec::new();
    let mut cell_rate: HashMap<(String, String), f32> = HashMap::new();
    for p in patterns {
        if !devs.contains(&p.device_name) && devs.len() < max_devs {
            devs.push(p.device_name.clone());
        }
        if devs.contains(&p.device_name) {
            let k = (p.device_name.clone(), p.service_owner.clone());
            *cell_rate.entry(k).or_insert(0.0) += p.rate_mbps.max(0.0);
        }
    }
    let label_w = 104.0_f32.min(rect.width() * 0.34);
    let max_svcs = ((rect.width() - label_w) / 42.0).floor().clamp(2.0, 6.0) as usize;
    let mut svcs: Vec<String> = Vec::new();
    for p in patterns {
        if devs.contains(&p.device_name) && !svcs.contains(&p.service_owner) && svcs.len() < max_svcs {
            svcs.push(p.service_owner.clone());
        }
    }
    let cols = svcs.len().max(1);
    let rows = devs.len().max(1);
    let cell_w = ((rect.width() - label_w) / cols as f32).max(24.0);
    let cell_h = ((rect.height() - header_h) / rows as f32).clamp(15.0, 24.0);
    let max_val = cell_rate.values().copied().fold(0.1_f32, f32::max);

    for (c, svc) in svcs.iter().enumerate() {
        let x = rect.left() + label_w + c as f32 * cell_w;
        let lbl = w::fit_text(painter, svc, &theme::sans_md(9.5), cell_w - 4.0);
        painter.text(Pos2::new(x + cell_w * 0.5, rect.top() + 9.0), Align2::CENTER_CENTER, lbl, theme::sans_md(9.5), theme::FAINT);
    }
    for (r, dev) in devs.iter().enumerate() {
        let y = rect.top() + header_h + r as f32 * cell_h;
        let lbl = w::fit_text(painter, dev, &theme::sans(10.0), label_w - 8.0);
        painter.text(Pos2::new(rect.left(), y + cell_h * 0.5), Align2::LEFT_CENTER, lbl, theme::sans(10.0), theme::DIM);
        for (c, svc) in svcs.iter().enumerate() {
            let x = rect.left() + label_w + c as f32 * cell_w;
            let cell = Rect::from_min_size(Pos2::new(x + 1.5, y + 1.5), Vec2::new((cell_w - 3.0).max(4.0), (cell_h - 3.0).max(4.0)));
            let k = (dev.clone(), svc.clone());
            if let Some(&rate) = cell_rate.get(&k) {
                let intensity = (rate.max(0.05) / max_val).sqrt().clamp(0.22, 1.0);
                let base = if intensity > 0.72 { theme::UPLOAD } else if intensity > 0.45 { theme::WARN } else { theme::ACCENT };
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(base, (40.0 + intensity * 140.0) as u8));
                painter.rect_stroke(cell, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(base, 140)), StrokeKind::Inside);
                let cell_lbl = if rate >= 0.05 {
                    format!("{rate:.1}")
                } else {
                    "<0.1".to_owned()
                };
                painter.text(cell.center(), Align2::CENTER_CENTER, cell_lbl, theme::data(9.0), theme::TEXT);
            } else {
                painter.rect_filled(cell, CornerRadius::same(2), theme::alpha(theme::PANEL2, 180));
            }
        }
    }
}
