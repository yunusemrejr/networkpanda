//! Autonomous pattern watch view for IT-admin diagnostics.

use crate::gui::{charts, theme, widgets as w, UiState, View};
use egui::{Align2, CornerRadius, CursorIcon, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2};
use np_core::model::{NetworkPattern, Snapshot};

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    if rect.width() < 200.0 || rect.height() < 160.0 {
        return;
    }
    let compact = rect.width() < 900.0 || rect.height() < 560.0;
    let gap = 10.0;
    let bottom_h = if compact { 148.0 } else { 196.0 };
    let top_h = (rect.height() - bottom_h - gap).max(120.0);
    let top_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), top_h));
    let bot_rect = Rect::from_min_size(
        Pos2::new(rect.left(), top_rect.bottom() + gap),
        Vec2::new(rect.width(), (rect.bottom() - top_rect.bottom() - gap).max(80.0)),
    );

    // Sort patterns: severity desc, then rate_mbps desc, then flow_count desc.
    let mut order: Vec<usize> = (0..snap.patterns.len()).collect();
    order.sort_by(|&a, &b| {
        let pa = &snap.patterns[a];
        let pb = &snap.patterns[b];
        pb.severity
            .rank()
            .cmp(&pa.severity.rank())
            .then_with(|| {
                pb.rate_mbps
                    .partial_cmp(&pa.rate_mbps)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| pb.flow_count.cmp(&pa.flow_count))
    });

    if state.selected_pattern.is_none() {
        state.selected_pattern = order.first().map(|&i| snap.patterns[i].id.clone());
    }
    let selected_idx = state
        .selected_pattern
        .as_deref()
        .and_then(|id| snap.patterns.iter().position(|p| p.id == id))
        .or_else(|| order.first().copied());

    let list_w = if compact {
        (top_rect.width() * 0.42).clamp(180.0, 290.0)
    } else {
        (top_rect.width() * 0.37).clamp(270.0, 400.0)
    };
    let list_rect = Rect::from_min_size(top_rect.min, Vec2::new(list_w, top_rect.height()));
    let detail_rect = Rect::from_min_size(
        Pos2::new(list_rect.right() + gap, top_rect.top()),
        Vec2::new((top_rect.right() - list_rect.right() - gap).max(120.0), top_rect.height()),
    );

    draw_list(ui, list_rect, snap, state, &order, selected_idx, compact);
    if let Some(idx) = selected_idx {
        draw_detail(ui, detail_rect, &snap.patterns[idx], snap, state, compact);
    } else {
        let p = ui.painter().with_clip_rect(detail_rect);
        w::panel_with_header(&p, detail_rect, "Pattern detail", None, theme::ACCENT);
        p.text(
            detail_rect.center(),
            Align2::CENTER_CENTER,
            "No autonomous patterns detected yet — waiting for passive metadata.",
            theme::sans(12.0),
            theme::FAINT,
        );
    }

    // Bottom analytics row: Frequency Distribution + Device x Service Matrix.
    let half_w = (bot_rect.width() - gap) * 0.5;
    let freq_rect = Rect::from_min_size(bot_rect.min, Vec2::new(half_w, bot_rect.height()));
    let heat_rect = Rect::from_min_size(
        Pos2::new(freq_rect.right() + gap, bot_rect.top()),
        Vec2::new((bot_rect.right() - freq_rect.right() - gap).max(120.0), bot_rect.height()),
    );
    let p = ui.painter();
    let fh = w::panel_with_header(&p, freq_rect, "Traffic rhythm / frequency", Some(&format!("{} flows", snap.flows.len())), theme::INFO);
    charts::frequency_distribution_chart(&p.with_clip_rect(fh), fh, &snap.frequency_buckets);
    let hh = w::panel_with_header(&p, heat_rect, "Device × service matrix (Mbps)", Some(&format!("{} patterns", snap.patterns.len())), theme::UPLOAD);
    charts::device_service_heatmap(&p.with_clip_rect(hh), hh, &snap.patterns);
}

fn draw_list(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    order: &[usize],
    selected_idx: Option<usize>,
    compact: bool,
) {
    let p = ui.painter();
    let inner = w::panel_with_header(&p, rect, "Autonomous patterns", Some(&format!("{} active · scroll", order.len())), theme::ACCENT);
    let row_h = if compact { 50.0 } else { 60.0 };
    let clip = inner.shrink2(Vec2::new(2.0, 2.0));
    if order.is_empty() {
        ui.painter().with_clip_rect(clip).text(clip.center(), Align2::CENTER_CENTER, "No service patterns yet", theme::sans(11.5), theme::FAINT);
        return;
    }
    ui.scope_builder(egui::UiBuilder::new().max_rect(clip), |ui| {
        egui::ScrollArea::vertical()
            .id_salt("patterns_list_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let avail_w = (ui.available_width() - 6.0).max(120.0);
                for &idx in order {
                    let pat = &snap.patterns[idx];
                    let (row, resp) = ui.allocate_exact_size(Vec2::new(avail_w, row_h - 4.0), Sense::click());
                    let lp = ui.painter().with_clip_rect(row);
                    let active = selected_idx == Some(idx);
                    let bg = if active { theme::alpha(theme::ACCENT, 26) } else if resp.hovered() { theme::PANEL2 } else { theme::PANEL };
                    lp.rect_filled(row, CornerRadius::same(3), bg);
                    let scol = theme::severity_color(pat.severity);
                    lp.rect_filled(Rect::from_min_size(row.min, Vec2::new(3.0, row.height())), CornerRadius::same(1), scol);
                    if active {
                        lp.rect_stroke(row, CornerRadius::same(3), Stroke::new(1.0, theme::alpha(theme::ACCENT, 130)), StrokeKind::Inside);
                    }
                    let title = format!("{} → {}", pat.device_name, pat.service_owner);
                    let title_fit = w::fit_text(&lp, &title, &theme::sans_sb(11.5), row.width() - 80.0);
                    lp.text(Pos2::new(row.left() + 10.0, row.top() + 13.0), Align2::LEFT_CENTER, title_fit, theme::sans_sb(11.5), theme::TEXT);
                    let rcol = charts::rhythm_color(&pat.rhythm);
                    lp.text(Pos2::new(row.right() - 8.0, row.top() + 13.0), Align2::RIGHT_CENTER, &pat.rhythm, theme::sans_md(9.5), rcol);
                    let sub = if let Some(ref hint) = pat.owner_hint {
                        let short = hint.replace(" (from hostname)", "?");
                        format!("{} · {}", pat.service_role, short)
                    } else {
                        pat.service_role.clone()
                    };
                    let sub_fit = w::fit_text(&lp, &sub, &theme::sans(10.0), row.width() - 18.0);
                    lp.text(Pos2::new(row.left() + 10.0, row.top() + 29.0), Align2::LEFT_CENTER, sub_fit, theme::sans(10.0), theme::DIM);
                    if !compact {
                        let meta = if pat.flow_count > 0 {
                            format!("{} flows · {} · {} Mbps", pat.flow_count, w::human_bytes(pat.bytes), w::mbps(pat.rate_mbps))
                        } else {
                            format!("long-lived · {} · {} Mbps", w::human_bytes(pat.bytes), w::mbps(pat.rate_mbps))
                        };
                        lp.text(Pos2::new(row.left() + 10.0, row.top() + 44.0), Align2::LEFT_CENTER, meta, theme::data(9.5), theme::FAINT);
                        if pat.finding_id.is_some() {
                            lp.text(Pos2::new(row.right() - 8.0, row.top() + 44.0), Align2::RIGHT_CENTER, "finding linked", theme::sans_md(9.5), theme::WARN);
                        }
                    }
                    if resp.clicked() {
                        state.selected_pattern = Some(pat.id.clone());
                    }
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                }
            });
    });
}

fn draw_detail(
    ui: &mut Ui,
    rect: Rect,
    pat: &NetworkPattern,
    _snap: &Snapshot,
    state: &mut UiState,
    compact: bool,
) {
    let p = ui.painter();
    let header = format!("{} · {}", pat.device_name, pat.service_owner);
    let inner = w::panel_with_header(&p, rect, &header, Some(&pat.rhythm), theme::severity_color(pat.severity));
    let pad = 12.0;
    let x = inner.left() + pad;
    let max_w = (inner.width() - pad * 2.0).max(80.0);
    let mut y = inner.top() + 8.0;
    let clip = p.with_clip_rect(inner.shrink2(Vec2::new(2.0, 2.0)));

    // Headline summary + owner hint.
    let scol = theme::severity_color(pat.severity);
    let sev_lbl = pat.severity.label();
    clip.text(Pos2::new(x, y + 7.0), Align2::LEFT_CENTER, sev_lbl, theme::sans_bd(9.5), scol);
    let owner_txt = pat.owner_hint.as_deref().unwrap_or("Owner unknown");
    clip.text(Pos2::new(x + 68.0, y + 7.0), Align2::LEFT_CENTER, owner_txt, theme::sans_md(10.0), theme::DIM);
    clip.text(Pos2::new(inner.right() - pad, y + 7.0), Align2::RIGHT_CENTER, format!("{}", pat.device_ip), theme::data(10.0), theme::FAINT);
    y += 18.0;

    let sum_galley = clip.layout(pat.summary.clone(), theme::sans_sb(if compact { 11.5 } else { 12.5 }), theme::TEXT, max_w);
    let sum_h = sum_galley.size().y;
    clip.galley(Pos2::new(x, y), sum_galley, theme::TEXT);
    y += sum_h + 6.0;

    // Key metrics strip + trend sparkline.
    let cv_txt = pat.interval_cv.map(|c| format!("{c:.2}")).unwrap_or_else(|| "—".to_owned());
    let metrics = if pat.flow_count > 0 {
        format!("{} flows · {:.1}/min · {} · {} Mbps · CV {}", pat.flow_count, pat.requests_per_min, w::human_bytes(pat.bytes), w::mbps(pat.rate_mbps), cv_txt)
    } else {
        format!("long-lived · {} · {} Mbps · CV {}", w::human_bytes(pat.bytes), w::mbps(pat.rate_mbps), cv_txt)
    };
    clip.text(Pos2::new(x, y + 7.0), Align2::LEFT_CENTER, w::fit_text(&clip, &metrics, &theme::data(10.0), max_w - (if compact { 0.0 } else { 104.0 })), theme::data(10.0), theme::ACCENT);
    if !compact && pat.trend.len() >= 2 {
        let sr = Rect::from_min_size(Pos2::new(inner.right() - pad - 96.0, y), Vec2::new(96.0, 18.0));
        w::sparkline(&clip, sr, &pat.trend, charts::rhythm_color(&pat.rhythm));
    }
    y += 22.0;

    // Observed hosts (strictly passive SNI/HTTP Host/DNS).
    if !pat.observed_hosts.is_empty() {
        let hosts = format!("Hosts: {}", pat.observed_hosts.join(", "));
        clip.text(Pos2::new(x, y + 6.0), Align2::LEFT_CENTER, w::fit_text(&clip, &hosts, &theme::data(10.0), max_w), theme::data(10.0), theme::INFO);
        y += 16.0;
    }

    // Action row anchored to the bottom of the detail panel.
    let btn_h = 24.0;
    let btn_y = inner.bottom() - pad - btn_h;
    let btn_gap = 6.0;
    let has_find = pat.finding_id.is_some();
    let n_btns = if has_find { 3.0 } else { 2.0 };
    let fit_w = ((max_w - btn_gap * (n_btns - 1.0)) / n_btns).floor();
    let w_copy = fit_w.min(116.0).max(74.0);
    let w_dev = fit_w.min(96.0).max(64.0);
    let w_find = fit_w.min(104.0).max(64.0);
    let mut bx = x;
    let copy_btn = Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_copy, btn_h));
    bx += w_copy + btn_gap;
    let dev_btn = Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_dev, btn_h));
    bx += w_dev + btn_gap;
    let find_btn = if has_find && bx + w_find <= inner.right() - pad + 2.0 {
        Some(Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_find, btn_h)))
    } else {
        None
    };

    for (btn, label, primary) in [
        (Some(copy_btn), "Copy owner note", true),
        (Some(dev_btn), "Open device", false),
        (find_btn, "Open finding", false),
    ] {
        if let Some(br) = btn {
            let resp = ui.interact(br, ui.scope_id().with(("pat_btn", label, &pat.id)), Sense::click());
            let bg = if primary { if resp.hovered() { theme::ACCENT_HOVER } else { theme::ACCENT } } else if resp.hovered() { theme::RAISED } else { theme::PANEL2 };
            let fg = if primary { theme::DEEP } else { theme::TEXT };
            clip.rect_filled(br, CornerRadius::same(3), bg);
            if !primary {
                clip.rect_stroke(br, CornerRadius::same(3), Stroke::new(1.0, theme::BORDER), StrokeKind::Inside);
            }
            clip.text(br.center(), Align2::CENTER_CENTER, label, theme::sans_md(10.5), fg);
            if resp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if resp.clicked() {
                if label == "Copy owner note" {
                    ui.ctx().copy_text(pat.contact_note.clone());
                    state.toast("Copied owner message to clipboard");
                } else if label == "Open device" {
                    state.selected_device = Some(pat.device_ip);
                    state.view = View::Devices;
                } else if let Some(ref fid) = pat.finding_id {
                    state.selected_finding = Some(fid.clone());
                    state.view = View::Threats;
                }
            }
        }
    }

    // Body prose: why it matters, admin action, visibility honesty note.
    let avail_bottom = btn_y - 8.0;
    if y + 14.0 < avail_bottom {
        let why_g = clip.layout(format!("Why it matters: {}", pat.why_it_matters), theme::sans(10.8), theme::DIM, max_w);
        let h = why_g.size().y;
        if y + h <= avail_bottom {
            clip.galley(Pos2::new(x, y), why_g, theme::DIM);
            y += h + 6.0;
        }
    }
    if y + 14.0 < avail_bottom {
        let act_g = clip.layout(format!("Admin action: {}", pat.admin_action), theme::sans(10.8), theme::TEXT, max_w);
        let h = act_g.size().y;
        if y + h <= avail_bottom {
            clip.galley(Pos2::new(x, y), act_g, theme::TEXT);
            y += h + 6.0;
        }
    }
    if y + 14.0 < avail_bottom {
        let note_g = clip.layout(format!("Owner note: \"{}\"", pat.contact_note), theme::sans(10.0), theme::FAINT, max_w);
        let h = note_g.size().y;
        if y + h <= avail_bottom {
            clip.galley(Pos2::new(x, y), note_g, theme::FAINT);
            y += h + 5.0;
        }
    }
    if !compact && y + 12.0 < avail_bottom {
        let vis_g = clip.layout(pat.visibility_note.clone(), theme::sans(9.5), theme::FAINT, max_w);
        if y + vis_g.size().y <= avail_bottom {
            clip.galley(Pos2::new(x, y), vis_g, theme::FAINT);
        }
    }
}
