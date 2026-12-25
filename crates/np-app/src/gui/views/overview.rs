use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, OverviewChartMode, UiState, View};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2,
};
use np_core::model::{Device, Finding, Recommendation, Severity, Snapshot, Totals};

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(24.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    if area.width() < 860.0 {
        show_compact(ui, &painter, area, snap, state);
    } else {
        show_wide(ui, &painter, area, snap, state);
    }
}

fn show_wide(
    ui: &mut Ui,
    painter: &egui::Painter,
    area: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let vitals_h = 104.0_f32.min(area.height() * 0.30);
    draw_vitals(
        ui,
        painter,
        Rect::from_min_size(area.min, Vec2::new(area.width(), vitals_h)),
        snap,
        state,
        false,
    );

    let main_top = area.top() + vitals_h + 16.0;
    let main_h = (area.bottom() - main_top).max(120.0);
    let gap = 28.0;
    let left_w = ((area.width() - gap) * 0.65).floor();
    let chart_h = (main_h * 0.43).clamp(186.0, 308.0);

    let chart_rect =
        Rect::from_min_size(Pos2::new(area.left(), main_top), Vec2::new(left_w, chart_h));
    draw_traffic_section(ui, painter, chart_rect, snap, state);

    let dev_top = chart_rect.bottom() + 16.0;
    let dev_rect = Rect::from_min_max(
        Pos2::new(area.left(), dev_top),
        Pos2::new(area.left() + left_w, area.bottom()),
    );
    draw_devices_section(ui, painter, dev_rect, snap, state);

    let rail = Rect::from_min_max(
        Pos2::new(area.left() + left_w + gap, main_top - 4.0),
        Pos2::new(area.right(), area.bottom()),
    );
    draw_attention_panel(ui, painter, rail, snap, state, false);
}

fn show_compact(
    ui: &mut Ui,
    painter: &egui::Painter,
    area: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let vitals_h = 104.0_f32.min(area.height() * 0.30);
    draw_vitals(
        ui,
        painter,
        Rect::from_min_size(area.min, Vec2::new(area.width(), vitals_h)),
        snap,
        state,
        true,
    );

    let main_top = area.top() + vitals_h + 12.0;
    let main_h = (area.bottom() - main_top).max(80.0);
    let gap = 16.0;
    let rail_w = ((area.width() - gap) * 0.41).clamp(196.0, 268.0);
    let chart_w = (area.width() - gap - rail_w).max(220.0);
    let row_h = (main_h * 0.58).clamp(150.0, 236.0).min((main_h - 54.0).max(120.0));

    let chart_rect =
        Rect::from_min_size(Pos2::new(area.left(), main_top), Vec2::new(chart_w, row_h));
    draw_traffic_section(ui, painter, chart_rect, snap, state);

    let rail = Rect::from_min_max(
        Pos2::new(area.left() + chart_w + gap, main_top),
        Pos2::new(area.right(), main_top + row_h),
    );
    draw_attention_panel(ui, painter, rail, snap, state, true);

    let dev_top = chart_rect.bottom() + 12.0;
    if dev_top < area.bottom() - 46.0 {
        let dev_rect = Rect::from_min_max(
            Pos2::new(area.left(), dev_top),
            Pos2::new(area.right(), area.bottom() + 8.0),
        );
        draw_devices_section(ui, painter, dev_rect, snap, state);
    }
}

fn count_severities(snap: &Snapshot, state: &UiState) -> (usize, usize, usize, usize) {
    let mut muted = 0usize;
    let mut crit_active = 0usize;
    let mut high_active = 0usize;
    let mut active_count = 0usize;
    for f in &snap.findings {
        if state.finding_muted(&f.id) {
            muted += 1;
            continue;
        }
        active_count += 1;
        match f.severity {
            Severity::Critical => crit_active += 1,
            Severity::High => high_active += 1,
            _ => {}
        }
    }
    (crit_active, high_active, active_count, muted)
}

/// Highest-priority unmuted active finding, in the same order the attention rail uses.
pub(crate) fn top_active_finding<'a>(snap: &'a Snapshot, state: &UiState) -> Option<&'a Finding> {
    let mut ranked: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !state.finding_muted(&f.id))
        .collect();
    ranked.sort_by(|a, b| {
        b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
            b.last_seen
                .partial_cmp(&a.last_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    ranked.first().copied()
}

pub(crate) fn verdict_for(
    t: &Totals,
    crit_active: usize,
    high_active: usize,
    active_count: usize,
    mute_note: &str,
) -> (String, Color32, String) {
    let flagged = t.risk_critical + t.risk_suspicious;
    let (label, class, _reason) = crate::report::verdict_label(t, crit_active, high_active, active_count);
    let col = match class {
        "critical" => theme::critical(),
        "warn" => theme::warn(),
        "watch" => theme::info(),
        _ => theme::ok(),
    };
    let findings_word = if active_count == 1 { "finding" } else { "findings" };
    let dev_word = if t.risk_watch == 1 { "device" } else { "devices" };
    if crit_active > 0 || high_active > 0 {
        let mut parts: Vec<String> = Vec::new();
        if crit_active > 0 {
            let w = if crit_active == 1 { "critical finding" } else { "critical findings" };
            parts.push(format!("{crit_active} {w}"));
        }
        if high_active > 0 {
            let w = if high_active == 1 { "high finding" } else { "high findings" };
            parts.push(format!("{high_active} {w}"));
        }
        (
            label.to_owned(),
            col,
            format!("{}{mute_note}", parts.join(" · ")),
        )
    } else if t.risk_critical > 0 {
        (
            label.to_owned(),
            col,
            format!("critical device risk{mute_note}"),
        )
    } else if flagged > 0 || active_count > 0 {
        let mut parts: Vec<String> = Vec::new();
        if t.risk_suspicious > 0 {
            let w = if t.risk_suspicious == 1 { "suspicious device" } else { "suspicious devices" };
            parts.push(format!("{} {w}", t.risk_suspicious));
        }
        if active_count > 0 {
            parts.push(format!("{} {findings_word}", active_count));
        }
        (
            label.to_owned(),
            col,
            format!("{}{mute_note}", parts.join(" · ")),
        )
    } else if t.risk_watch > 0 {
        (
            label.to_owned(),
            col,
            format!("{} {dev_word} to glance at{mute_note}", t.risk_watch),
        )
    } else {
        (
            label.to_owned(),
            col,
            format!("No active findings{mute_note}"),
        )
    }
}

/// Primary action for a verdict when no single active finding supplies one.
fn first_action_for(verdict: &str) -> &'static str {
    match verdict {
        "Act now" => "Open Threats",
        "Check" => "Review devices",
        "Watch" => "Check flagged devices",
        _ => "Scan again",
    }
}

fn dispatch_first_action(state: &mut UiState, snap: &Snapshot, verdict: &str) {
    let (crit_active, high_active, _, _) = count_severities(snap, state);
    match verdict {
        "Act now" => {
            state.view = View::Threats;
            state.threat_search.clear();
            state.show_muted_findings = true;
            state.threat_severity = if crit_active > 0 {
                Some(Severity::Critical)
            } else if high_active > 0 {
                Some(Severity::High)
            } else {
                None
            };
        }
        "Check" | "Watch" => {
            state.view = View::Devices;
            state.device_search.clear();
        }
        _ => {
            state.palette_open = true;
            state.palette_query = "scan".to_owned();
            state.palette_focus = true;
        }
    }
}

fn finding_device_label(snap: &Snapshot, state: &UiState, f: &Finding) -> String {
    if let Some(ip) = f.device_ip {
        if let Some(d) = snap.devices.iter().find(|d| d.ip == ip) {
            return state.device_label(d);
        }
    }
    f.device_name.clone()
}

fn finding_evidence(snap: &Snapshot, state: &UiState, f: &Finding) -> String {
    let dev = finding_device_label(snap, state, f);
    if dev.is_empty() || f.detail.starts_with(&dev) {
        f.detail.clone()
    } else {
        format!("{dev} · {}", f.detail)
    }
}

fn draw_vitals(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    compact: bool,
) {
    let t = &snap.totals;
    let flagged = t.risk_critical + t.risk_suspicious;
    let down_now = t.down_mbps;
    let up_now = t.up_mbps;
    let session_down: u64 = snap.devices.iter().map(|d| d.bytes_down).sum();
    let session_up: u64 = snap.devices.iter().map(|d| d.bytes_up).sum();
    let win_slice = charts::slice_window(&snap.traffic_history, snap.now, state.time_window.secs(), |s| s.t);
    let down_hist: Vec<f32> = win_slice.iter().map(|s| s.down_mbps).collect();
    let up_hist: Vec<f32> = win_slice.iter().map(|s| s.up_mbps).collect();
    let (crit_active, high_active, active_count, muted) = count_severities(snap, state);
    let mute_note = if muted == 1 {
        " · 1 muted finding".to_owned()
    } else if muted > 1 {
        format!(" · {muted} muted findings")
    } else {
        String::new()
    };
    let (verdict, verdict_col, verdict_detail) =
        verdict_for(t, crit_active, high_active, active_count, &mute_note);

    let top = top_active_finding(snap, state);
    let detail_line = verdict_detail.clone();
    let action = match top {
        Some(f) => {
            let dev = finding_device_label(snap, state, f);
            if dev.is_empty() {
                "Triage finding".to_owned()
            } else {
                format!("Triage {dev} now")
            }
        }
        None => first_action_for(&verdict).to_owned(),
    };

    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::border()),
    );

    if compact {
        draw_vitals_compact_rows(
            ui,
            painter,
            rect,
            snap,
            t,
            flagged,
            down_now,
            up_now,
            session_down,
            session_up,
            &verdict,
            verdict_col,
            &detail_line,
            &action,
            top,
            state,
        );
        return;
    }

    let widths = [0.20, 0.21, 0.21, 0.38];
    let mut x = rect.left();
    let usable = rect.width();
    let cy = rect.top() + 49.0;
    for (i, &cwf) in widths.iter().enumerate() {
        let cw = usable * cwf;
        if i > 0 {
            painter.line_segment(
                [
                    Pos2::new(x, rect.top() + 14.0),
                    Pos2::new(x, rect.bottom() - 14.0),
                ],
                Stroke::new(1.0, theme::border()),
            );
        }
        let ix = if i == 0 { x } else { x + 16.0 };
        let ir = if i == 3 { x + cw } else { x + cw - 16.0 };
        let iw = (ir - ix).max(48.0);
        match i {
            0 => {
                painter.text(
                    Pos2::new(ix, cy - 26.0),
                    Align2::LEFT_CENTER,
                    "Devices",
                    theme::sans_md(11.0),
                    theme::dim(),
                );
                let dev_val = t.devices.to_string();
                let dev_font = theme::display(28.0);
                painter.text(
                    Pos2::new(ix, cy + 2.0),
                    Align2::LEFT_CENTER,
                    &dev_val,
                    dev_font.clone(),
                    theme::text(),
                );
                let dev_w = w::measure(painter, &dev_val, &dev_font);
                let flow_note = if t.ipv6_packets > 0 {
                    format!("{} flows · IPv6 {}", t.flows_active, w::compact_count(t.ipv6_packets))
                } else {
                    format!("{} active flows", t.flows_active)
                };
                let flow_max = iw - dev_w - 12.0;
                if flow_max > 56.0 {
                    painter.text(
                        Pos2::new(ir, cy + 6.0),
                        Align2::RIGHT_CENTER,
                        w::fit_text(painter, &flow_note, &theme::data(10.0), flow_max),
                        theme::data(10.0),
                        theme::faint(),
                    );
                }
                painter.text(
                    Pos2::new(ix, cy + 26.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!(
                            "{} online · {} flagged {}",
                            t.online,
                            flagged,
                            if flagged == 1 { "device" } else { "devices" }
                        ),
                        &theme::sans(11.0),
                        iw,
                    ),
                    theme::sans(11.0),
                    theme::dim(),
                );
            }
            1 | 2 => {
                let (label, value, col, session, hist, extra_vital) = if i == 1 {
                    let rtt = snap.transport.rtt_ms_p50.map(|v| format!(" · RTT {}", w::format_ms(Some(v)))).unwrap_or_default();
                    ("Down", down_now, theme::download(), session_down, &down_hist, rtt)
                } else {
                    let dns = snap.dns.latency_ms_p50.map(|v| format!(" · DNS {}", w::format_ms(Some(v)))).unwrap_or_default();
                    ("Up", up_now, theme::upload(), session_up, &up_hist, dns)
                };
                painter.text(
                    Pos2::new(ix, cy - 26.0),
                    Align2::LEFT_CENTER,
                    label,
                    theme::sans_md(11.0),
                    theme::dim(),
                );
                let val = w::mbps(value);
                let val_font = theme::display(28.0);
                painter.text(
                    Pos2::new(ix, cy + 2.0),
                    Align2::LEFT_CENTER,
                    &val,
                    val_font.clone(),
                    col,
                );
                let vw = w::measure(painter, &val, &val_font);
                let unit = "Mbps";
                let unit_font = theme::sans(10.5);
                let uw = w::measure(painter, unit, &unit_font);
                painter.text(
                    Pos2::new(ix + vw + 7.0, cy + 9.0),
                    Align2::LEFT_CENTER,
                    unit,
                    unit_font,
                    theme::faint(),
                );
                let spark_avail = iw - (vw + 7.0 + uw + 14.0);
                if spark_avail >= 44.0 && hist.len() >= 2 {
                    let spark_w = spark_avail.min(64.0);
                    let spark = Rect::from_min_size(
                        Pos2::new(ir - spark_w, cy - 8.0),
                        Vec2::new(spark_w, 20.0),
                    );
                    w::sparkline(painter, spark, hist, col);
                }
                painter.text(
                    Pos2::new(ix, cy + 26.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!("{}{extra_vital}", w::human_bytes(session)),
                        &theme::sans(11.0),
                        iw,
                    ),
                    theme::sans(11.0),
                    theme::dim(),
                );
            }
            _ => {
                painter.text(
                    Pos2::new(ix, cy - 26.0),
                    Align2::LEFT_CENTER,
                    "Verdict",
                    theme::sans_md(11.0),
                    theme::dim(),
                );
                let cta_font = theme::sans_sb(11.5);
                let action_w = w::measure(painter, &action, &cta_font);
                let cta_w = (action_w + 24.0).clamp(96.0, (iw * 0.54).max(96.0));
                let cta = Rect::from_min_size(
                    Pos2::new(ir - cta_w, cy - 12.0),
                    Vec2::new(cta_w, 28.0),
                );
                let verdict_font = theme::display(25.0);
                let max_verdict_w = (cta.left() - 12.0 - ix).max(40.0);
                painter.text(
                    Pos2::new(ix, cy + 2.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, &verdict, &verdict_font, max_verdict_w),
                    verdict_font,
                    verdict_col,
                );
                painter.text(
                    Pos2::new(ix, cy + 26.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, &detail_line, &theme::sans(11.0), iw),
                    theme::sans(11.0),
                    theme::dim(),
                );
                draw_triage_button(
                    ui,
                    painter,
                    cta,
                    &action,
                    verdict_col,
                    top,
                    state,
                    snap,
                    &verdict,
                    "verdict-cta",
                );
            }
        }
        x += cw;
    }
    let _ = ui;
}

#[allow(clippy::too_many_arguments)]
fn draw_vitals_compact_rows(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    t: &Totals,
    flagged: usize,
    down_now: f32,
    up_now: f32,
    session_down: u64,
    session_up: u64,
    verdict: &str,
    verdict_col: Color32,
    detail_line: &str,
    action: &str,
    top: Option<&Finding>,
    state: &mut UiState,
) {
    let widths = [0.25, 0.375, 0.375];
    let mut x = rect.left();
    let label_y = rect.top() + 11.0;
    let value_y = rect.top() + 33.0;
    let sub_y = rect.top() + 53.0;
    for (i, &cwf) in widths.iter().enumerate() {
        let cw = rect.width() * cwf;
        if i > 0 {
            painter.line_segment(
                [
                    Pos2::new(x - 8.0, rect.top() + 10.0),
                    Pos2::new(x - 8.0, rect.top() + 56.0),
                ],
                Stroke::new(1.0, theme::border()),
            );
        }
        match i {
            0 => {
                painter.text(
                    Pos2::new(x, label_y),
                    Align2::LEFT_CENTER,
                    "Devices",
                    theme::sans_md(10.5),
                    theme::dim(),
                );
                let dev_val = t.devices.to_string();
                let dev_font = theme::display(23.0);
                painter.text(
                    Pos2::new(x, value_y),
                    Align2::LEFT_CENTER,
                    &dev_val,
                    dev_font.clone(),
                    theme::text(),
                );
                let dev_w = w::measure(painter, &dev_val, &dev_font);
                let flows_note = format!("{} flows", t.flows_active);
                let fmax = cw - dev_w - 20.0;
                if fmax > 38.0 {
                    painter.text(
                        Pos2::new(x + dev_w + 8.0, value_y + 5.0),
                        Align2::LEFT_CENTER,
                        w::fit_text(painter, &flows_note, &theme::data(9.5), fmax),
                        theme::data(9.5),
                        theme::faint(),
                    );
                }
                painter.text(
                    Pos2::new(x, sub_y),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!("{} online · {} flagged", t.online, flagged),
                        &theme::sans(10.5),
                        cw - 14.0,
                    ),
                    theme::sans(10.5),
                    theme::dim(),
                );
            }
            1 | 2 => {
                let (label, value, col, session) = if i == 1 {
                    ("Down", down_now, theme::download(), session_down)
                } else {
                    ("Up", up_now, theme::upload(), session_up)
                };
                painter.text(
                    Pos2::new(x, label_y),
                    Align2::LEFT_CENTER,
                    label,
                    theme::sans_md(10.5),
                    theme::dim(),
                );
                let val = w::mbps(value);
                let val_font = theme::display(23.0);
                painter.text(
                    Pos2::new(x, value_y),
                    Align2::LEFT_CENTER,
                    &val,
                    val_font.clone(),
                    col,
                );
                let vw = w::measure(painter, &val, &val_font);
                painter.text(
                    Pos2::new(x + vw + 7.0, value_y + 6.0),
                    Align2::LEFT_CENTER,
                    "Mbps",
                    theme::sans(10.0),
                    theme::faint(),
                );
                painter.text(
                    Pos2::new(x, sub_y),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!("{} session", w::human_bytes(session)),
                        &theme::sans(10.5),
                        cw - 14.0,
                    ),
                    theme::sans(10.5),
                    theme::dim(),
                );
            }
            _ => {}
        }
        x += cw;
    }

    // Verdict row spans the strip beneath the three readings.
    let vy = rect.top() + 82.0;
    painter.line_segment(
        [
            Pos2::new(rect.left(), rect.top() + 64.0),
            Pos2::new(rect.right(), rect.top() + 64.0),
        ],
        Stroke::new(1.0, theme::alpha(theme::border(), 170)),
    );
    let vfont = theme::display(19.0);
    painter.text(
        Pos2::new(rect.left(), vy),
        Align2::LEFT_CENTER,
        verdict,
        vfont.clone(),
        verdict_col,
    );
    let vw = w::measure(painter, verdict, &vfont);
    let cta_font = theme::sans_sb(11.0);
    let cta_w = (w::measure(painter, action, &cta_font) + 22.0).clamp(88.0, 156.0);
    let cta = Rect::from_min_size(
        Pos2::new(rect.right() - cta_w, vy - 13.0),
        Vec2::new(cta_w, 26.0),
    );
    let detail_x = rect.left() + vw + 12.0;
    let detail_max = (cta.left() - 10.0 - detail_x).max(0.0);
    if detail_max > 40.0 {
        painter.text(
            Pos2::new(detail_x, vy + 1.0),
            Align2::LEFT_CENTER,
            w::fit_text(painter, detail_line, &theme::sans(11.0), detail_max),
            theme::sans(11.0),
            theme::dim(),
        );
    }
    draw_triage_button(
        ui,
        painter,
        cta,
        action,
        verdict_col,
        top,
        state,
        snap,
        verdict,
        "verdict-cta-compact",
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_triage_button(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    verdict_col: Color32,
    top: Option<&Finding>,
    state: &mut UiState,
    snap: &Snapshot,
    verdict: &str,
    id: &str,
) {
    let resp = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let hov = resp.hovered();
    let fill = theme::alpha(verdict_col, if hov { 46 } else { 22 });
    let border = theme::alpha(verdict_col, if hov { 220 } else { 150 });
    painter.rect_filled(rect, CornerRadius::same(4), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let font = if rect.height() < 27.0 {
        theme::sans_sb(11.0)
    } else {
        theme::sans_sb(11.5)
    };
    let fitted = w::fit_text(painter, label, &font, rect.width() - 18.0);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        fitted,
        font,
        theme::text(),
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let _ = resp.clone().on_hover_text(format!("{label} — open the top priority"));
    if resp.clicked() {
        match top {
            Some(f) => state.open_finding(f.id.clone(), false),
            None => dispatch_first_action(state, snap, verdict),
        }
    }
}

fn section_header(painter: &egui::Painter, rect: Rect, title: &str, meta: &str) -> Rect {
    painter.text(
        Pos2::new(rect.left(), rect.top()),
        Align2::LEFT_TOP,
        title,
        theme::sans_sb(13.5),
        theme::text(),
    );
    if !meta.is_empty() {
        let font = theme::sans(10.5);
        let fitted = w::fit_text(painter, meta, &font, (rect.width() - 138.0).max(40.0));
        let mw = w::measure(painter, &fitted, &font);
        painter.text(
            Pos2::new(rect.right() - mw, rect.top() + 2.0),
            Align2::LEFT_TOP,
            fitted,
            font,
            theme::faint(),
        );
    }
    let line_y = rect.top() + 26.0;
    painter.line_segment(
        [
            Pos2::new(rect.left(), line_y),
            Pos2::new(rect.right(), line_y),
        ],
        Stroke::new(1.0, theme::border()),
    );
    Rect::from_min_max(
        Pos2::new(rect.left(), line_y + 10.0),
        Pos2::new(rect.right(), rect.bottom()),
    )
}

fn draw_traffic_section(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let down_now = snap.totals.down_mbps;
    let up_now = snap.totals.up_mbps;
    let meta = format!(
        "{} · {} pkt/s",
        overview_window_label(state.time_window.secs()),
        w::compact_count(snap.capture.packet_rate.round().max(0.0) as u64)
    );
    let content = section_header(painter, rect, "Traffic", &meta);
    if content.height() < 40.0 {
        return;
    }
    let mut lx = content.left();
    let ly = content.top();
    let tight = content.width() < 390.0;
    match state.overview_chart {
        OverviewChartMode::Throughput => {
            let dn_lbl = if tight {
                format!("↓ {}", w::mbps(down_now))
            } else {
                format!("Down {} Mbps", w::mbps(down_now))
            };
            let up_lbl = if tight {
                format!("↑ {}", w::mbps(up_now))
            } else {
                format!("Up {} Mbps", w::mbps(up_now))
            };
            let lfont = if tight { theme::data_md(10.0) } else { theme::sans_md(11.0) };
            lx += draw_line_legend(painter, Pos2::new(lx, ly + 6.0), theme::download(), &dn_lbl, lfont.clone())
                + if tight { 10.0 } else { 16.0 };
            draw_line_legend(painter, Pos2::new(lx, ly + 6.0), theme::upload(), &up_lbl, lfont);
        }
        OverviewChartMode::Classes => {
            painter.text(
                Pos2::new(lx, ly + 6.0),
                Align2::LEFT_CENTER,
                "Stacked by class (Mbps)",
                theme::sans_md(10.5),
                theme::dim(),
            );
        }
        OverviewChartMode::Packets => {
            painter.text(
                Pos2::new(lx, ly + 6.0),
                Align2::LEFT_CENTER,
                "Packet cadence (pkt/s) · peak & baseline",
                theme::sans_md(10.5),
                theme::dim(),
            );
        }
    }
    // 3-mode selector: Down/Up · Classes · Packets + jump to Patterns.
    let modes = [
        (OverviewChartMode::Throughput, "Down/Up"),
        (OverviewChartMode::Classes, "Classes"),
        (OverviewChartMode::Packets, "Packets"),
    ];
    let seg_w = if content.width() < 420.0 { 48.0 } else { 54.0 };
    let tog_w = seg_w * modes.len() as f32;
    let tog_rect = Rect::from_min_size(
        Pos2::new(content.right() - tog_w, ly - 3.0),
        Vec2::new(tog_w, 18.0),
    );
    for (idx, (mode, lbl)) in modes.iter().enumerate() {
        let active = state.overview_chart == *mode;
        let br = Rect::from_min_size(
            Pos2::new(tog_rect.left() + idx as f32 * seg_w, tog_rect.top()),
            Vec2::new(seg_w, 18.0),
        );
        let resp = ui.interact(br, ui.scope_id().with(("ov_chart_mode", idx)), Sense::click());
        painter.rect_filled(
            br,
            CornerRadius::same(2),
            if active {
                theme::alpha(theme::accent(), 34)
            } else {
                theme::panel2()
            },
        );
        painter.rect_stroke(
            br,
            CornerRadius::same(2),
            Stroke::new(1.0, if active { theme::accent() } else { theme::border() }),
            StrokeKind::Inside,
        );
        painter.text(
            br.center(),
            Align2::CENTER_CENTER,
            *lbl,
            theme::sans_md(9.5),
            if active { theme::accent() } else { theme::dim() },
        );
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.clicked() {
            state.overview_chart = *mode;
        }
    }
    let mut jump_right = tog_rect.left() - 8.0;
    if !snap.patterns.is_empty() && content.width() > 440.0 {
        let pat_txt = format!("{} patterns →", snap.patterns.len());
        let pw = w::measure(painter, &pat_txt, &theme::sans_md(9.5)) + 12.0;
        let pr = Rect::from_min_size(Pos2::new(jump_right - pw, ly - 3.0), Vec2::new(pw, 18.0));
        let resp = ui.interact(pr, ui.scope_id().with("ov_open_patterns"), Sense::click());
        painter.rect_filled(pr, CornerRadius::same(2), if resp.hovered() { theme::raised() } else { theme::panel2() });
        painter.rect_stroke(pr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(pr.center(), Align2::CENTER_CENTER, pat_txt, theme::sans_md(9.5), theme::info());
        if resp.hovered() { ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand); }
        if resp.clicked() { state.view = View::Patterns; }
        jump_right = pr.left() - 6.0;
    }
    if content.width() > 540.0 {
        let dtxt = "Dashboards →";
        let dw = w::measure(painter, dtxt, &theme::sans_md(9.5)) + 12.0;
        let dr = Rect::from_min_size(Pos2::new(jump_right - dw, ly - 3.0), Vec2::new(dw, 18.0));
        let resp = ui.interact(dr, ui.scope_id().with("ov_open_dashboards"), Sense::click());
        painter.rect_filled(dr, CornerRadius::same(2), if resp.hovered() { theme::raised() } else { theme::panel2() });
        painter.rect_stroke(dr, CornerRadius::same(2), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        painter.text(dr.center(), Align2::CENTER_CENTER, dtxt, theme::sans_md(9.5), theme::accent());
        if resp.hovered() { ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand); }
        if resp.clicked() { state.view = View::Dashboards; }
    }

    let win_secs = state.time_window.secs();
    let traffic_slice = charts::slice_window(&snap.traffic_history, snap.now, win_secs, |s| s.t);
    let class_slice = charts::slice_window(&snap.class_history, snap.now, win_secs, |s| s.t);
    let span_secs = if win_secs == 0 {
        (traffic_slice.len().saturating_sub(1)).max(1) as f32
    } else {
        win_secs as f32
    };
    let chart_area =
        Rect::from_min_max(Pos2::new(content.left(), content.top() + 22.0), content.max);
    match state.overview_chart {
        OverviewChartMode::Throughput => {
            charts::throughput_oscilloscope(
                ui,
                painter,
                chart_area,
                traffic_slice,
                &snap.events,
                snap.now,
                span_secs,
                "ov_throughput",
            );
        }
        OverviewChartMode::Classes => {
            charts::stacked_class_chart(
                ui,
                painter,
                chart_area,
                class_slice,
                &snap.class_totals,
            );
        }
        OverviewChartMode::Packets => {
            charts::packet_rate_chart(
                ui,
                painter,
                chart_area,
                traffic_slice,
                span_secs,
                "ov_pps_chart",
            );
        }
    }
}

fn draw_devices_section(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    if rect.height() < 76.0 || rect.width() < 200.0 {
        return;
    }
    let q = state.overview_search.trim().to_owned();
    let mut devices: Vec<&Device> = snap
        .devices
        .iter()
        .filter(|d| device_matches_overview_search(d, &state.device_label(d), &q))
        .collect();
    devices.sort_by(|a, b| {
        let ar = a.down_mbps + a.up_mbps;
        let br = b.down_mbps + b.up_mbps;
        br.partial_cmp(&ar)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.risk
                    .partial_cmp(&a.risk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.ip.cmp(&b.ip))
    });
    let meta_lbl = if q.is_empty() {
        format!("{} known · by current rate", devices.len())
    } else {
        format!("{} of {} matching", devices.len(), snap.devices.len())
    };
    let content = section_header(painter, rect, "Devices", &meta_lbl);
    if rect.width() >= 380.0 {
        let sw = (rect.width() * 0.24).clamp(118.0, 178.0);
        let sx = rect.left() + 72.0;
        let sr = Rect::from_min_size(Pos2::new(sx, rect.top() + 1.0), Vec2::new(sw, 22.0));
        search_box(ui, sr, &mut state.overview_search, "Filter devices…", &mut state.focus_overview_search);
        if !state.overview_search.is_empty() && sx + sw + 92.0 < rect.right() - 120.0 {
            let cr = Rect::from_min_size(Pos2::new(sr.right() + 6.0, rect.top() + 1.0), Vec2::new(82.0, 22.0));
            if w::clear_filters_button(ui, painter, cr, "ov_clear_dev_search") {
                state.overview_search.clear();
            }
        }
    }
    if content.height() < 28.0 {
        return;
    }
    if devices.is_empty() {
        if q.is_empty() {
            w::empty_state(painter, content, "No devices yet", "Autonomous scan runs automatically on startup");
        } else {
            w::empty_state(painter, content, "No devices match filter", "Clear the search box to show all hosts");
        }
        return;
    }

    let reserve_more = if devices.len() > ((content.height() / 30.0).floor() as usize).max(1) {
        16.0
    } else {
        4.0
    };
    let usable_h = (content.height() - reserve_more).max(20.0);
    let max_rows = ((usable_h / 27.0).floor() as usize).clamp(1, 14);
    let n = devices.len().min(max_rows);
    let row_h = (usable_h / n as f32).clamp(27.0, 42.0);
    let mut shown = 0usize;
    for (idx, d) in devices.iter().take(n).enumerate() {
        let row = Rect::from_min_size(
            Pos2::new(content.left(), content.top() + idx as f32 * row_h),
            Vec2::new(content.width(), row_h),
        );
        if row.bottom() > content.bottom() + 1.0 {
            break;
        }
        let resp = ui.interact(row, ui.scope_id().with(("ov-dev", idx)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(row, CornerRadius::same(2), theme::alpha(theme::raised(), 150));
        }
        let cy = row.center().y;
        let rcol = theme::risk_color(d.risk_level);
        let risk_w = 78.0;
        let up_w = 60.0;
        let down_w = 58.0;
        let spark_w = if row.width() > 540.0 { 64.0 } else { 0.0 };
        let fixed = risk_w + up_w + down_w + spark_w + 26.0;
        let name_w = (row.width() - fixed).max(60.0);
        let name = state.device_label(d);
        let name_font = theme::sans_sb(12.0);
        let ip_txt = d.ip.to_string();
        let ip_font = theme::data(10.0);
        let ip_w = w::measure(painter, &ip_txt, &ip_font);
        let fitted = w::fit_text(
            painter,
            &name,
            &name_font,
            (name_w - ip_w - 12.0).max(40.0),
        );
        let nw = w::measure(painter, &fitted, &name_font);
        painter.text(
            Pos2::new(row.left() + 2.0, cy),
            Align2::LEFT_CENTER,
            fitted,
            name_font,
            theme::text(),
        );
        let ip_x = row.left() + 2.0 + nw + 9.0;
        if ip_x + ip_w < row.left() + 2.0 + name_w {
            painter.text(
                Pos2::new(ip_x, cy + 0.5),
                Align2::LEFT_CENTER,
                ip_txt,
                ip_font,
                theme::faint(),
            );
        }
        let up_right = row.right() - risk_w;
        let down_right = up_right - up_w;
        if spark_w > 0.0 {
            let spark_rect = Rect::from_min_size(
                Pos2::new(down_right - down_w - spark_w - 6.0, cy - 9.0),
                Vec2::new(spark_w, 18.0),
            );
            let data: Vec<f32> = d
                .bandwidth_down
                .iter()
                .zip(d.bandwidth_up.iter())
                .map(|(a, b)| a + b)
                .collect();
            w::sparkline(painter, spark_rect, &data, theme::download());
        }
        painter.text(
            Pos2::new(down_right, cy),
            Align2::RIGHT_CENTER,
            format!("↓ {}", w::mbps(d.down_mbps)),
            theme::data_md(10.5),
            theme::download(),
        );
        painter.text(
            Pos2::new(up_right, cy),
            Align2::RIGHT_CENTER,
            format!("↑ {}", w::mbps(d.up_mbps)),
            theme::data_md(10.5),
            theme::upload(),
        );
        painter.text(
            Pos2::new(row.right(), cy),
            Align2::RIGHT_CENTER,
            d.risk_level.label(),
            theme::sans_md(10.0),
            rcol,
        );
        if idx + 1 < n {
            painter.line_segment(
                [
                    Pos2::new(row.left(), row.bottom()),
                    Pos2::new(row.right(), row.bottom()),
                ],
                Stroke::new(1.0, theme::alpha(theme::border(), 170)),
            );
        }
        if resp.clicked() {
            state.inspect(d.ip);
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        shown = idx + 1;
    }
    let more = devices.len().saturating_sub(shown);
    if more > 0 {
        painter.text(
            Pos2::new(content.right() - 2.0, content.bottom() - 2.0),
            Align2::RIGHT_BOTTOM,
            format!("+{more} more in Devices"),
            theme::sans(10.5),
            theme::faint(),
        );
    }
}

fn ranked_findings<'a>(snap: &'a Snapshot, state: &UiState) -> Vec<&'a Finding> {
    let mut findings: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !state.finding_muted(&f.id))
        .collect();
    findings.sort_by(|a, b| {
        b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
            b.last_seen
                .partial_cmp(&a.last_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    findings
}

fn matching_recommendation<'a>(
    snap: &'a Snapshot,
    f: &Finding,
) -> Option<&'a Recommendation> {
    let ip = f.device_ip?;
    snap.recommendations
        .iter()
        .filter(|r| r.device_ip == Some(ip))
        .min_by_key(|r| r.priority)
}

fn draw_attention_panel(
    ui: &mut Ui,
    painter: &egui::Painter,
    side: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    compact: bool,
) {
    painter.rect_filled(side, CornerRadius::same(4), theme::panel());
    painter.rect_stroke(
        side,
        CornerRadius::same(4),
        Stroke::new(1.0, theme::border()),
        StrokeKind::Inside,
    );
    let inner = side.shrink2(Vec2::new(16.0, 12.0));
    if inner.width() < 100.0 || inner.height() < 90.0 {
        return;
    }

    let findings = ranked_findings(snap, state);
    let muted_total = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id))
        .count();
    let mut meta_parts = Vec::new();
    meta_parts.push(format!("{} active", findings.len()));
    if muted_total > 0 {
        meta_parts.push(format!("{muted_total} muted"));
    }
    let meta = meta_parts.join(" · ");
    let content = section_header(painter, inner, "Needs attention", &meta);
    if content.height() < 30.0 {
        return;
    }

    let footer_h = if compact { 26.0 } else { 30.0 };
    let footer_rect = Rect::from_min_size(
        Pos2::new(inner.left(), inner.bottom() - footer_h),
        Vec2::new(inner.width(), footer_h),
    );
    let footer_label = if findings.is_empty() {
        "Open devices".to_owned()
    } else if compact {
        format!("All {} findings in Threats", findings.len())
    } else {
        format!("Open all {} findings in Threats", findings.len())
    };

    if findings.is_empty() {
        let c = Rect::from_min_max(
            Pos2::new(content.left(), content.top()),
            Pos2::new(content.right(), footer_rect.top() - 8.0),
        );
        painter.text(
            Pos2::new(c.center().x, c.center().y - 12.0),
            Align2::CENTER_CENTER,
            "No active findings",
            theme::sans_sb(12.5),
            theme::text(),
        );
        let empty_line = if muted_total > 0 && !snap.findings.is_empty() {
            format!("{muted_total} finding(s) muted — review them in Threats.")
        } else if snap.resolved_findings.is_empty() {
            "Devices look normal. Scan again to refresh discovery.".to_owned()
        } else {
            format!(
                "{} resolved this session — review them in Timeline.",
                snap.resolved_findings.len()
            )
        };
        let lines = w::wrap_two_lines(painter, &empty_line, &theme::sans(11.0), c.width() - 8.0);
        for (i, line) in lines.iter().enumerate() {
            painter.text(
                Pos2::new(c.center().x, c.center().y + 10.0 + i as f32 * 15.0),
                Align2::CENTER_CENTER,
                line,
                theme::sans(11.0),
                theme::faint(),
            );
        }
        draw_panel_footer(ui, painter, footer_rect, &footer_label, true, state, snap, "ov-footer");
        return;
    }

    if compact {
        let card = Rect::from_min_max(
            content.min,
            Pos2::new(content.right(), (footer_rect.top() - 8.0).max(content.top() + 40.0)),
        );
        draw_priority_card(ui, painter, card, snap, state, findings[0], true);
        let gap = 8.0;
        let open_w = ((footer_rect.width() - gap) * 0.50).floor();
        let open_rect =
            Rect::from_min_size(footer_rect.min, Vec2::new(open_w, footer_rect.height()));
        let all_rect = Rect::from_min_size(
            Pos2::new(footer_rect.left() + open_w + gap, footer_rect.top()),
            Vec2::new(footer_rect.width() - open_w - gap, footer_rect.height()),
        );
        if draw_footer_button(ui, painter, open_rect, "Open finding", "ov-open-priority") {
            state.open_finding(findings[0].id.clone(), false);
        }
        let all_label = format!("All {} findings", findings.len());
        if draw_footer_button(ui, painter, all_rect, &all_label, "ov-footer") {
            state.view = View::Threats;
            state.threat_search.clear();
            state.threat_severity = None;
            state.show_muted_findings = false;
        }
        let _ = (footer_label, snap);
        return;
    }

    let avail_bottom = footer_rect.top() - 10.0;
    let avail_h = (avail_bottom - content.top()).max(0.0);
    let priority_h = (avail_h * 0.32).clamp(130.0, 176.0);
    let card = Rect::from_min_size(content.min, Vec2::new(content.width(), priority_h));
    draw_priority_card(ui, painter, card, snap, state, findings[0], false);

    let rest_top = card.bottom() + 8.0;
    let rest_h = (avail_bottom - rest_top).max(0.0);
    let remaining = &findings[1..];
    let max_rows = ((rest_h / 72.0).floor() as usize).min(4);
    let n = remaining.len().min(max_rows);
    if n > 0 {
        let row_h = (rest_h / n as f32).min(98.0);
        for (idx, f) in remaining.iter().take(n).enumerate() {
            let row = Rect::from_min_size(
                Pos2::new(content.left(), rest_top + idx as f32 * row_h),
                Vec2::new(content.width(), row_h),
            );
            draw_compact_finding_row(
                ui,
                painter,
                row,
                snap,
                state,
                f,
                idx,
                idx + 1 == n,
            );
        }
    }
    draw_panel_footer(ui, painter, footer_rect, &footer_label, false, state, snap, "ov-footer");
}

fn draw_footer_button(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    id: &str,
) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let hov = resp.hovered();
    painter.rect_filled(
        rect,
        CornerRadius::same(4),
        if hov {
            theme::raised()
        } else {
            theme::panel2()
        },
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(
            1.0,
            if hov {
                theme::alpha(theme::accent(), 170)
            } else {
                theme::border()
            },
        ),
        StrokeKind::Inside,
    );
    painter.text(
        Pos2::new(rect.left() + 10.0, rect.center().y),
        Align2::LEFT_CENTER,
        w::fit_text(
            painter,
            label,
            &theme::sans_md(11.0),
            rect.width() - 18.0,
        ),
        theme::sans_md(11.0),
        if hov { theme::accent() } else { theme::dim() },
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

#[allow(clippy::too_many_arguments)]
fn draw_panel_footer(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    devices: bool,
    state: &mut UiState,
    snap: &Snapshot,
    id: &str,
) {
    if draw_footer_button(ui, painter, rect, label, id) {
        if devices {
            state.view = View::Devices;
            state.device_search.clear();
            state.device_filter = None;
        } else {
            state.view = View::Threats;
            state.threat_search.clear();
            state.threat_severity = None;
            state.show_muted_findings = false;
        }
        let _ = snap;
    }
}

fn draw_priority_card(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    f: &Finding,
    compact: bool,
) {
    let resp = ui.interact(rect, ui.scope_id().with("ov-priority"), Sense::click());
    let hov = resp.hovered();
    let sev = theme::severity_color(f.severity);
    painter.rect_filled(rect, CornerRadius::same(4), theme::panel2());
    painter.rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(
            1.0,
            if hov {
                theme::alpha(sev, 210)
            } else {
                theme::alpha(sev, 115)
            },
        ),
        StrokeKind::Inside,
    );

    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + 13.0, rect.top() + 11.0),
        Pos2::new(rect.right() - 12.0, rect.bottom() - 10.0),
    );
    let age_txt = w::age_from(f.last_seen, snap.now);
    let age_font = theme::data(10.0);
    let aw = w::measure(painter, &age_txt, &age_font);
    painter.text(
        Pos2::new(inner.right(), inner.top() + 6.0),
        Align2::RIGHT_CENTER,
        &age_txt,
        age_font,
        theme::dim(),
    );
    let sev_font = theme::sans_md(10.5);
    painter.text(
        Pos2::new(inner.left(), inner.top() + 6.0),
        Align2::LEFT_CENTER,
        f.severity.label(),
        sev_font.clone(),
        sev,
    );
    let sw = w::measure(painter, f.severity.label(), &sev_font);
    let cat = f.category.replace('-', " ");
    if inner.width() > sw + aw + 80.0 && !cat.is_empty() {
        painter.text(
            Pos2::new(inner.left() + sw + 8.0, inner.top() + 6.5),
            Align2::LEFT_CENTER,
            w::fit_text(painter, &cat, &theme::sans(10.5), inner.width() - sw - aw - 20.0),
            theme::sans(10.5),
            theme::faint(),
        );
    }

    let mut y = inner.top() + 18.0;
    let title_font = if compact {
        theme::sans_sb(12.5)
    } else {
        theme::sans_sb(13.2)
    };
    let title_lines = w::wrap_two_lines(painter, &f.title, &title_font, inner.width());
    for (i, line) in title_lines.iter().take(2).enumerate() {
        if y + 15.0 > inner.bottom() {
            break;
        }
        painter.text(
            Pos2::new(inner.left(), y + 7.0),
            Align2::LEFT_CENTER,
            line,
            title_font.clone(),
            theme::text(),
        );
        y += 17.0;
        let _ = i;
    }
    y += 2.0;

    let detail = finding_evidence(snap, state, f);
    let ev_font = theme::sans(11.0);
    let ev_lines = w::wrap_lines(painter, &detail, &ev_font, inner.width(), if compact { 5 } else { 2 });
    let ev_step = if compact { 13.5 } else { 15.0 };
    for line in ev_lines.iter() {
        if y + ev_step - if compact { 1.0 } else { 0.0 } > inner.bottom() - 4.0 {
            break;
        }
        painter.text(
            Pos2::new(inner.left(), y + if compact { 6.0 } else { 7.0 }),
            Align2::LEFT_CENTER,
            line,
            ev_font.clone(),
            theme::dim(),
        );
        y += ev_step;
    }
    y += if compact { 4.0 } else { 6.0 };

    if !compact {
        if let Some(rec) = matching_recommendation(snap, f) {
            if y + 16.0 <= inner.bottom() {
                painter.text(
                    Pos2::new(inner.left(), y + 6.0),
                    Align2::LEFT_CENTER,
                    "Do next",
                    theme::sans_md(10.0),
                    theme::accent(),
                );
                y += 14.0;
                let rec_font = theme::sans(11.2);
                let rec_lines = w::wrap_two_lines(painter, &rec.body, &rec_font, inner.width());
                for line in rec_lines.iter().take(2) {
                    if y + 14.0 > inner.bottom() - 2.0 {
                        break;
                    }
                    painter.text(
                        Pos2::new(inner.left(), y + 7.0),
                        Align2::LEFT_CENTER,
                        line,
                        rec_font.clone(),
                        theme::text(),
                    );
                    y += 15.0;
                }
            }
        }
    }

    if !compact && y + 12.0 <= inner.bottom() + 2.0 {
        painter.text(
            Pos2::new(inner.right(), inner.bottom() - 3.0),
            Align2::RIGHT_CENTER,
            "Open finding",
            theme::sans_md(10.5),
            if hov { theme::accent() } else { theme::faint() },
        );
    }
    let _ = resp
        .clone()
        .on_hover_text(format!("{}\n\nClick to open in Threats", detail));
    if resp.clicked() {
        state.open_finding(f.id.clone(), false);
    }
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_compact_finding_row(
    ui: &mut Ui,
    painter: &egui::Painter,
    row: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    f: &Finding,
    idx: usize,
    last: bool,
) {
    let resp = ui.interact(row, ui.scope_id().with(("ov-finding", idx)), Sense::click());
    let hov = resp.hovered();
    if hov {
        painter.rect_filled(row, CornerRadius::same(2), theme::alpha(theme::raised(), 150));
    }
    let sev_col = theme::severity_color(f.severity);
    let age_txt = w::age_from(f.last_seen, snap.now);
    let age_font = theme::data(10.0);
    let aw = w::measure(painter, &age_txt, &age_font);
    painter.text(
        Pos2::new(row.right() - 2.0, row.top() + 12.0),
        Align2::RIGHT_CENTER,
        &age_txt,
        age_font,
        theme::dim(),
    );
    let sev_font = theme::sans_md(10.5);
    painter.text(
        Pos2::new(row.left() + 2.0, row.top() + 12.0),
        Align2::LEFT_CENTER,
        f.severity.label(),
        sev_font.clone(),
        sev_col,
    );
    let sw = w::measure(painter, f.severity.label(), &sev_font);
    let cat = f.category.replace('-', " ");
    if !cat.is_empty() && row.width() > sw + aw + 76.0 {
        painter.text(
            Pos2::new(row.left() + sw + 8.0, row.top() + 12.5),
            Align2::LEFT_CENTER,
            w::fit_text(
                painter,
                &cat,
                &theme::sans(10.5),
                row.width() - sw - aw - 20.0,
            ),
            theme::sans(10.5),
            theme::faint(),
        );
    }

    let mut y = row.top() + 25.0;
    let title_font = theme::sans_sb(12.2);
    let title_lines = w::wrap_two_lines(painter, &f.title, &title_font, row.width() - 4.0);
    for line in title_lines.iter().take(2) {
        if y + 14.0 > row.bottom() - 3.0 {
            break;
        }
        painter.text(
            Pos2::new(row.left() + 2.0, y + 7.0),
            Align2::LEFT_CENTER,
            line,
            title_font.clone(),
            theme::text(),
        );
        y += 16.0;
    }
    y += 2.0;
    let detail = finding_evidence(snap, state, f);
    let ev_font = theme::sans(10.8);
    let ev_lines = w::wrap_two_lines(painter, &detail, &ev_font, row.width() - 4.0);
    for line in ev_lines.iter().take(2) {
        if y + 14.0 > row.bottom() - 5.0 {
            break;
        }
        painter.text(
            Pos2::new(row.left() + 2.0, y + 7.0),
            Align2::LEFT_CENTER,
            line,
            ev_font.clone(),
            theme::dim(),
        );
        y += 15.0;
    }

    if !last {
        painter.line_segment(
            [
                Pos2::new(row.left(), row.bottom()),
                Pos2::new(row.right(), row.bottom()),
            ],
            Stroke::new(1.0, theme::alpha(theme::border(), 170)),
        );
    }
    let _ = resp
        .clone()
        .on_hover_text(format!("Open “{}” in Threats", f.title));
    if resp.clicked() {
        state.open_finding(f.id.clone(), false);
    }
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

fn overview_window_label(secs: u16) -> String {
    if secs == 0 {
        "full session".to_owned()
    } else if secs.is_multiple_of(60) {
        format!("last {}m", secs / 60)
    } else {
        format!("last {secs}s")
    }
}

fn device_matches_overview_search(d: &Device, label: &str, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    label.to_ascii_lowercase().contains(&q)
        || d.hostname.as_deref().is_some_and(|h| h.to_ascii_lowercase().contains(&q))
        || d.ip.to_string().contains(&q)
        || d.device_type.to_ascii_lowercase().contains(&q)
        || d.vendor.as_deref().is_some_and(|v| v.to_ascii_lowercase().contains(&q))
        || d.risk_level.label().to_ascii_lowercase().contains(&q)
}

fn draw_line_legend(
    painter: &egui::Painter,
    pos: Pos2,
    color: Color32,
    label: &str,
    font: egui::FontId,
) -> f32 {
    painter.line_segment(
        [Pos2::new(pos.x, pos.y), Pos2::new(pos.x + 12.0, pos.y)],
        Stroke::new(2.0, color),
    );
    let tx = pos.x + 17.0;
    painter.text(Pos2::new(tx, pos.y), Align2::LEFT_CENTER, label, font.clone(), color);
    17.0 + w::measure(painter, label, &font)
}

#[cfg(test)]
mod tests {
    use super::*;
    use np_core::model::Totals;

    fn totals(risk_critical: usize, risk_suspicious: usize, risk_watch: usize) -> Totals {
        Totals {
            risk_critical,
            risk_suspicious,
            risk_watch,
            ..Default::default()
        }
    }

    #[test]
    fn verdict_counts_active_critical_and_high_separately() {
        let t = totals(0, 0, 0);
        let (label, _c, detail) = verdict_for(&t, 1, 2, 3, "");
        assert_eq!(label, "Act now");
        assert!(detail.contains("1 critical finding · 2 high findings"), "{detail}");
    }

    #[test]
    fn verdict_device_risk_without_active_critical_explains_urgency() {
        let t = totals(1, 0, 0);
        let (label, _c, detail) = verdict_for(&t, 0, 0, 0, "");
        assert_eq!(label, "Act now");
        assert!(detail.contains("critical device risk"), "{detail}");
    }

    #[test]
    fn verdict_all_muted_critical_with_device_risk_still_act_now() {
        let t = totals(1, 0, 0);
        let (label, _c, detail) = verdict_for(&t, 0, 0, 0, " · 2 muted");
        assert_eq!(label, "Act now");
        assert!(detail.contains("muted"), "{detail}");
    }

    #[test]
    fn verdict_medium_only_shows_check_with_counts() {
        let t = totals(0, 1, 2);
        let (label, _c, detail) = verdict_for(&t, 0, 0, 1, "");
        assert_eq!(label, "Check");
        assert!(detail.contains("1 suspicious device · 1 finding"), "{detail}");
    }

    #[test]
    fn verdict_watch_and_all_clear() {
        let t = totals(0, 0, 3);
        let (label, _c, _d) = verdict_for(&t, 0, 0, 0, "");
        assert_eq!(label, "Watch");
        let t2 = totals(0, 0, 0);
        let (label2, _c2, d2) = verdict_for(&t2, 0, 0, 0, "");
        assert_eq!(label2, "All clear");
        assert!(d2.contains("No active findings"));
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::*;
    use np_core::model::Totals;

    fn totals(risk_critical: usize, risk_suspicious: usize, risk_watch: usize) -> Totals {
        Totals { risk_critical, risk_suspicious, risk_watch, ..Default::default() }
    }

    #[test]
    fn combined_device_risk_with_medium_findings_precedence() {
        let t = totals(1, 0, 0);
        let (label, _c, detail) = verdict_for(&t, 0, 0, 2, "");
        assert_eq!(label, "Act now");
        assert!(detail.contains("critical device risk"), "{detail}");
        assert!(!detail.contains("finding"), "{detail}");
    }

    #[test]
    fn muted_singular_and_plural_notes() {
        let t = totals(0, 0, 0);
        let (l, _c, d) = verdict_for(&t, 0, 1, 1, " · 1 muted finding");
        assert_eq!(l, "Act now");
        assert!(d.contains("1 muted finding"), "{d}");
        let t2 = totals(0, 1, 0);
        let (l2, _c2, d2) = verdict_for(&t2, 0, 0, 0, " · 2 muted findings");
        assert_eq!(l2, "Check");
        assert!(d2.contains("1 suspicious device · 2 muted findings"), "{d2}");
        let t3 = totals(0, 0, 0);
        let (l3, _c3, d3) = verdict_for(&t3, 0, 0, 0, " · 2 muted findings");
        assert_eq!(l3, "All clear");
        assert!(d3.contains("No active findings · 2 muted findings"), "{d3}");
    }

    #[test]
    fn zero_counts_omit_wording_noise() {
        let t = totals(0, 0, 0);
        let (l, _c, d) = verdict_for(&t, 0, 2, 2, "");
        assert_eq!(l, "Act now");
        assert!(!d.contains("0 critical"), "{d}");
        assert_eq!(d.as_str(), "2 high findings");
        let t2 = totals(0, 0, 0);
        let (l2, _c2, d2) = verdict_for(&t2, 0, 0, 1, "");
        assert_eq!(l2, "Check");
        assert!(!d2.contains("0 suspicious"), "{d2}");
        assert_eq!(d2.as_str(), "1 finding");
    }
}

#[cfg(test)]
mod count_tests {
    use super::*;
    use np_core::model::{Finding, Severity, Snapshot};

    fn finding(id: &str, sev: Severity) -> Finding {
        Finding { id: id.to_owned(), severity: sev, ..Default::default() }
    }

    #[test]
    fn count_severities_mixed_active_and_muted() {
        let snap = Snapshot {
            findings: vec![
                finding("a", Severity::Critical),
                finding("b", Severity::High),
                finding("c", Severity::Medium),
                finding("d", Severity::Low),
                finding("e", Severity::Critical),
            ],
            ..Default::default()
        };
        let mut state = UiState::default();
        state.profile.set_finding_muted("e", true);
        let (crit, high, active, muted) = count_severities(&snap, &state);
        assert_eq!((crit, high, active, muted), (1, 1, 4, 1));
        let state2 = UiState::default();
        let (c2, h2, a2, m2) = count_severities(&snap, &state2);
        assert_eq!((c2, h2, a2, m2), (2, 1, 5, 0));
    }

    #[test]
    fn overview_window_label_and_device_search_behave_cleanly() {
        assert_eq!(overview_window_label(0), "full session");
        assert_eq!(overview_window_label(60), "last 1m");
        assert_eq!(overview_window_label(300), "last 5m");
        assert_eq!(overview_window_label(600), "last 10m");
        let d = Device {
            ip: std::net::Ipv4Addr::new(192, 168, 140, 201),
            hostname: Some("IPC-001".to_owned()),
            device_type: "camera".to_owned(),
            vendor: Some("Hikvision".to_owned()),
            risk_level: np_core::model::RiskLevel::Critical,
            ..Device::default()
        };
        assert!(device_matches_overview_search(&d, "Front Cam", ""));
        assert!(device_matches_overview_search(&d, "Front Cam", "front"));
        assert!(device_matches_overview_search(&d, "Front Cam", "140.201"));
        assert!(device_matches_overview_search(&d, "Front Cam", "camera"));
        assert!(device_matches_overview_search(&d, "Front Cam", "critical"));
        assert!(!device_matches_overview_search(&d, "Front Cam", "printer"));
    }
}
