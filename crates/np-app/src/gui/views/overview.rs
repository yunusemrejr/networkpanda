use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, UiState, View};
use eframe::egui::{self, Align2, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use np_core::model::{Device, Finding, Snapshot};

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 320.0 || area.height() < 200.0 {
        return;
    }

    // ---- Instrument strip: real totals, no cards ----
    let vitals_h = 78.0_f32.min(area.height() * 0.25);
    draw_vitals(
        &painter,
        Rect::from_min_size(area.min, Vec2::new(area.width(), vitals_h)),
        snap,
        state,
    );

    let main_top = area.top() + vitals_h + 14.0;
    let main_h = (area.bottom() - main_top).max(120.0);
    let gap = 24.0;
    let left_w = ((area.width() - gap) * 0.62).floor();
    let right_x = area.left() + left_w + gap;

    // ---- Left: open traffic plot and device ledger ----
    let chart_h = (main_h * 0.47).clamp(170.0, 320.0);
    let chart_rect =
        Rect::from_min_size(Pos2::new(area.left(), main_top), Vec2::new(left_w, chart_h));
    draw_traffic_section(&painter, chart_rect, snap);

    let dev_top = chart_rect.bottom() + 16.0;
    let dev_rect = Rect::from_min_max(
        Pos2::new(area.left(), dev_top),
        Pos2::new(area.left() + left_w, area.bottom()),
    );
    draw_devices_section(ui, &painter, dev_rect, snap, state);

    // ---- Right: ruled attention ledger ----
    let side = Rect::from_min_max(
        Pos2::new(right_x, main_top - 8.0),
        Pos2::new(area.right(), area.bottom()),
    );
    painter.rect_filled(side, egui::CornerRadius::ZERO, theme::PANEL);
    painter.line_segment(
        [side.left_top(), side.left_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.line_segment(
        [side.right_top(), side.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.line_segment(
        [side.left_top(), side.right_top()],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.line_segment(
        [side.left_bottom(), side.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    let inner = side.shrink2(Vec2::new(16.0, 12.0));
    if inner.width() < 100.0 || inner.height() < 120.0 {
        return;
    }
    let findings_h = (inner.height() * 0.58).floor();
    let f_rect = Rect::from_min_size(inner.min, Vec2::new(inner.width(), findings_h));
    draw_findings_section(ui, &painter, f_rect, snap, state);

    let rec_top = f_rect.bottom() + 10.0;
    let r_rect = Rect::from_min_max(
        Pos2::new(inner.left(), rec_top),
        Pos2::new(inner.right(), inner.bottom()),
    );
    draw_actions_section(ui, &painter, r_rect, snap, state);
}

fn draw_vitals(painter: &egui::Painter, rect: Rect, snap: &Snapshot, state: &UiState) {
    painter.line_segment(
        [rect.left_top(), rect.right_top()],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );

    let t = &snap.totals;
    let flagged = t.risk_critical + t.risk_suspicious;
    let down_now = t.down_mbps;
    let up_now = t.up_mbps;
    let session_down: u64 = snap.devices.iter().map(|d| d.bytes_down).sum();
    let session_up: u64 = snap.devices.iter().map(|d| d.bytes_up).sum();
    let down_hist: Vec<f32> = snap.traffic_history.iter().map(|s| s.down_mbps).collect();
    let up_hist: Vec<f32> = snap.traffic_history.iter().map(|s| s.up_mbps).collect();
    let muted = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id))
        .count();
    let active: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !state.finding_muted(&f.id))
        .collect();
    let high_active = active
        .iter()
        .filter(|f| {
            matches!(
                f.severity,
                np_core::model::Severity::High | np_core::model::Severity::Critical
            )
        })
        .count();
    let active_count = active.len();
    let mute_note = if muted > 0 {
        format!(" · {muted} muted")
    } else {
        String::new()
    };

    let (verdict, verdict_col, verdict_detail) = if t.risk_critical > 0 || high_active > 0 {
        (
            "Act now",
            theme::RED,
            format!(
                "{} critical · {} high findings{}",
                t.risk_critical, high_active, mute_note
            ),
        )
    } else if flagged > 0 || active_count > 0 {
        (
            "Check",
            theme::AMBER,
            format!(
                "{} suspicious · {} findings{}",
                t.risk_suspicious, active_count, mute_note
            ),
        )
    } else if t.risk_watch > 0 {
        (
            "Watch",
            theme::CYAN,
            format!("{} devices to glance at{}", t.risk_watch, mute_note),
        )
    } else {
        (
            "All clear",
            theme::LIME,
            format!("No active findings{}", mute_note),
        )
    };

    let widths = [0.21, 0.22, 0.21, 0.36];
    let mut x = rect.left() + 4.0;
    let usable = rect.width() - 8.0;
    let cy = rect.center().y;
    for (i, &cwf) in widths.iter().enumerate() {
        let cw = usable * cwf;
        if i > 0 {
            painter.line_segment(
                [
                    Pos2::new(x - 8.0, rect.top() + 14.0),
                    Pos2::new(x - 8.0, rect.bottom() - 14.0),
                ],
                Stroke::new(1.0, theme::BORDER),
            );
        }
        match i {
            0 => {
                painter.text(
                    Pos2::new(x, cy - 25.0),
                    Align2::LEFT_CENTER,
                    "Devices",
                    theme::sans_md(11.0),
                    theme::DIM,
                );
                painter.text(
                    Pos2::new(x, cy + 1.0),
                    Align2::LEFT_CENTER,
                    t.devices.to_string(),
                    theme::display(28.0),
                    theme::TEXT,
                );
                painter.text(
                    Pos2::new(x, cy + 25.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!("{} online · {} flagged", t.online, flagged),
                        &theme::sans(11.0),
                        cw - 14.0,
                    ),
                    theme::sans(11.0),
                    theme::DIM,
                );
            }
            1 | 2 => {
                let (label, value, col, session, hist) = if i == 1 {
                    ("Down", down_now, theme::CYAN, session_down, &down_hist)
                } else {
                    ("Up", up_now, theme::MAGENTA, session_up, &up_hist)
                };
                painter.text(
                    Pos2::new(x, cy - 25.0),
                    Align2::LEFT_CENTER,
                    label,
                    theme::sans_md(11.0),
                    theme::DIM,
                );
                let val = w::mbps(value);
                painter.text(
                    Pos2::new(x, cy + 1.0),
                    Align2::LEFT_CENTER,
                    &val,
                    theme::display(28.0),
                    col,
                );
                let vw = w::measure(painter, &val, &theme::display(28.0));
                painter.text(
                    Pos2::new(x + vw + 6.0, cy + 8.0),
                    Align2::LEFT_CENTER,
                    "Mbps".to_owned(),
                    theme::sans(10.5),
                    theme::FAINT,
                );
                let spark_w = (cw - 96.0).clamp(28.0, 92.0);
                if vw + 72.0 + spark_w < cw - 10.0 && hist.len() >= 2 {
                    let spark = Rect::from_min_size(
                        Pos2::new(x + vw + 70.0, cy - 4.0),
                        Vec2::new(spark_w, 20.0),
                    );
                    w::sparkline(painter, spark, hist, col);
                }
                painter.text(
                    Pos2::new(x, cy + 25.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(
                        painter,
                        &format!("{} this session", w::human_bytes(session)),
                        &theme::sans(11.0),
                        cw - 14.0,
                    ),
                    theme::sans(11.0),
                    theme::DIM,
                );
            }
            _ => {
                painter.text(
                    Pos2::new(x, cy - 25.0),
                    Align2::LEFT_CENTER,
                    "Verdict",
                    theme::sans_md(11.0),
                    theme::DIM,
                );
                painter.text(
                    Pos2::new(x, cy + 1.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, verdict, &theme::display(25.0), cw - 12.0),
                    theme::display(25.0),
                    verdict_col,
                );
                painter.text(
                    Pos2::new(x, cy + 25.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, &verdict_detail, &theme::sans(11.0), cw - 12.0),
                    theme::sans(11.0),
                    theme::DIM,
                );
            }
        }
        x += cw;
    }
}

fn section_header(painter: &egui::Painter, rect: Rect, title: &str, meta: &str) -> Rect {
    painter.text(
        Pos2::new(rect.left(), rect.top()),
        Align2::LEFT_TOP,
        title,
        theme::sans_sb(14.0),
        theme::TEXT,
    );
    if !meta.is_empty() {
        let font = theme::sans(11.0);
        let fitted = w::fit_text(painter, meta, &font, (rect.width() - 150.0).max(60.0));
        let mw = w::measure(painter, &fitted, &font);
        painter.text(
            Pos2::new(rect.right() - mw, rect.top() + 2.0),
            Align2::LEFT_TOP,
            fitted,
            font,
            theme::FAINT,
        );
    }
    let line_y = rect.top() + 27.0;
    painter.line_segment(
        [
            Pos2::new(rect.left(), line_y),
            Pos2::new(rect.right(), line_y),
        ],
        Stroke::new(1.0, theme::BORDER),
    );
    Rect::from_min_max(
        Pos2::new(rect.left(), line_y + 9.0),
        Pos2::new(rect.right(), rect.bottom()),
    )
}

fn draw_traffic_section(painter: &egui::Painter, rect: Rect, snap: &Snapshot) {
    let down_now = snap.totals.down_mbps;
    let up_now = snap.totals.up_mbps;
    let meta = format!(
        "last 2 min · {} pkt/s",
        w::compact_count(snap.capture.packet_rate.round().max(0.0) as u64)
    );
    let content = section_header(painter, rect, "Traffic", &meta);
    if content.height() < 40.0 {
        return;
    }
    let mut lx = content.left();
    let ly = content.top();
    lx += w::legend_item(
        painter,
        Pos2::new(lx, ly),
        theme::CYAN,
        &format!("Down {} Mbps", w::mbps(down_now)),
        theme::sans_md(11.0),
        theme::CYAN,
    ) + 18.0;
    w::legend_item(
        painter,
        Pos2::new(lx, ly),
        theme::MAGENTA,
        &format!("Up {} Mbps", w::mbps(up_now)),
        theme::sans_md(11.0),
        theme::MAGENTA,
    );

    let chart_area =
        Rect::from_min_max(Pos2::new(content.left(), content.top() + 20.0), content.max);
    let down: Vec<f32> = snap.traffic_history.iter().map(|s| s.down_mbps).collect();
    let up: Vec<f32> = snap.traffic_history.iter().map(|s| s.up_mbps).collect();
    let down_series = vec![down];
    let up_series = vec![up];
    w::bandwidth_chart(
        painter,
        chart_area,
        &w::BandwidthChart {
            down: &down_series,
            up: &up_series,
            seconds: 120.0,
            empty_msg: "Waiting for traffic on this interface…",
        },
    );
}

fn draw_devices_section(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    if rect.height() < 80.0 || rect.width() < 200.0 {
        return;
    }
    let mut devices: Vec<&Device> = snap.devices.iter().collect();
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
    let content = section_header(
        painter,
        rect,
        "Devices",
        &format!("{} known · by current rate", devices.len()),
    );
    if content.height() < 30.0 {
        return;
    }
    if devices.is_empty() {
        painter.text(
            content.center(),
            Align2::CENTER_CENTER,
            "No devices yet — run a network scan",
            theme::sans(12.0),
            theme::FAINT,
        );
        return;
    }
    let max_rows = ((content.height() / 30.0).floor() as usize).clamp(1, 12);
    let n = devices.len().min(max_rows);
    let row_h = (content.height() / n as f32).clamp(28.0, 44.0);
    let list_bottom = content.bottom() - 16.0;
    let mut shown = 0usize;
    for (idx, d) in devices.iter().take(n).enumerate() {
        let row = Rect::from_min_size(
            Pos2::new(content.left(), content.top() + idx as f32 * row_h),
            Vec2::new(content.width(), row_h),
        );
        if row.bottom() > list_bottom + 1.0 {
            shown = idx;
            break;
        }
        let resp = ui.interact(row, ui.scope_id().with(("ov-dev", idx)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(
                row,
                egui::CornerRadius::ZERO,
                theme::alpha(theme::DEEP, 160),
            );
        }
        let cy = row.center().y;
        let rcol = theme::risk_color(d.risk_level);
        status_dot(painter, Pos2::new(row.left() + 4.0, cy), rcol, false);
        let risk_w = 78.0;
        let up_w = 62.0;
        let down_w = 58.0;
        let spark_w = if row.width() > 560.0 { 76.0 } else { 0.0 };
        let fixed = risk_w + up_w + down_w + spark_w + 34.0;
        let name_w = (row.width() - fixed).max(60.0);
        let name = state.device_label(d);
        let name_font = theme::sans_sb(12.0);
        let fitted = w::fit_text(painter, &name, &name_font, name_w * 0.78);
        let nw = w::measure(painter, &fitted, &name_font);
        painter.text(
            Pos2::new(row.left() + 14.0, cy),
            Align2::LEFT_CENTER,
            fitted,
            name_font,
            theme::TEXT,
        );
        let ip_txt = d.ip.to_string();
        let ip_font = theme::sans(11.0);
        let ip_x = row.left() + 14.0 + nw + 8.0;
        if ip_x + 80.0 < row.left() + 14.0 + name_w {
            painter.text(
                Pos2::new(ip_x, cy + 0.5),
                Align2::LEFT_CENTER,
                w::fit_text(
                    painter,
                    &ip_txt,
                    &ip_font,
                    row.left() + 14.0 + name_w - ip_x,
                ),
                ip_font,
                theme::FAINT,
            );
        }
        let up_right = row.right() - risk_w;
        let down_right = up_right - up_w;
        if spark_w > 0.0 {
            let spark_rect = Rect::from_min_size(
                Pos2::new(down_right - down_w - spark_w - 8.0, cy - 9.0),
                Vec2::new(spark_w, 18.0),
            );
            let data: Vec<f32> = d
                .bandwidth_down
                .iter()
                .zip(d.bandwidth_up.iter())
                .map(|(a, b)| a + b)
                .collect();
            w::sparkline(painter, spark_rect, &data, theme::CYAN);
        }
        painter.text(
            Pos2::new(down_right, cy),
            Align2::RIGHT_CENTER,
            format!("↓ {}", w::mbps(d.down_mbps)),
            theme::sans_md(11.0),
            theme::CYAN,
        );
        painter.text(
            Pos2::new(up_right, cy),
            Align2::RIGHT_CENTER,
            format!("↑ {}", w::mbps(d.up_mbps)),
            theme::sans_md(11.0),
            theme::MAGENTA,
        );
        painter.text(
            Pos2::new(row.right(), cy),
            Align2::RIGHT_CENTER,
            d.risk_level.label(),
            theme::sans_md(10.5),
            rcol,
        );
        if idx + 1 < n {
            painter.line_segment(
                [
                    Pos2::new(row.left(), row.bottom()),
                    Pos2::new(row.right(), row.bottom()),
                ],
                Stroke::new(1.0, theme::alpha(theme::BORDER, 170)),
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
            Pos2::new(content.right() - 8.0, content.bottom() - 6.0),
            Align2::RIGHT_BOTTOM,
            format!("+{more} more"),
            theme::sans(10.5),
            theme::FAINT,
        );
    }
}

fn draw_findings_section(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let muted_total = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id))
        .count();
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
    let avail = (rect.height() - 27.0).max(0.0);
    let capacity = ((avail / 64.0).floor() as usize).clamp(1, 5);
    let planned = findings.len().min(capacity);
    let mut meta_parts = vec![if planned < findings.len() {
        format!("{planned} of {} active", findings.len())
    } else {
        format!("{} active", findings.len())
    }];
    if muted_total > 0 {
        meta_parts.push(format!("{muted_total} muted"));
    }
    let attention_meta = meta_parts.join(" · ");
    let content = section_header(painter, rect, "Needs attention", &attention_meta);
    if content.height() < 25.0 {
        return;
    }
    if findings.is_empty() {
        let c = content.center();
        status_dot(painter, Pos2::new(c.x, c.y - 16.0), theme::LIME, false);
        painter.text(
            Pos2::new(c.x, c.y + 2.0),
            Align2::CENTER_CENTER,
            "No active findings",
            theme::sans_sb(12.5),
            theme::TEXT,
        );
        let empty_line = if muted_total > 0 && !snap.findings.is_empty() {
            format!("{muted_total} finding(s) muted — review or unmute them in Threats.")
        } else if snap.resolved_findings.is_empty() {
            "Devices look normal. Scan again to refresh discovery.".to_owned()
        } else {
            format!(
                "{} resolved this session — review them in Timeline.",
                snap.resolved_findings.len()
            )
        };
        painter.text(
            Pos2::new(c.x, c.y + 20.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                painter,
                &empty_line,
                &theme::sans(11.0),
                content.width() - 10.0,
            ),
            theme::sans(11.0),
            theme::FAINT,
        );
        return;
    }
    if content.height() < 56.0 {
        return;
    }
    let n = findings.len().min(capacity).min(
        ((content.height() / 56.0).floor() as usize).max(1),
    );
    let row_h = (content.height() / n as f32).clamp(56.0, 84.0);
    for (idx, f) in findings.iter().take(n).enumerate() {
        let row = Rect::from_min_size(
            Pos2::new(content.left(), content.top() + idx as f32 * row_h),
            Vec2::new(content.width(), row_h),
        );
        if row.bottom() > content.bottom() + 1.0 {
            break;
        }
        let resp = ui.interact(row, ui.scope_id().with(("ov-finding", idx)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(
                row,
                egui::CornerRadius::ZERO,
                theme::alpha(theme::DEEP, 170),
            );
        }
        let sev_col = theme::severity_color(f.severity);
        let age_txt = w::age_from(f.last_seen, snap.now);
        let age_font = theme::sans(10.5);
        let aw = w::measure(painter, &age_txt, &age_font);
        painter.text(
            Pos2::new(row.right() - 4.0, row.top() + 12.0),
            Align2::RIGHT_CENTER,
            &age_txt,
            age_font,
            theme::FAINT,
        );
        let sev_txt = f.severity.label();
        let sev_font = theme::sans_md(10.5);
        let sw = w::measure(painter, sev_txt, &sev_font);
        painter.text(
            Pos2::new(row.left() + 2.0, row.top() + 12.0),
            Align2::LEFT_CENTER,
            sev_txt,
            sev_font,
            sev_col,
        );
        let tail_x = row.left() + 2.0 + sw + 10.0;
        let tail_max = (row.right() - 4.0 - aw - 8.0 - tail_x).max(20.0);
        let title_lines = w::wrap_two_lines(painter, &f.title, &theme::sans_sb(12.0), tail_max);
        let title_lines: Vec<String> = title_lines.into_iter().take(2).collect();
        for (li, line) in title_lines.iter().enumerate() {
            painter.text(
                Pos2::new(tail_x, row.top() + 12.0 + li as f32 * 14.0),
                Align2::LEFT_CENTER,
                line,
                theme::sans_sb(12.0),
                theme::TEXT,
            );
        }
        let detail_top = row.top() + 41.0;
        let dev_name = f
            .device_ip
            .and_then(|ip| snap.devices.iter().find(|d| d.ip == ip))
            .map(|d| state.device_label(d))
            .unwrap_or_else(|| f.device_name.clone());
        let detail = if dev_name.is_empty() || f.detail.starts_with(&dev_name) {
            f.detail.clone()
        } else {
            format!("{} · {}", dev_name, f.detail)
        };
        let detail_line = w::fit_text(painter, &detail, &theme::sans(11.0), row.width() - 8.0);
        painter.text(
            Pos2::new(row.left() + 2.0, detail_top),
            Align2::LEFT_CENTER,
            detail_line,
            theme::sans(11.0),
            theme::DIM,
        );
        if idx + 1 < n {
            painter.line_segment(
                [
                    Pos2::new(row.left(), row.bottom()),
                    Pos2::new(row.right(), row.bottom()),
                ],
                Stroke::new(1.0, theme::alpha(theme::BORDER, 170)),
            );
        }
        if resp.clicked() {
            state.selected_finding = Some(f.id.clone());
            state.view = View::Threats;
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }
}

fn draw_actions_section(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    if rect.height() < 60.0 {
        return;
    }
    let action_cap = (((rect.height() - 36.0) / 30.0).floor() as usize).clamp(1, 4);
    let action_planned = snap.recommendations.len().min(action_cap);
    let content = section_header(
        painter,
        rect,
        "Next steps",
        &format!("{} actions", action_planned),
    );
    if content.height() < 24.0 {
        return;
    }
    if snap.recommendations.is_empty() {
        painter.text(
            Pos2::new(content.left(), content.top() + 10.0),
            Align2::LEFT_TOP,
            "Nothing to do right now.",
            theme::sans(11.5),
            theme::FAINT,
        );
        return;
    }
    let n = snap.recommendations.len().min(4).min(
        ((content.height() / 30.0).floor() as usize).max(1),
    );
    let row_h = (content.height() / n as f32).clamp(30.0, 62.0);
    for (idx, rec) in snap.recommendations.iter().take(n).enumerate() {
        let row = Rect::from_min_size(
            Pos2::new(content.left(), content.top() + idx as f32 * row_h),
            Vec2::new(content.width(), row_h),
        );
        if row.bottom() > content.bottom() + 1.0 {
            break;
        }
        let clickable = rec.device_ip.is_some();
        let resp = ui.interact(row, ui.scope_id().with(("ov-rec", idx)), Sense::click());
        if clickable && resp.hovered() {
            painter.rect_filled(
                row,
                egui::CornerRadius::ZERO,
                theme::alpha(theme::DEEP, 170),
            );
        }
        let sev_col = theme::severity_color(rec.severity);
        let kind = capitalize(&rec.kind.replace('-', " "));
        let kind_font = theme::sans_md(10.5);
        let kw = w::measure(painter, &kind, &kind_font);
        painter.text(
            Pos2::new(row.left() + 2.0, row.top() + 14.0),
            Align2::LEFT_CENTER,
            &kind,
            kind_font,
            sev_col,
        );
        let title_x = row.left() + 2.0 + kw + 10.0;
        let title_max = (row.right() - 4.0 - title_x).max(30.0);
        painter.text(
            Pos2::new(title_x, row.top() + 14.0),
            Align2::LEFT_CENTER,
            w::fit_text(painter, &rec.title, &theme::sans_sb(11.5), title_max),
            theme::sans_sb(11.5),
            theme::TEXT,
        );
        if row_h >= 42.0 {
            let lines =
                w::wrap_two_lines(painter, &rec.body, &theme::sans(11.0), row.width() - 8.0);
            let max_lines = if row_h >= 56.0 { 2 } else { 1 };
            for (li, line) in lines.iter().take(max_lines).enumerate() {
                painter.text(
                    Pos2::new(row.left() + 2.0, row.top() + 31.0 + li as f32 * 15.0),
                    Align2::LEFT_CENTER,
                    line,
                    theme::sans(11.0),
                    theme::DIM,
                );
            }
        }
        if idx + 1 < n {
            painter.line_segment(
                [
                    Pos2::new(row.left(), row.bottom()),
                    Pos2::new(row.right(), row.bottom()),
                ],
                Stroke::new(1.0, theme::alpha(theme::BORDER, 170)),
            );
        }
        if clickable {
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                if let Some(ip) = rec.device_ip {
                    state.inspect(ip);
                }
            }
        }
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}
