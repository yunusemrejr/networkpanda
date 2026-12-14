use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{self, Align2, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use np_core::model::Snapshot;

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let pad = 10.0;
    let area = rect.shrink(pad);
    if area.width() < 200.0 || area.height() < 160.0 {
        return;
    }
    let gap = 10.0;
    let kpi_h = 84.0;
    let bottom_h = (area.height() * 0.27).clamp(176.0, 210.0);
    let main_h = (area.height() - kpi_h - bottom_h - gap * 2.0).max(120.0);

    // ---- KPI row ----
    let card_w = (area.width() - gap * 3.0) / 4.0;
    let down_now = snap.totals.down_mbps;
    let up_now = snap.totals.up_mbps;
    let down_hist: Vec<f32> = snap.traffic_history.iter().map(|s| s.down_mbps).collect();
    let up_hist: Vec<f32> = snap.traffic_history.iter().map(|s| s.up_mbps).collect();
    let session_down: u64 = snap.devices.iter().map(|d| d.bytes_down).sum();
    let session_up: u64 = snap.devices.iter().map(|d| d.bytes_up).sum();

    let flagged = snap.totals.risk_critical + snap.totals.risk_suspicious;
    let (headline, risk_col, risk_sub) =
        if snap.totals.risk_critical > 0 || snap.totals.findings_high > 0 {
            (
                "ACT NOW",
                theme::RED,
                format!(
                    "{} critical · {} high findings",
                    snap.totals.risk_critical, snap.totals.findings_high
                ),
            )
        } else if flagged > 0 || snap.totals.findings_total > 0 {
            (
                "CHECK",
                theme::AMBER,
                format!(
                    "{} suspicious · {} findings",
                    snap.totals.risk_suspicious, snap.totals.findings_total
                ),
            )
        } else if snap.totals.risk_watch > 0 {
            (
                "WATCH",
                theme::CYAN,
                format!("{} devices to glance at", snap.totals.risk_watch),
            )
        } else {
            ("ALL CLEAR", theme::LIME, "No active findings".to_owned())
        };

    for i in 0..4 {
        let r = Rect::from_min_size(
            Pos2::new(area.left() + i as f32 * (card_w + gap), area.top()),
            Vec2::new(card_w, kpi_h),
        );
        w::panel_bg(&painter, r, theme::PANEL, theme::BORDER);
        match i {
            0 => {
                w::caption(
                    &painter,
                    Pos2::new(r.left() + 12.0, r.top() + 11.0),
                    "DEVICES",
                    theme::DIM,
                );
                let val = format!("{}", snap.totals.devices);
                let font = theme::display(26.0);
                painter.text(
                    Pos2::new(r.left() + 12.0, r.top() + 27.0),
                    Align2::LEFT_TOP,
                    &val,
                    font.clone(),
                    theme::TEXT,
                );
                let vw = w::measure(&painter, &val, &font);
                painter.text(
                    Pos2::new(r.left() + 21.0 + vw, r.top() + 42.0),
                    Align2::LEFT_TOP,
                    "known",
                    theme::mono(10.0),
                    theme::FAINT,
                );
                let sub = format!("{} online · {} flagged", snap.totals.online, flagged);
                painter.text(
                    Pos2::new(r.left() + 12.0, r.bottom() - 20.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &sub, &theme::mono(9.5), r.width() - 24.0),
                    theme::mono(9.5),
                    theme::DIM,
                );
            }
            1 | 2 => {
                let (label, value, unit, color, hist, session) = if i == 1 {
                    (
                        "DOWNLOAD NOW",
                        down_now,
                        "Mbps",
                        theme::CYAN,
                        &down_hist,
                        session_down,
                    )
                } else {
                    (
                        "UPLOAD NOW",
                        up_now,
                        "Mbps",
                        theme::MAGENTA,
                        &up_hist,
                        session_up,
                    )
                };
                w::caption(
                    &painter,
                    Pos2::new(r.left() + 12.0, r.top() + 11.0),
                    label,
                    color,
                );
                let val = w::mbps(value);
                let font = theme::display(26.0);
                let vw = w::measure(&painter, &val, &font);
                painter.text(
                    Pos2::new(r.left() + 12.0, r.top() + 27.0),
                    Align2::LEFT_TOP,
                    &val,
                    font,
                    color,
                );
                painter.text(
                    Pos2::new(r.left() + 21.0 + vw, r.top() + 42.0),
                    Align2::LEFT_TOP,
                    unit,
                    theme::mono(10.0),
                    theme::FAINT,
                );
                let spark_w = (card_w * 0.28).clamp(52.0, 96.0);
                let spark_rect = Rect::from_min_size(
                    Pos2::new(r.right() - 12.0 - spark_w, r.top() + 30.0),
                    Vec2::new(spark_w, 26.0),
                );
                if spark_rect.left() > r.left() + 20.0 + vw + 24.0 {
                    w::sparkline(&painter, spark_rect, hist, color);
                }
                let sub = format!("{} this session", w::human_bytes(session));
                painter.text(
                    Pos2::new(r.left() + 12.0, r.bottom() - 20.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &sub, &theme::mono(9.5), r.width() - 24.0),
                    theme::mono(9.5),
                    theme::DIM,
                );
            }
            _ => {
                w::caption(
                    &painter,
                    Pos2::new(r.left() + 12.0, r.top() + 11.0),
                    "NETWORK RISK",
                    theme::DIM,
                );
                let font = theme::display(19.0);
                let fitted = w::fit_text(&painter, headline, &font, r.width() - 24.0);
                painter.text(
                    Pos2::new(r.left() + 12.0, r.top() + 31.0),
                    Align2::LEFT_TOP,
                    fitted,
                    font,
                    risk_col,
                );
                painter.text(
                    Pos2::new(r.left() + 12.0, r.bottom() - 20.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &risk_sub, &theme::mono(9.5), r.width() - 24.0),
                    theme::mono(9.5),
                    theme::DIM,
                );
            }
        }
    }

    // ---- Main row ----
    let main_top = area.top() + kpi_h + gap;
    let left_w = (area.width() * 0.58).floor();
    let right_w = area.width() - left_w - gap;
    let chart_rect =
        Rect::from_min_size(Pos2::new(area.left(), main_top), Vec2::new(left_w, main_h));
    let queue_rect = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, main_top),
        Vec2::new(right_w, main_h),
    );

    let content = w::panel_with_header(
        &painter,
        chart_rect,
        "Network traffic",
        Some("last 120 s · Mbps"),
        theme::CYAN,
    );
    if content.width() > 60.0 && content.height() > 40.0 {
        let ly = content.top();
        let lx = content.left();
        let lx = lx
            + w::legend_item(
                &painter,
                Pos2::new(lx, ly),
                theme::CYAN,
                &format!("DOWN {} Mbps", w::mbps(down_now)),
                theme::mono(9.5),
                theme::CYAN,
            )
            + 16.0;
        w::legend_item(
            &painter,
            Pos2::new(lx, ly),
            theme::MAGENTA,
            &format!("UP {} Mbps", w::mbps(up_now)),
            theme::mono(9.5),
            theme::MAGENTA,
        );
        let pps_txt = format!(
            "{} pkt/s",
            w::compact_count(snap.capture.packet_rate.round().max(0.0) as u64)
        );
        let pw = w::measure(&painter, &pps_txt, &theme::mono(9.5));
        if content.width() > 360.0 {
            painter.text(
                Pos2::new(content.right() - pw, ly),
                Align2::LEFT_TOP,
                pps_txt,
                theme::mono(9.5),
                theme::FAINT,
            );
        }
        let chart_area = Rect::from_min_max(
            Pos2::new(content.left(), content.top() + 20.0),
            Pos2::new(content.right(), content.bottom()),
        );
        let down_series = vec![down_hist];
        let up_series = vec![up_hist];
        w::bandwidth_chart(
            &painter,
            chart_area,
            &w::BandwidthChart {
                down: &down_series,
                up: &up_series,
                seconds: 120.0,
                empty_msg: "Waiting for traffic on this interface…",
            },
        );
    }

    let q_content = w::panel_with_header(
        &painter,
        queue_rect,
        "Priority queue",
        Some(&format!("{} active", snap.findings.len())),
        if snap.totals.findings_high > 0 {
            theme::RED
        } else {
            theme::AMBER
        },
    );
    let sorted_findings: Vec<&np_core::model::Finding> = {
        let mut v: Vec<&np_core::model::Finding> = snap.findings.iter().collect();
        v.sort_by(|a, b| {
            b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
                b.last_seen
                    .partial_cmp(&a.last_seen)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        v
    };
    if q_content.width() > 80.0 && q_content.height() > 30.0 {
        if sorted_findings.is_empty() {
            let c = q_content.center();
            status_dot(&painter, Pos2::new(c.x, c.y - 20.0), theme::LIME, true);
            painter.text(
                Pos2::new(c.x, c.y - 4.0),
                Align2::CENTER_CENTER,
                "No active findings",
                theme::mono_bd(12.0),
                theme::TEXT,
            );
            painter.text(
                Pos2::new(c.x, c.y + 15.0),
                Align2::CENTER_CENTER,
                w::fit_text(
                    &painter,
                    "Devices look normal — run a scan to discover more",
                    &theme::mono(9.5),
                    q_content.width() - 16.0,
                ),
                theme::mono(9.5),
                theme::FAINT,
            );
        } else {
            let n = sorted_findings.len().min(5);
            let row_h = ((q_content.height() / n as f32).floor()).clamp(30.0, 74.0);
            for (idx, f) in sorted_findings.iter().take(n).enumerate() {
                let row = Rect::from_min_size(
                    Pos2::new(q_content.left(), q_content.top() + idx as f32 * row_h),
                    Vec2::new(q_content.width(), row_h),
                );
                if row.bottom() > q_content.bottom() + 1.0 {
                    break;
                }
                let resp = ui.interact(row, ui.scope_id().with(("ov-finding", idx)), Sense::click());
                if resp.hovered() {
                    painter.rect_filled(
                        row,
                        egui::CornerRadius::same(2),
                        theme::alpha(theme::RAISED, 190),
                    );
                }
                let sev_col = theme::severity_color(f.severity);
                let cy = row.top() + 14.0;
                let chip_w = w::paint_chip(
                    &painter,
                    Pos2::new(row.left() + 2.0, cy - 8.5),
                    f.severity.label(),
                    sev_col,
                    true,
                    None,
                );
                let age_txt = w::age_from(f.last_seen, snap.now);
                let aw = w::measure(&painter, &age_txt, &theme::mono(9.0));
                painter.text(
                    Pos2::new(row.right() - aw, cy - 5.0),
                    Align2::LEFT_TOP,
                    age_txt,
                    theme::mono(9.0),
                    theme::FAINT,
                );
                let title_max = row.width() - chip_w - aw - 24.0;
                if title_max > 40.0 {
                    painter.text(
                        Pos2::new(row.left() + chip_w + 10.0, cy),
                        Align2::LEFT_CENTER,
                        w::fit_text(&painter, &f.title, &theme::mono_bd(11.0), title_max),
                        theme::mono_bd(11.0),
                        theme::TEXT,
                    );
                }
                if row_h >= 44.0 {
                    let detail = if f.device_name.is_empty() {
                        f.detail.clone()
                    } else {
                        format!("{} · {}", f.device_name, f.detail)
                    };
                    painter.text(
                        Pos2::new(row.left() + 2.0, cy + 15.0),
                        Align2::LEFT_CENTER,
                        w::fit_text(&painter, &detail, &theme::mono(9.5), row.width() - 6.0),
                        theme::mono(9.5),
                        theme::DIM,
                    );
                }
                if idx + 1 < n {
                    painter.line_segment(
                        [
                            Pos2::new(row.left(), row.bottom()),
                            Pos2::new(row.right(), row.bottom()),
                        ],
                        Stroke::new(1.0, theme::alpha(theme::BORDER, 140)),
                    );
                }
                if resp.clicked() {
                    if let Some(ip) = f.device_ip {
                        state.inspect(ip);
                    } else {
                        state.view = crate::gui::View::Threats;
                    }
                }
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
            }
        }
    }

    // ---- Bottom row ----
    let bottom_top = main_top + main_h + gap;
    let talk_rect =
        Rect::from_min_size(Pos2::new(area.left(), bottom_top), Vec2::new(left_w, bottom_h));
    let rec_rect = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, bottom_top),
        Vec2::new(right_w, bottom_h),
    );

    let t_content = w::panel_with_header(
        &painter,
        talk_rect,
        "Top devices",
        Some("by current rate"),
        theme::MAGENTA,
    );
    let mut top_devs: Vec<&np_core::model::Device> = snap.devices.iter().collect();
    top_devs.sort_by(|a, b| {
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
    if t_content.width() > 100.0 && t_content.height() > 25.0 {
        if top_devs.is_empty() {
            painter.text(
                t_content.center(),
                Align2::CENTER_CENTER,
                "No devices yet — run a network scan",
                theme::mono(10.0),
                theme::FAINT,
            );
        } else {
            let n = top_devs.len().min(4);
            let row_h = (t_content.height() / n as f32).clamp(24.0, 40.0);
            for (idx, d) in top_devs.iter().take(n).enumerate() {
                let row = Rect::from_min_size(
                    Pos2::new(t_content.left(), t_content.top() + idx as f32 * row_h),
                    Vec2::new(t_content.width(), row_h),
                );
                if row.bottom() > t_content.bottom() + 1.0 {
                    break;
                }
                let resp = ui.interact(row, ui.scope_id().with(("ov-dev", idx)), Sense::click());
                if resp.hovered() {
                    painter.rect_filled(
                        row,
                        egui::CornerRadius::same(2),
                        theme::alpha(theme::RAISED, 190),
                    );
                }
                let rcol = theme::risk_color(d.risk_level);
                status_dot(
                    &painter,
                    Pos2::new(row.left() + 5.0, row.center().y),
                    rcol,
                    false,
                );
                let cy = row.center().y;
                let rate_w = 148.0;
                let spark_w = (row.width() * 0.16).clamp(40.0, 84.0);
                let name_w = (row.width() - rate_w - spark_w - 34.0).max(60.0);
                let name = if d.display_name.is_empty() {
                    d.ip.to_string()
                } else {
                    d.display_name.clone()
                };
                painter.text(
                    Pos2::new(row.left() + 14.0, cy),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &name, &theme::mono_bd(10.5), name_w),
                    theme::mono_bd(10.5),
                    theme::TEXT,
                );
                if spark_w > 36.0 {
                    let spark_rect = Rect::from_min_size(
                        Pos2::new(row.right() - rate_w - spark_w - 8.0, cy - 9.0),
                        Vec2::new(spark_w, 18.0),
                    );
                    let data: Vec<f32> = d
                        .bandwidth_down
                        .iter()
                        .zip(d.bandwidth_up.iter())
                        .map(|(a, b)| a + b)
                        .collect();
                    w::sparkline(&painter, spark_rect, &data, rcol);
                }
                let dx = row.right() - rate_w;
                painter.text(
                    Pos2::new(dx, cy),
                    Align2::LEFT_CENTER,
                    format!("↓ {}", w::mbps(d.down_mbps)),
                    theme::mono(9.5),
                    theme::CYAN,
                );
                painter.text(
                    Pos2::new(row.right(), cy),
                    Align2::RIGHT_CENTER,
                    format!("↑ {}", w::mbps(d.up_mbps)),
                    theme::mono(9.5),
                    theme::MAGENTA,
                );
                if idx + 1 < n {
                    painter.line_segment(
                        [
                            Pos2::new(row.left(), row.bottom()),
                            Pos2::new(row.right(), row.bottom()),
                        ],
                        Stroke::new(1.0, theme::alpha(theme::BORDER, 110)),
                    );
                }
                if resp.clicked() {
                    state.inspect(d.ip);
                }
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
            }
        }
    }

    let rec_shown = snap.recommendations.len().min(4);
    let rec_sub = if snap.recommendations.len() > rec_shown {
        format!("{} of {} actions", rec_shown, snap.recommendations.len())
    } else {
        format!("{} actions", snap.recommendations.len())
    };
    let r_content = w::panel_with_header(
        &painter,
        rec_rect,
        "Next steps",
        Some(&rec_sub),
        theme::LIME,
    );
    if r_content.width() > 100.0 && r_content.height() > 25.0 {
        let n = rec_shown;
        let row_h = ((r_content.height() / n.max(1) as f32).floor()).clamp(30.0, 58.0);
        for (idx, rec) in snap.recommendations.iter().take(n).enumerate() {
            let row = Rect::from_min_size(
                Pos2::new(r_content.left(), r_content.top() + idx as f32 * row_h),
                Vec2::new(r_content.width(), row_h),
            );
            if row.bottom() > r_content.bottom() + 1.0 {
                break;
            }
            let clickable = rec.device_ip.is_some();
            let resp = ui.interact(row, ui.scope_id().with(("ov-rec", idx)), Sense::click());
            if clickable && resp.hovered() {
                painter.rect_filled(
                    row,
                    egui::CornerRadius::same(2),
                    theme::alpha(theme::RAISED, 190),
                );
            }
            let sev_col = theme::severity_color(rec.severity);
            let cy = row.center().y - 6.0;
            let kind_label = rec.kind.to_ascii_uppercase().replace('-', " ");
            let chip_w = w::paint_chip(
                &painter,
                Pos2::new(row.left() + 2.0, cy - 8.5),
                &kind_label,
                sev_col,
                false,
                Some(88.0),
            );
            let title_max = row.width() - chip_w - 12.0;
            painter.text(
                Pos2::new(row.left() + chip_w + 9.0, cy),
                Align2::LEFT_CENTER,
                w::fit_text(&painter, &rec.title, &theme::mono_bd(10.5), title_max),
                theme::mono_bd(10.5),
                theme::TEXT,
            );
            if row_h >= 34.0 {
                painter.text(
                    Pos2::new(row.left() + 2.0, cy + 13.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &rec.body, &theme::mono(9.5), row.width() - 4.0),
                    theme::mono(9.5),
                    theme::DIM,
                );
            }
            if idx + 1 < n {
                painter.line_segment(
                    [
                        Pos2::new(row.left(), row.bottom()),
                        Pos2::new(row.right(), row.bottom()),
                    ],
                    Stroke::new(1.0, theme::alpha(theme::BORDER, 110)),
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
}
