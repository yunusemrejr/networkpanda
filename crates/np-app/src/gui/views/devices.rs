use crate::gui::views::{search_box, status_dot};
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{
    self, Align, Align2, Layout, Pos2, Rect, Sense, Ui, UiBuilder, Vec2,
};
use np_core::model::{RiskLevel, Snapshot};

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink(10.0);
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    let gap = 10.0;
    let left_w = (area.width() * 0.40).clamp(290.0, 420.0);
    let left = Rect::from_min_size(area.min, Vec2::new(left_w, area.height()));
    let detail = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, area.top()),
        Vec2::new(area.width() - left_w - gap, area.height()),
    );

    let query = state.device_search.trim().to_ascii_lowercase();
    let mut filtered: Vec<&np_core::model::Device> = snap
        .devices
        .iter()
        .filter(|d| {
            if let Some(f) = state.device_filter {
                if d.risk_level != f {
                    return false;
                }
            }
            if query.is_empty() {
                return true;
            }
            let mut hay = String::new();
            hay.push_str(&d.ip.to_string());
            hay.push(' ');
            hay.push_str(&d.display_name);
            hay.push(' ');
            if let Some(h) = &d.hostname {
                hay.push_str(h);
                hay.push(' ');
            }
            if let Some(v) = &d.vendor {
                hay.push_str(v);
                hay.push(' ');
            }
            if let Some(m) = &d.mac {
                hay.push_str(m);
                hay.push(' ');
            }
            hay.push_str(&d.device_type);
            hay.push(' ');
            for s in &d.services {
                hay.push_str(s);
                hay.push(' ');
            }
            for p in &d.open_ports {
                hay.push_str(&p.to_string());
                hay.push(' ');
            }
            hay.to_ascii_lowercase().contains(&query)
        })
        .collect();
    filtered.sort_by(|a, b| {
        b.risk
            .partial_cmp(&a.risk)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                (b.down_mbps + b.up_mbps)
                    .partial_cmp(&(a.down_mbps + a.up_mbps))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.ip.cmp(&b.ip))
    });

    // ---- Device list panel ----
    let header_right = format!("{} of {}", filtered.len(), snap.devices.len());
    let l_content = w::panel_with_header(
        &painter,
        left,
        "Devices",
        Some(&header_right),
        theme::CYAN,
    );
    if l_content.width() > 120.0 && l_content.height() > 80.0 {
        let search_rect = Rect::from_min_size(l_content.min, Vec2::new(l_content.width(), 27.0));
        let _ = search_box(
            ui,
            search_rect,
            &mut state.device_search,
            "ip, name, vendor, port…",
            &mut state.focus_device_search,
        );
        let chips_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), l_content.top() + 33.0),
            Vec2::new(l_content.width(), 23.0),
        );
        let counts = |lvl: RiskLevel| {
            snap.devices
                .iter()
                .filter(|d| d.risk_level == lvl)
                .count()
        };
        let mut chosen: Option<Option<RiskLevel>> = None;
        let selected = state.device_filter;
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(chips_rect)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                let defs: [(Option<RiskLevel>, String, egui::Color32); 5] = [
                    (None, "ALL".to_owned(), theme::CYAN),
                    (
                        Some(RiskLevel::Ok),
                        format!("OK {}", counts(RiskLevel::Ok)),
                        theme::LIME,
                    ),
                    (
                        Some(RiskLevel::Watch),
                        format!("WATCH {}", counts(RiskLevel::Watch)),
                        theme::CYAN,
                    ),
                    (
                        Some(RiskLevel::Suspicious),
                        format!("RISK {}", counts(RiskLevel::Suspicious)),
                        theme::AMBER,
                    ),
                    (
                        Some(RiskLevel::Critical),
                        format!("CRIT {}", counts(RiskLevel::Critical)),
                        theme::RED,
                    ),
                ];
                ui.spacing_mut().item_spacing.x = 4.0;
                for (val, label, col) in defs {
                    let resp = w::chip_widget(ui, &label, col, selected == val, false, None);
                    if resp.clicked() {
                        chosen = Some(val);
                    }
                }
            },
        );
        if let Some(v) = chosen {
            state.device_filter = v;
        }

        let list_top = l_content.top() + 62.0;
        let list_rect = Rect::from_min_max(
            Pos2::new(l_content.left(), list_top),
            l_content.max,
        );
        if list_rect.height() > 20.0 {
            if filtered.is_empty() {
                let msg = if snap.devices.is_empty() {
                    "No devices discovered yet"
                } else {
                    "No devices match this filter"
                };
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 28.0),
                    Align2::CENTER_CENTER,
                    msg,
                    theme::mono(10.5),
                    theme::DIM,
                );
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 46.0),
                    Align2::CENTER_CENTER,
                    "Press S to scan the network",
                    theme::mono(9.5),
                    theme::FAINT,
                );
            } else {
                let list_painter = painter.with_clip_rect(list_rect);
                let row_w = (list_rect.width() - 8.0).max(120.0);
                let row_h = 54.0;
                ui.scope_builder(
                    UiBuilder::new()
                        .max_rect(list_rect)
                        .layout(Layout::top_down(Align::LEFT)),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("devices-list-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                for d in &filtered {
                                    let (row, resp) = ui.allocate_exact_size(
                                        Vec2::new(row_w, row_h),
                                        Sense::click(),
                                    );
                                    let selected = state.selected_device == Some(d.ip);
                                    if row.bottom() < list_rect.top() - row_h
                                        || row.top() > list_rect.bottom() + row_h
                                    {
                                        continue;
                                    }
                                    if selected {
                                        list_painter.rect_filled(
                                            row,
                                            egui::CornerRadius::same(2),
                                            theme::alpha(theme::CYAN, 20),
                                        );
                                        list_painter.rect_filled(
                                            Rect::from_min_size(row.min, Vec2::new(2.0, row.height())),
                                            egui::CornerRadius::ZERO,
                                            theme::CYAN,
                                        );
                                    } else if resp.hovered() {
                                        list_painter.rect_filled(
                                            row,
                                            egui::CornerRadius::same(2),
                                            theme::alpha(theme::RAISED, 180),
                                        );
                                    }
                                    let rcol = theme::risk_color(d.risk_level);
                                    status_dot(
                                        &list_painter,
                                        Pos2::new(row.left() + 12.0, row.top() + 16.0),
                                        rcol,
                                        d.online,
                                    );
                                    let chip_label = d.risk_level.label();
                                    let chip_font = theme::mono_md(9.5);
                                    let chip_w =
                                        w::measure(&list_painter, chip_label, &chip_font) + 12.0;
                                    let chip_x = row.right() - chip_w - 2.0;
                                    let _ = w::paint_chip(
                                        &list_painter,
                                        Pos2::new(chip_x, row.top() + 8.0),
                                        chip_label,
                                        rcol,
                                        d.risk_level == RiskLevel::Critical
                                            || d.risk_level == RiskLevel::Suspicious,
                                        None,
                                    );
                                    let name = if d.display_name.is_empty() {
                                        d.ip.to_string()
                                    } else {
                                        d.display_name.clone()
                                    };
                                    let name_max = (chip_x - row.left() - 24.0).max(30.0);
                                    list_painter.text(
                                        Pos2::new(row.left() + 23.0, row.top() + 8.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &name,
                                            &theme::mono_bd(11.0),
                                            name_max,
                                        ),
                                        theme::mono_bd(11.0),
                                        theme::TEXT,
                                    );
                                    let line2 = format!(
                                        "{} · {}",
                                        d.ip,
                                        if d.device_type.is_empty() {
                                            "unknown"
                                        } else {
                                            d.device_type.as_str()
                                        }
                                    );
                                    list_painter.text(
                                        Pos2::new(row.left() + 23.0, row.top() + 27.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &line2,
                                            &theme::mono(9.5),
                                            row.width() - 32.0,
                                        ),
                                        theme::mono(9.5),
                                        theme::DIM,
                                    );
                                    let line3 = if d.online {
                                        let flows = if d.active_flows == 1 {
                                            "1 flow".to_owned()
                                        } else {
                                            format!("{} flows", d.active_flows)
                                        };
                                        format!("online · {}", flows)
                                    } else {
                                        format!("offline · seen {}", w::age_from(d.last_seen, snap.now))
                                    };
                                    list_painter.text(
                                        Pos2::new(row.left() + 23.0, row.top() + 40.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &line3,
                                            &theme::mono(8.5),
                                            row.width() - 32.0,
                                        ),
                                        theme::mono(8.5),
                                        theme::FAINT,
                                    );
                                    if resp.clicked() {
                                        state.selected_device = Some(d.ip);
                                    }
                                    if resp.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                }
                            });
                    },
                );
            }
        }
    }

    // ---- Detail panel ----
    let selected = state
        .selected_device
        .and_then(|ip| snap.devices.iter().find(|d| d.ip == ip));
    let Some(d) = selected else {
        let content = w::panel_with_header(&painter, detail, "Device", Some("no selection"), theme::CYAN);
        let c = content.center();
        painter.text(
            Pos2::new(c.x, c.y - 12.0),
            Align2::CENTER_CENTER,
            "SELECT A DEVICE",
            theme::mono_bd(12.0),
            theme::TEXT,
        );
        painter.text(
            Pos2::new(c.x, c.y + 8.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                &painter,
                "Inspect traffic, services and risk from the list",
                &theme::mono(9.5),
                content.width() - 20.0,
            ),
            theme::mono(9.5),
            theme::FAINT,
        );
        return;
    };

    let risk_col = theme::risk_color(d.risk_level);
    let type_label = if d.device_type.is_empty() {
        "unknown".to_owned()
    } else if d.type_confidence > 0.05 {
        format!("{} · {:.0}%", d.device_type, d.type_confidence * 100.0)
    } else {
        d.device_type.clone()
    };
    let d_content = w::panel_with_header(&painter, detail, "Device", Some(&type_label), risk_col);
    if d_content.width() < 160.0 || d_content.height() < 120.0 {
        return;
    }
    let top = d_content.top();
    let left = d_content.left();
    let right = d_content.right();

    // Identity block
    let title = if d.display_name.is_empty() {
        d.ip.to_string()
    } else {
        d.display_name.clone()
    };
    let risk_block_w = 156.0;
    let name_max = (d_content.width() - risk_block_w - 14.0).max(60.0);
    painter.text(
        Pos2::new(left, top),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &title, &theme::display(18.0), name_max),
        theme::display(18.0),
        theme::TEXT,
    );
    let mut id_line = d.ip.to_string();
    if let Some(h) = &d.hostname {
        if !h.is_empty() && h != &d.ip.to_string() {
            id_line.push_str(" · ");
            id_line.push_str(h);
        }
    }
    if d.is_gateway {
        id_line.push_str(" · gateway");
    }
    if d.is_local {
        id_line.push_str(" · this computer");
    }
    painter.text(
        Pos2::new(left, top + 25.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &id_line, &theme::mono(10.0), name_max),
        theme::mono(10.0),
        theme::DIM,
    );
    let mut hw_line = String::new();
    if let Some(v) = &d.vendor {
        if !v.is_empty() {
            hw_line.push_str(v);
        }
    }
    if let Some(m) = &d.mac {
        if !m.is_empty() {
            if !hw_line.is_empty() {
                hw_line.push_str(" · ");
            }
            hw_line.push_str(m);
        }
    }
    if hw_line.is_empty() {
        hw_line = format!("discovered by {}", if d.discovered_by.is_empty() {
            "—".to_owned()
        } else {
            d.discovered_by.join(", ")
        });
    }
    painter.text(
        Pos2::new(left, top + 42.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &hw_line, &theme::mono(9.5), name_max),
        theme::mono(9.5),
        theme::FAINT,
    );

    // Risk block
    let rx = right - risk_block_w;
    w::caption(&painter, Pos2::new(rx, top + 2.0), "RISK SCORE", theme::DIM);
    let score_txt = format!("{:.0}", d.risk.clamp(0.0, 100.0));
    let score_font = theme::display(24.0);
    painter.text(
        Pos2::new(rx, top + 15.0),
        Align2::LEFT_TOP,
        &score_txt,
        score_font.clone(),
        risk_col,
    );
    let sw = w::measure(&painter, &score_txt, &score_font);
    painter.text(
        Pos2::new(rx + sw + 5.0, top + 28.0),
        Align2::LEFT_TOP,
        "/100",
        theme::mono(9.5),
        theme::FAINT,
    );
    painter.text(
        Pos2::new(rx + sw + 5.0, top + 16.0),
        Align2::LEFT_TOP,
        d.risk_level.label(),
        theme::mono_md(9.0),
        risk_col,
    );
    w::usage_bar(
        &painter,
        Rect::from_min_size(Pos2::new(rx, top + 45.0), Vec2::new(risk_block_w, 3.0)),
        d.risk / 100.0,
        risk_col,
    );

    // Summary chips
    let mut cx = left;
    let chip_y = top + 64.0;
    let chips: [(String, egui::Color32); 5] = [
        (format!("↓ {} Mbps", w::mbps(d.down_mbps)), theme::CYAN),
        (format!("↑ {} Mbps", w::mbps(d.up_mbps)), theme::MAGENTA),
        (
            format!(
                "SESSION ↓ {} ↑ {}",
                w::human_bytes(d.bytes_down),
                w::human_bytes(d.bytes_up)
            ),
            theme::TEXT,
        ),
        (
            if d.open_ports.is_empty() {
                "NO OPEN PORTS".to_owned()
            } else {
                format!("{} OPEN PORTS", d.open_ports.len())
            },
            if d.open_ports.is_empty() {
                theme::FAINT
            } else {
                theme::AMBER
            },
        ),
        (
            if d.online {
                "ONLINE".to_owned()
            } else {
                "OFFLINE".to_owned()
            },
            if d.online { theme::LIME } else { theme::FAINT },
        ),
    ];
    for (label, col) in &chips {
        if cx + 70.0 > right {
            break;
        }
        let cw = w::paint_chip(&painter, Pos2::new(cx, chip_y - 8.5), label, *col, false, None);
        cx += cw + 7.0;
    }

    // Active finding strip (if any)
    let mut y = top + 82.0;
    let has_finding = d.risk_level != RiskLevel::Ok
        && d.top_finding.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
    if has_finding {
        let strip = Rect::from_min_size(
            Pos2::new(left, y),
            Vec2::new(d_content.width(), 20.0),
        );
        let sev_finding = snap
            .findings
            .iter()
            .filter(|f| f.device_ip == Some(d.ip))
            .max_by_key(|f| f.severity.rank());
        let sev_col = sev_finding
            .map(|f| theme::severity_color(f.severity))
            .unwrap_or(risk_col);
        painter.rect_filled(strip, egui::CornerRadius::same(2), theme::alpha(sev_col, 18));
        let label = sev_finding
            .map(|f| f.severity.label().to_owned())
            .unwrap_or_else(|| "FINDING".to_owned());
        let chip_w = w::paint_chip(
            &painter,
            Pos2::new(strip.left() + 5.0, strip.center().y - 8.5),
            &label,
            sev_col,
            true,
            Some(72.0),
        );
        let msg = d.top_finding.clone().unwrap_or_default();
        painter.text(
            Pos2::new(strip.left() + chip_w + 12.0, strip.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &msg, &theme::mono_md(10.0), strip.width() - chip_w - 24.0),
            theme::mono_md(10.0),
            theme::TEXT,
        );
        y += 26.0;
    }

    // Bandwidth chart
    let chart_h = (d_content.height() * 0.25).clamp(80.0, 190.0);
    let chart_rect = Rect::from_min_size(
        Pos2::new(left, y + 18.0),
        Vec2::new(d_content.width(), chart_h),
    );
    w::caption(&painter, Pos2::new(left, y + 2.0), "BANDWIDTH", theme::DIM);
    let legend_y = y + 2.0;
    let up_label = format!("UP {}", w::mbps(d.up_mbps));
    let up_w = w::measure(&painter, &up_label, &theme::mono(9.0)) + 13.0;
    w::legend_item(
        &painter,
        Pos2::new(right - up_w, legend_y),
        theme::MAGENTA,
        &up_label,
        theme::mono(9.0),
        theme::DIM,
    );
    let dn_label = format!("DOWN {}", w::mbps(d.down_mbps));
    let dn_w = w::measure(&painter, &dn_label, &theme::mono(9.0)) + 13.0;
    if right - up_w - dn_w - 12.0 > left + 80.0 {
        w::legend_item(
            &painter,
            Pos2::new(right - up_w - dn_w - 12.0, legend_y),
            theme::CYAN,
            &dn_label,
            theme::mono(9.0),
            theme::DIM,
        );
    }
    let down_series = vec![d.bandwidth_down.clone()];
    let up_series = vec![d.bandwidth_up.clone()];
    w::bandwidth_chart(
        &painter,
        chart_rect,
        &w::BandwidthChart {
            down: &down_series,
            up: &up_series,
            seconds: 60.0,
            empty_msg: "No traffic yet",
        },
    );

    // Flows list
    let flows_top = chart_rect.bottom() + 14.0;
    if flows_top + 30.0 < d_content.bottom() {
        let mut flows: Vec<&np_core::model::FlowView> = snap
            .flows
            .iter()
            .filter(|f| f.src_ip == d.ip || f.dst_ip == d.ip)
            .collect();
        flows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));
        w::caption(&painter, Pos2::new(left, flows_top), "TOP FLOWS", theme::DIM);
        let count_txt = format!("{} shown of {}", flows.len().min(64), flows.len());
        let cw = w::measure(&painter, &count_txt, &theme::mono(9.0));
        painter.text(
            Pos2::new(right - cw, flows_top),
            Align2::LEFT_TOP,
            count_txt,
            theme::mono(9.0),
            theme::FAINT,
        );

        let cols_y = flows_top + 18.0;
        let bytes_col_w = 74.0;
        let class_col_w = 96.0;
        w::table_header(&painter, Pos2::new(left, cols_y), "PEER", theme::FAINT);
        painter.text(
            Pos2::new(right - bytes_col_w - class_col_w - 16.0, cols_y),
            Align2::LEFT_TOP,
            w::fit_text(&painter, "CLASS", &theme::mono_md(9.0), class_col_w),
            theme::mono_md(9.0),
            theme::FAINT,
        );
        let bw_txt = "TRAFFIC";
        let btw = w::measure(&painter, bw_txt, &theme::mono_md(9.0));
        painter.text(
            Pos2::new(right - btw, cols_y),
            Align2::LEFT_TOP,
            bw_txt,
            theme::mono_md(9.0),
            theme::FAINT,
        );
        let rows_top = cols_y + 17.0;
        let row_h = 25.0;
        let max_rows = ((d_content.bottom() - rows_top) / row_h).floor().max(0.0) as usize;
        if flows.is_empty() {
            painter.text(
                Pos2::new(left, rows_top + 4.0),
                Align2::LEFT_TOP,
                "No active flows for this device",
                theme::mono(9.5),
                theme::FAINT,
            );
        } else {
            for (idx, f) in flows.iter().take(max_rows).enumerate() {
                let row = Rect::from_min_size(
                    Pos2::new(left, rows_top + idx as f32 * row_h),
                    Vec2::new(d_content.width(), row_h),
                );
                if idx % 2 == 1 {
                    painter.rect_filled(
                        row,
                        egui::CornerRadius::same(1),
                        theme::alpha(theme::DEEP, 120),
                    );
                }
                let ccol = theme::class_color(&f.class_label);
                status_dot(
                    &painter,
                    Pos2::new(row.left() + 4.0, row.center().y),
                    ccol,
                    false,
                );
                let peer = if !f.peer_label.is_empty() {
                    format!("{} · {}", f.peer_label, f.peer_ip)
                } else {
                    format!(
                        "{}:{} {} {}:{}",
                        f.peer_ip, f.peer_port, f.proto, f.src_port, f.dst_port
                    )
                };
                let peer_max = (row.width() - class_col_w - bytes_col_w - 30.0).max(40.0);
                painter.text(
                    Pos2::new(row.left() + 14.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &peer, &theme::mono(10.0), peer_max),
                    theme::mono(10.0),
                    theme::TEXT,
                );
                painter.text(
                    Pos2::new(right - bytes_col_w - class_col_w - 16.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &f.class_label, &theme::mono(9.5), class_col_w),
                    theme::mono(9.5),
                    ccol,
                );
                painter.text(
                    Pos2::new(right, row.center().y),
                    Align2::RIGHT_CENTER,
                    w::human_bytes(f.bytes),
                    theme::mono(9.5),
                    theme::DIM,
                );
            }
            if flows.len() > max_rows && max_rows > 0 {
                let more = format!("+{} more — open Traffic for the full list", flows.len() - max_rows);
                painter.text(
                    Pos2::new(right, d_content.bottom() - 1.0),
                    Align2::RIGHT_BOTTOM,
                    w::fit_text(&painter, &more, &theme::mono(8.5), d_content.width()),
                    theme::mono(8.5),
                    theme::FAINT,
                );
            }
        }

        // Extra identity detail when the panel is tall enough.
        let used_rows = if flows.is_empty() {
            0
        } else {
            flows.len().min(max_rows)
        };
        let used_bottom = if flows.is_empty() {
            rows_top + 14.0
        } else {
            rows_top + used_rows as f32 * row_h
        };
        let spare = d_content.bottom() - used_bottom;
        if spare > 78.0 && flows.len() <= max_rows {
            let sec_top = used_bottom + 12.0;
            painter.line_segment(
                [
                    Pos2::new(left, sec_top - 6.0),
                    Pos2::new(right, sec_top - 6.0),
                ],
                egui::Stroke::new(1.0, theme::alpha(theme::BORDER, 150)),
            );
            let col_gap = 28.0;
            let col_w = ((d_content.width() - col_gap) * 0.5).max(120.0);
            let col_l = left;
            let col_r = left + col_w + col_gap;

            w::caption(&painter, Pos2::new(col_l, sec_top), "PORTS & SERVICES", theme::DIM);
            let ports = if d.open_ports.is_empty() {
                "none".to_owned()
            } else {
                d.open_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            let services = if d.services.is_empty() {
                "none".to_owned()
            } else {
                d.services.join(" · ")
            };
            let discovery = if d.discovered_by.is_empty() {
                "passive traffic".to_owned()
            } else {
                d.discovered_by.join(" · ")
            };
            let left_lines = [
                format!("Ports · {ports}"),
                format!("Services · {services}"),
                format!("Discovery · {discovery}"),
                format!(
                    "{} peer{} · {} active flow{}",
                    d.unique_peers,
                    if d.unique_peers == 1 { "" } else { "s" },
                    d.active_flows,
                    if d.active_flows == 1 { "" } else { "s" }
                ),
            ];
            for (idx, line) in left_lines.iter().enumerate() {
                let ly = sec_top + 18.0 + idx as f32 * 16.0;
                if ly + 12.0 > d_content.bottom() {
                    break;
                }
                painter.text(
                    Pos2::new(col_l, ly),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, line, &theme::mono(9.0), col_w),
                    theme::mono(9.0),
                    if idx == 0 { theme::TEXT } else { theme::DIM },
                );
            }

            w::caption(&painter, Pos2::new(col_r, sec_top), "IDENTITY EVIDENCE", theme::DIM);
            if d.evidence.is_empty() {
                let fallback = format!(
                    "{} ({:.0}% confidence)",
                    d.device_type,
                    (d.type_confidence * 100.0).clamp(0.0, 100.0)
                );
                painter.text(
                    Pos2::new(col_r, sec_top + 18.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &fallback, &theme::mono(9.0), col_w),
                    theme::mono(9.0),
                    theme::DIM,
                );
            } else {
                for (idx, ev) in d.evidence.iter().take(4).enumerate() {
                    let ly = sec_top + 18.0 + idx as f32 * 16.0;
                    if ly + 12.0 > d_content.bottom() {
                        break;
                    }
                    status_dot(&painter, Pos2::new(col_r + 3.0, ly + 5.0), theme::CYAN, false);
                    painter.text(
                        Pos2::new(col_r + 12.0, ly),
                        Align2::LEFT_TOP,
                        w::fit_text(&painter, ev, &theme::mono(9.0), col_w - 12.0),
                        theme::mono(9.0),
                        theme::DIM,
                    );
                }
            }
        }
    }
}
