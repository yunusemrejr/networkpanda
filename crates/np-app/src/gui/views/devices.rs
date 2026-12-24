use crate::gui::views::search_box;
use crate::gui::{theme, widgets as w, DeviceSort, UiState, View};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, Vec2,
};
use np_core::model::{RiskLevel, Snapshot};

fn device_action_button(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    id: &str,
    primary: bool,
    accent: Color32,
) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let hovered = resp.hovered();
    let (fill, border, text) = if primary {
        if hovered {
            (accent, accent, theme::DEEP)
        } else {
            (theme::alpha(accent, 210), accent, theme::DEEP)
        }
    } else if hovered {
        (theme::RAISED, theme::alpha(accent, 180), accent)
    } else {
        (theme::PANEL2, theme::BORDER, accent)
    };
    painter.rect_filled(rect, CornerRadius::same(2), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        w::fit_text(painter, label, &theme::sans_md(11.0), rect.width() - 8.0),
        theme::sans_md(11.0),
        text,
    );
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    let compact = area.width() < 860.0;
    let gap = if compact { 14.0 } else { 24.0 };
    let left_w = if compact {
        (area.width() * 0.40).clamp(210.0, 250.0)
    } else {
        (area.width() * 0.36).clamp(310.0, 420.0)
    };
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
            hay.push_str(state.profile.custom_name(d.ip).unwrap_or(""));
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
        let primary = match state.device_sort {
            DeviceSort::Risk => b
                .risk
                .partial_cmp(&a.risk)
                .unwrap_or(std::cmp::Ordering::Equal),
            DeviceSort::Traffic => (b.down_mbps + b.up_mbps)
                .partial_cmp(&(a.down_mbps + a.up_mbps))
                .unwrap_or(std::cmp::Ordering::Equal),
            DeviceSort::Name => state
                .device_label(a)
                .to_ascii_lowercase()
                .cmp(&state.device_label(b).to_ascii_lowercase()),
            DeviceSort::Ip => a.ip.cmp(&b.ip),
        };
        primary
            .then_with(|| {
                b.risk
                    .partial_cmp(&a.risk)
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
        theme::BORDER,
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
        let wrap_chips = l_content.width() < 300.0;
        let chips_h = if wrap_chips { 50.0 } else { 23.0 };
        let chips_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), l_content.top() + 33.0),
            Vec2::new(l_content.width(), chips_h),
        );
        let counts = |lvl: RiskLevel| snap.devices.iter().filter(|d| d.risk_level == lvl).count();
        let mut chosen: Option<Option<RiskLevel>> = None;
        let selected = state.device_filter;
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(chips_rect)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                let defs: [(Option<RiskLevel>, String, egui::Color32, bool); 5] = [
                    (None, "All".to_owned(), theme::ACCENT, false),
                    (
                        Some(RiskLevel::Ok),
                        format!("Ok {}", counts(RiskLevel::Ok)),
                        theme::OK,
                        true,
                    ),
                    (
                        Some(RiskLevel::Watch),
                        format!("Watch {}", counts(RiskLevel::Watch)),
                        theme::ACCENT,
                        true,
                    ),
                    (
                        Some(RiskLevel::Suspicious),
                        format!("Suspicious {}", counts(RiskLevel::Suspicious)),
                        theme::WARN,
                        true,
                    ),
                    (
                        Some(RiskLevel::Critical),
                        format!("Critical {}", counts(RiskLevel::Critical)),
                        theme::CRITICAL,
                        true,
                    ),
                ];
                ui.spacing_mut().item_spacing = Vec2::new(0.0, 0.0);
                if wrap_chips {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(0.0, 0.0);
                        for (val, label, col, dot) in defs {
                            let resp = w::chip_widget(ui, &label, col, selected == val, dot, None);
                            if resp.clicked() {
                                chosen = Some(val);
                            }
                        }
                    });
                } else {
                    for (val, label, col, dot) in defs {
                        let resp = w::chip_widget(ui, &label, col, selected == val, dot, None);
                        if resp.clicked() {
                            chosen = Some(val);
                        }
                    }
                }
            },
        );
        if let Some(v) = chosen {
            state.device_filter = v;
        }

        // Compact sort selector.
        let sort_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), l_content.top() + 33.0 + chips_h + 3.0),
            Vec2::new(l_content.width(), 22.0),
        );
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(sort_rect)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new("SORT")
                        .font(theme::sans_md(9.5))
                        .color(theme::FAINT),
                );
                for sort in [
                    DeviceSort::Risk,
                    DeviceSort::Traffic,
                    DeviceSort::Name,
                    DeviceSort::Ip,
                ] {
                    let active = state.device_sort == sort;
                    let col = if active { theme::ACCENT } else { theme::DIM };
                    let btn = ui.add(
                        egui::Button::new(
                            egui::RichText::new(sort.label())
                                .font(if active {
                                    theme::sans_sb(10.5)
                                } else {
                                    theme::sans_md(10.5)
                                })
                                .color(col),
                        )
                        .frame(false),
                    );
                    if btn.clicked() {
                        state.device_sort = sort;
                    }
                }
            },
        );

        let list_top = l_content.top() + 86.0 + (chips_h - 23.0);
        let list_rect = Rect::from_min_max(Pos2::new(l_content.left(), list_top), l_content.max);
        if list_rect.height() > 20.0 {
            if filtered.is_empty() {
                let msg = if snap.devices.is_empty() {
                    "No devices discovered yet"
                } else {
                    "No devices match this filter"
                };
                let hint = if snap.devices.is_empty() {
                    "Press S to scan the network"
                } else {
                    "Try clearing the search box or widening the filter"
                };
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 28.0),
                    Align2::CENTER_CENTER,
                    msg,
                    theme::sans_sb(12.0),
                    theme::TEXT,
                );
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 48.0),
                    Align2::CENTER_CENTER,
                    hint,
                    theme::sans(11.0),
                    theme::DIM,
                );
            } else {
                let list_painter = painter.with_clip_rect(list_rect);
                let row_w = (list_rect.width() - 8.0).max(120.0);
                let row_h = 58.0;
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
                                            egui::CornerRadius::ZERO,
                                            theme::alpha(theme::ACCENT, 18),
                                        );
                                        list_painter.rect_stroke(
                                            row,
                                            egui::CornerRadius::ZERO,
                                            egui::Stroke::new(1.0, theme::alpha(theme::ACCENT, 80)),
                                            egui::StrokeKind::Inside,
                                        );
                                    } else if resp.hovered() {
                                        list_painter.rect_filled(
                                            row,
                                            egui::CornerRadius::ZERO,
                                            theme::alpha(theme::RAISED, 150),
                                        );
                                    }
                                    let rcol = theme::risk_color(d.risk_level);
                                    if selected {
                                        list_painter.rect_filled(
                                            Rect::from_min_size(
                                                Pos2::new(row.left(), row.top()),
                                                Vec2::new(2.0, row.height()),
                                            ),
                                            egui::CornerRadius::ZERO,
                                            theme::ACCENT,
                                        );
                                    }
                                    let chip_label = d.risk_level.label();
                                    let chip_font = theme::sans_md(10.5);
                                    let chip_w = w::measure(&list_painter, chip_label, &chip_font);
                                    let chip_x = row.right() - chip_w - 4.0;
                                    let _ = w::paint_chip(
                                        &list_painter,
                                        Pos2::new(chip_x, row.top() + 8.0),
                                        chip_label,
                                        rcol,
                                        false,
                                        None,
                                    );
                                    let name = state.device_label(d);
                                    let name_max = (chip_x - row.left() - 8.0).max(30.0);
                                    list_painter.text(
                                        Pos2::new(row.left() + 4.0, row.top() + 8.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &name,
                                            &theme::sans_sb(12.0),
                                            name_max,
                                        ),
                                        theme::sans_sb(12.0),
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
                                        Pos2::new(row.left() + 4.0, row.top() + 29.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &line2,
                                            &theme::sans(10.5),
                                            row.width() - 12.0,
                                        ),
                                        theme::sans(10.5),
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
                                        format!(
                                            "offline · seen {}",
                                            w::age_from(d.last_seen, snap.now)
                                        )
                                    };
                                    list_painter.text(
                                        Pos2::new(row.left() + 4.0, row.top() + 44.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &line3,
                                            &theme::sans(10.0),
                                            row.width() - 12.0,
                                        ),
                                        theme::sans(10.0),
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
        let content = w::panel_with_header(
            &painter,
            detail,
            "Device",
            Some("no selection"),
            theme::BORDER,
        );
        let c = content.center();
        painter.text(
            Pos2::new(c.x, c.y - 12.0),
            Align2::CENTER_CENTER,
            "Select a device",
            theme::sans_sb(13.0),
            theme::TEXT,
        );
        painter.text(
            Pos2::new(c.x, c.y + 10.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                &painter,
                "Inspect traffic, services and risk from the list",
                &theme::sans(11.5),
                content.width() - 20.0,
            ),
            theme::sans(11.5),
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
    let d_content =
        w::panel_with_header(&painter, detail, "Device", Some(&type_label), theme::BORDER);
    if d_content.width() < 160.0 || d_content.height() < 120.0 {
        return;
    }
    let top = d_content.top();
    let left = d_content.left();
    let right = d_content.right();

    // Identity block
    let narrow_detail = d_content.width() < 420.0;
    let title = state.device_label(d);
    let risk_block_w = if narrow_detail { 134.0 } else { 156.0 };
    let name_max = (d_content.width() - risk_block_w - 12.0).max(50.0);
    let title_font = if narrow_detail {
        theme::display(19.5)
    } else {
        theme::display(22.0)
    };
    painter.text(
        Pos2::new(left, top),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &title, &title_font, name_max),
        title_font,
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
        Pos2::new(left, top + 31.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &id_line, &theme::sans(11.5), name_max),
        theme::sans(11.5),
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
        hw_line = format!(
            "discovered by {}",
            if d.discovered_by.is_empty() {
                "—".to_owned()
            } else {
                d.discovered_by.join(", ")
            }
        );
    }
    painter.text(
        Pos2::new(left, top + 49.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &hw_line, &theme::sans(11.0), name_max),
        theme::sans(11.0),
        theme::FAINT,
    );

    // Risk block
    let rx = right - risk_block_w;
    w::caption(&painter, Pos2::new(rx, top + 2.0), "Risk score", theme::DIM);
    let score_txt = format!("{:.0}", d.risk.clamp(0.0, 100.0));
    let score_font = theme::display(if narrow_detail { 24.0 } else { 27.0 });
    let sw = w::measure(&painter, &score_txt, &score_font);
    painter.text(
        Pos2::new(rx, top + 19.0),
        Align2::LEFT_TOP,
        &score_txt,
        score_font,
        risk_col,
    );
    painter.text(
        Pos2::new(rx + sw + 7.0, top + 23.0),
        Align2::LEFT_TOP,
        d.risk_level.label(),
        theme::sans_md(if narrow_detail { 10.0 } else { 11.0 }),
        risk_col,
    );
    painter.text(
        Pos2::new(rx + sw + 7.0, top + 40.0),
        Align2::LEFT_TOP,
        "out of 100",
        theme::sans(10.5),
        theme::FAINT,
    );
    let (delta_txt, delta_col) = if d.risk_delta.abs() < 0.05 {
        ("steady".to_owned(), theme::FAINT)
    } else if d.risk_delta > 0.0 {
        (format!("+{:.1}", d.risk_delta), theme::WARN)
    } else {
        (format!("-{:.1}", d.risk_delta.abs()), theme::OK)
    };
    let delta_font = theme::sans_md(10.5);
    let delta_w = w::measure(&painter, &delta_txt, &delta_font);
    painter.text(
        Pos2::new(rx + risk_block_w - delta_w, top + 40.0),
        Align2::LEFT_TOP,
        delta_txt,
        delta_font,
        delta_col,
    );
    w::usage_bar(
        &painter,
        Rect::from_min_size(Pos2::new(rx, top + 62.0), Vec2::new(risk_block_w, 3.0)),
        d.risk / 100.0,
        risk_col,
    );
    if !d.risk_history.is_empty() {
        let spark = Rect::from_min_size(Pos2::new(rx, top + 68.0), Vec2::new(risk_block_w, 13.0));
        w::sparkline(&painter, spark, &d.risk_history, risk_col);
    }

    // Summary chips
    let mut cx = left;
    let chip_y = top + 94.0;
    let chips: [(String, egui::Color32); 5] = [
        (format!("↓ {}", w::mbps(d.down_mbps)), theme::ACCENT),
        (format!("↑ {}", w::mbps(d.up_mbps)), theme::UPLOAD),
        (
            format!(
                "{} down · {} up",
                w::human_bytes(d.bytes_down),
                w::human_bytes(d.bytes_up)
            ),
            theme::DIM,
        ),
        (
            if d.open_ports.is_empty() {
                "No open ports".to_owned()
            } else {
                format!("{} open ports", d.open_ports.len())
            },
            if d.open_ports.is_empty() {
                theme::FAINT
            } else {
                theme::WARN
            },
        ),
        (
            if d.online {
                "Online".to_owned()
            } else {
                "Offline".to_owned()
            },
            if d.online { theme::OK } else { theme::FAINT },
        ),
    ];
    let chip_font = theme::sans_md(11.0);
    let mut chip_row_y = chip_y;
    let mut chip_rows = 1usize;
    for (label, col) in &chips {
        let cw = w::measure(&painter, label, &chip_font);
        if cx > left && cx + cw > right {
            cx = left;
            chip_row_y += 17.0;
            chip_rows += 1;
        }
        if chip_rows > 2 || cx + cw > right + 1.0 {
            continue;
        }
        w::paint_chip(
            &painter,
            Pos2::new(cx, chip_row_y - 8.5),
            label,
            *col,
            false,
            None,
        );
        cx += cw + 16.0;
    }
    let chips_extra = if chip_rows > 1 { 17.0 } else { 0.0 };

    // Quick actions.
    let ctx = ui.ctx().clone();
    let action_y = top + 108.0 + chips_extra;
    let rename_rect = Rect::from_min_size(Pos2::new(left, action_y), Vec2::new(60.0, 24.0));
    let flows_rect = Rect::from_min_size(Pos2::new(left + 65.0, action_y), Vec2::new(80.0, 24.0));
    let timeline_rect =
        Rect::from_min_size(Pos2::new(left + 150.0, action_y), Vec2::new(66.0, 24.0));
    let copy_rect = Rect::from_min_size(Pos2::new(left + 221.0, action_y), Vec2::new(58.0, 24.0));
    if device_action_button(
        ui,
        &painter,
        rename_rect,
        "Rename",
        "dev-rename",
        false,
        theme::ACCENT,
    ) {
        state.start_rename(d.ip, title.clone());
    }
    if device_action_button(
        ui,
        &painter,
        flows_rect,
        "Open flows",
        "dev-open-flows",
        false,
        theme::ACCENT,
    ) {
        state.selected_flow = None;
        state.traffic_class = None;
        state.traffic_scope = crate::gui::TrafficScope::All;
        state.traffic_search = d.ip.to_string();
        state.view = View::Traffic;
    }
    if device_action_button(
        ui,
        &painter,
        timeline_rect,
        "Timeline",
        "dev-open-timeline",
        false,
        theme::ACCENT,
    ) {
        state.open_device_timeline(d.ip);
    }
    if device_action_button(
        ui,
        &painter,
        copy_rect,
        "Copy IP",
        "dev-copy-ip",
        false,
        theme::ACCENT,
    ) {
        state.copy_text(&ctx, "Device IP", d.ip.to_string());
    }

    // Active finding strip (if any)
    let mut y = top + 140.0 + chips_extra;
    let has_finding = !d.finding_ids.is_empty()
        || d.top_finding
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    if has_finding {
        let strip = Rect::from_min_size(Pos2::new(left, y), Vec2::new(d_content.width(), 24.0));
        let sev_finding = snap
            .findings
            .iter()
            .filter(|f| {
                if d.finding_ids.is_empty() {
                    f.device_ip == Some(d.ip)
                } else {
                    d.finding_ids.contains(&f.id)
                }
            })
            .max_by_key(|f| f.severity.rank());
        let sev_col = sev_finding
            .map(|f| theme::severity_color(f.severity))
            .unwrap_or(risk_col);
        painter.rect_filled(strip, egui::CornerRadius::ZERO, theme::alpha(sev_col, 16));
        let label = sev_finding
            .map(|f| f.severity.label().to_owned())
            .unwrap_or_else(|| "Finding".to_owned());
        let chip_w = w::paint_chip(
            &painter,
            Pos2::new(strip.left() + 8.0, strip.center().y - 8.0),
            &label,
            sev_col,
            true,
            Some(66.0),
        );
        let msg = d.top_finding.clone().unwrap_or_default();
        let reserve = if sev_finding.is_some() { 84.0 } else { 8.0 };
        let msg_x = strip.left() + 8.0 + chip_w + 10.0;
        let msg_max = (strip.right() - reserve - msg_x).max(20.0);
        painter.text(
            Pos2::new(msg_x, strip.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &msg, &theme::sans_md(11.0), msg_max),
            theme::sans_md(11.0),
            theme::TEXT,
        );
        if let Some(sf) = sev_finding {
            let open_txt = "Open finding >";
            let of_w = w::measure(&painter, open_txt, &theme::sans_md(10.5));
            painter.text(
                Pos2::new(strip.right() - 10.0, strip.center().y),
                Align2::RIGHT_CENTER,
                open_txt,
                theme::sans_md(10.5),
                sev_col,
            );
            let sresp = ui.interact(
                strip,
                ui.scope_id().with("dev-open-finding"),
                Sense::click(),
            );
            if sresp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if sresp.clicked() {
                let id = sf.id.clone();
                let muted = state.finding_muted(&id);
                state.open_finding(id, muted);
            }
            let _ = of_w;
        }
        y += 34.0;
    }

    // Bandwidth chart
    let chart_h = (d_content.height() * 0.23).clamp(80.0, 180.0);
    let chart_rect = Rect::from_min_size(
        Pos2::new(left, y + 22.0),
        Vec2::new(d_content.width(), chart_h),
    );
    w::caption(&painter, Pos2::new(left, y + 2.0), "Bandwidth", theme::DIM);
    let legend_y = y + 2.0;
    let up_label = format!("Up {}", w::mbps(d.up_mbps));
    let up_w = w::measure(&painter, &up_label, &theme::sans(10.5)) + 13.0;
    w::legend_item(
        &painter,
        Pos2::new(right - up_w, legend_y),
        theme::UPLOAD,
        &up_label,
        theme::sans(10.5),
        theme::DIM,
    );
    let dn_label = format!("Down {}", w::mbps(d.down_mbps));
    let dn_w = w::measure(&painter, &dn_label, &theme::sans(10.5)) + 13.0;
    if right - up_w - dn_w - 12.0 > left + 80.0 {
        w::legend_item(
            &painter,
            Pos2::new(right - up_w - dn_w - 12.0, legend_y),
            theme::ACCENT,
            &dn_label,
            theme::sans(10.5),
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
        w::caption(
            &painter,
            Pos2::new(left, flows_top),
            "Top flows",
            theme::DIM,
        );
        let count_txt = format!("{} flows", flows.len());
        let cw = w::measure(&painter, &count_txt, &theme::sans(10.5));
        painter.text(
            Pos2::new(right - cw, flows_top),
            Align2::LEFT_TOP,
            count_txt,
            theme::sans(10.5),
            theme::FAINT,
        );

        let cols_y = flows_top + 20.0;
        let narrow_flows = d_content.width() < 380.0;
        let bytes_col_w = if narrow_flows { 62.0 } else { 80.0 };
        let class_col_w = if narrow_flows { 72.0 } else { 110.0 };
        w::table_header(&painter, Pos2::new(left, cols_y), "Peer", theme::FAINT);
        painter.text(
            Pos2::new(right - bytes_col_w - class_col_w - 16.0, cols_y),
            Align2::LEFT_TOP,
            w::fit_text(&painter, "Class", &theme::sans_md(10.5), class_col_w),
            theme::sans_md(10.5),
            theme::FAINT,
        );
        let bw_txt = "Traffic";
        let btw = w::measure(&painter, bw_txt, &theme::sans_md(10.5));
        painter.text(
            Pos2::new(right - btw, cols_y),
            Align2::LEFT_TOP,
            bw_txt,
            theme::sans_md(10.5),
            theme::FAINT,
        );
        let rows_top = cols_y + 19.0;
        let row_h = 28.0;
        let reserve = if d_content.height() >= 460.0 {
            112.0
        } else {
            0.0
        };
        let rows_bottom = d_content.bottom() - reserve;
        let max_rows = ((rows_bottom - rows_top) / row_h).floor().max(0.0) as usize;
        if flows.is_empty() {
            painter.text(
                Pos2::new(left, rows_top + 4.0),
                Align2::LEFT_TOP,
                "No active flows for this device",
                theme::sans(9.5),
                theme::FAINT,
            );
        } else {
            for (idx, f) in flows.iter().take(max_rows).enumerate() {
                let row = Rect::from_min_size(
                    Pos2::new(left, rows_top + idx as f32 * row_h),
                    Vec2::new(d_content.width(), row_h),
                );
                let fresp =
                    ui.interact(row, ui.scope_id().with(("dev-flow", f.id)), Sense::click());
                if fresp.hovered() {
                    painter.rect_filled(
                        row,
                        egui::CornerRadius::ZERO,
                        theme::alpha(theme::DEEP, 170),
                    );
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                painter.line_segment(
                    [
                        Pos2::new(row.left(), row.bottom() - 0.5),
                        Pos2::new(row.right(), row.bottom() - 0.5),
                    ],
                    egui::Stroke::new(1.0, theme::alpha(theme::BORDER, 150)),
                );
                let ccol = theme::class_color(&f.class_label);
                let peer = if !f.peer_label.is_empty() {
                    format!("{} · {}", f.peer_label, f.peer_ip)
                } else {
                    format!("{}:{} · {}", f.peer_ip, f.peer_port, f.proto)
                };
                let peer_max = (row.width() - class_col_w - bytes_col_w - 16.0).max(40.0);
                painter.text(
                    Pos2::new(row.left() + 2.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &peer, &theme::sans(11.5), peer_max),
                    theme::sans(11.5),
                    theme::TEXT,
                );
                painter.text(
                    Pos2::new(right - bytes_col_w - class_col_w - 16.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &f.class_label, &theme::sans(11.0), class_col_w),
                    theme::sans(11.0),
                    ccol,
                );
                painter.text(
                    Pos2::new(right, row.center().y),
                    Align2::RIGHT_CENTER,
                    w::human_bytes(f.bytes),
                    theme::sans(11.0),
                    theme::DIM,
                );
                if fresp.clicked() {
                    state.inspect_flow(f.id);
                }
            }
            if flows.len() > max_rows && max_rows > 0 {
                let more = format!("+{} more in Traffic", flows.len() - max_rows);
                painter.text(
                    Pos2::new(right, rows_bottom - 3.0),
                    Align2::RIGHT_BOTTOM,
                    w::fit_text(&painter, &more, &theme::sans(10.5), d_content.width()),
                    theme::sans(10.5),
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
        if spare > 78.0 && max_rows > 0 {
            let sec_top = (d_content.bottom() - 96.0).max(used_bottom + 14.0);
            painter.line_segment(
                [
                    Pos2::new(left, sec_top - 6.0),
                    Pos2::new(right, sec_top - 6.0),
                ],
                egui::Stroke::new(1.0, theme::alpha(theme::BORDER, 150)),
            );
            let one_col = d_content.width() < 380.0;
            let col_gap = 28.0;
            let col_w = if one_col {
                d_content.width()
            } else {
                ((d_content.width() - col_gap) * 0.5).max(120.0)
            };
            let col_l = left;
            let col_r = left + col_w + col_gap;

            w::caption(
                &painter,
                Pos2::new(col_l, sec_top),
                "Ports & services",
                theme::DIM,
            );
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
                let ly = sec_top + 22.0 + idx as f32 * 20.0;
                if ly + 14.0 > d_content.bottom() {
                    break;
                }
                painter.text(
                    Pos2::new(col_l, ly),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, line, &theme::sans(11.0), col_w),
                    theme::sans(11.0),
                    if idx == 0 { theme::TEXT } else { theme::DIM },
                );
            }

            if one_col {
                return;
            }
            w::caption(
                &painter,
                Pos2::new(col_r, sec_top),
                "Identity evidence",
                theme::DIM,
            );
            if d.evidence.is_empty() {
                let fallback = format!(
                    "{} ({:.0}% confidence)",
                    d.device_type,
                    (d.type_confidence * 100.0).clamp(0.0, 100.0)
                );
                painter.text(
                    Pos2::new(col_r, sec_top + 22.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &fallback, &theme::sans(11.0), col_w),
                    theme::sans(11.0),
                    theme::DIM,
                );
            } else {
                for (idx, ev) in d.evidence.iter().take(4).enumerate() {
                    let ly = sec_top + 22.0 + idx as f32 * 20.0;
                    if ly + 14.0 > d_content.bottom() {
                        break;
                    }
                    painter.text(
                        Pos2::new(col_r, ly),
                        Align2::LEFT_TOP,
                        w::fit_text(&painter, ev, &theme::sans(11.0), col_w),
                        theme::sans(11.0),
                        theme::DIM,
                    );
                }
            }
        }
    }
}
