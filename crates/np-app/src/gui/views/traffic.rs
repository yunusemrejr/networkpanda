use crate::gui::views::{search_box, status_dot};
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{self, Align, Align2, Layout, Pos2, Rect, Sense, Ui, UiBuilder, Vec2};
use np_core::model::Snapshot;

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 320.0 || area.height() < 160.0 {
        return;
    }

    // ---- Filter band ----
    let band_gap = 10.0;
    let search_w = (area.width() * 0.32).clamp(220.0, 360.0);
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, 27.0));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.traffic_search,
        "ip, host, port, protocol, class…",
        &mut state.focus_traffic_search,
    );
    let hint = "Double-click a flow to inspect its device";
    let hint_w = w::measure(&painter, hint, &theme::sans(11.0));
    if search_rect.right() + hint_w + 24.0 < area.right() {
        painter.text(
            Pos2::new(area.right() - hint_w, area.top() + 6.0),
            Align2::LEFT_TOP,
            hint,
            theme::sans(11.0),
            theme::FAINT,
        );
    }

    // Class chips (built from active totals + any extra flow labels).
    let mut classes: Vec<(String, u64, egui::Color32)> = Vec::new();
    for c in &snap.class_totals {
        classes.push((c.label.clone(), c.bytes, theme::class_color(&c.label)));
    }
    classes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let chips_rect = Rect::from_min_size(
        Pos2::new(area.left(), area.top() + 33.0),
        Vec2::new(area.width(), 150.0),
    );
    let mut chips_h = 23.0_f32;
    let mut chosen: Option<Option<String>> = None;
    let current = state.traffic_class.clone();
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(chips_rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(2.0, 4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if w::chip_widget(ui, "All", theme::CYAN, current.is_none(), false, None).clicked()
                {
                    chosen = Some(None);
                }
                for (label, _bytes, col) in &classes {
                    let sel = current.as_deref() == Some(label.as_str());
                    if w::chip_widget(ui, label, *col, sel, true, None).clicked() {
                        chosen = Some(Some(label.clone()));
                    }
                }
            });
            chips_h = ui.min_rect().height().max(23.0);
        },
    );
    if let Some(c) = chosen {
        state.traffic_class = c;
    }

    // ---- Flow table ----
    let band_h = 33.0 + chips_h + 4.0;
    let table_rect = Rect::from_min_max(
        Pos2::new(area.left(), area.top() + band_h + band_gap),
        area.max,
    );
    if table_rect.height() < 80.0 {
        return;
    }

    let query = state.traffic_search.trim().to_ascii_lowercase();
    let want_class = state.traffic_class.as_deref();
    let filtered: Vec<&np_core::model::FlowView> = snap
        .flows
        .iter()
        .filter(|f| {
            if let Some(c) = want_class {
                if !f.class_label.eq_ignore_ascii_case(c) {
                    return false;
                }
            }
            if query.is_empty() {
                return true;
            }
            let mut hay = String::new();
            hay.push_str(&f.src_ip.to_string());
            hay.push(':');
            hay.push_str(&f.src_port.to_string());
            hay.push(' ');
            hay.push_str(&f.dst_ip.to_string());
            hay.push(':');
            hay.push_str(&f.dst_port.to_string());
            hay.push(' ');
            hay.push_str(&f.device_ip.to_string());
            hay.push(' ');
            hay.push_str(&f.device_name);
            hay.push(' ');
            hay.push_str(&f.peer_ip.to_string());
            hay.push(' ');
            hay.push_str(&f.peer_label);
            hay.push(' ');
            hay.push_str(&f.proto);
            hay.push(' ');
            hay.push_str(&f.class_label);
            hay.push(' ');
            hay.push_str(&f.direction);
            if let Some(s) = &f.sni_host {
                hay.push_str(s);
                hay.push(' ');
            }
            if let Some(s) = &f.http_host {
                hay.push_str(s);
                hay.push(' ');
            }
            if let Some(s) = &f.dns_name {
                hay.push_str(s);
                hay.push(' ');
            }
            hay.to_ascii_lowercase().contains(&query)
        })
        .collect();

    let shown_bytes: u64 = filtered.iter().map(|f| f.bytes).sum();
    let shown_pkts: u64 = filtered.iter().map(|f| f.packets).sum();
    let header_right = format!(
        "{} flow{} · {} · {} pkts",
        filtered.len(),
        if filtered.len() == 1 { "" } else { "s" },
        w::human_bytes(shown_bytes),
        w::compact_count(shown_pkts)
    );
    let content = w::panel_with_header(
        &painter,
        table_rect,
        "Flows",
        Some(&header_right),
        theme::CYAN,
    );
    if content.width() < 200.0 || content.height() < 40.0 {
        return;
    }

    // Column geometry (right-aligned numeric columns end at the x_*_r edges).
    let right_edge = content.right() - 9.0;
    let dot_w = 16.0;
    let age_w = 42.0;
    let pkts_w = 54.0;
    let bytes_w = 70.0;
    let rate_w = 64.0;
    let class_w = (content.width() * 0.12).clamp(76.0, 132.0);
    let device_w = (content.width() * 0.16).clamp(88.0, 190.0);
    let x0 = content.left();
    let x_dev = x0 + dot_w;
    let x_age_r = right_edge;
    let x_pkts_r = x_age_r - age_w;
    let x_bytes_r = x_pkts_r - pkts_w;
    let x_rate_r = x_bytes_r - bytes_w;
    let x_class = x_rate_r - rate_w - 8.0 - class_w;
    let x_peer = x_dev + device_w + 10.0;
    let peer_w = (x_class - 8.0 - x_peer).max(60.0);

    // Header
    let head_y = content.top();
    w::table_header(&painter, Pos2::new(x_dev, head_y), "Device", theme::FAINT);
    w::table_header(&painter, Pos2::new(x_peer, head_y), "Peer", theme::FAINT);
    w::table_header(&painter, Pos2::new(x_class, head_y), "Class", theme::FAINT);
    let right_hdr = |label: &str, x: f32| {
        let tw = w::measure(&painter, label, &theme::sans_md(10.5));
        painter.text(
            Pos2::new(x - tw, head_y),
            Align2::LEFT_TOP,
            label,
            theme::sans_md(10.5),
            theme::FAINT,
        );
    };
    right_hdr("Rate", x_rate_r);
    right_hdr("Traffic", x_bytes_r);
    right_hdr("Packets", x_pkts_r);
    right_hdr("Age", x_age_r);
    painter.line_segment(
        [
            Pos2::new(content.left(), head_y + 19.0),
            Pos2::new(content.right(), head_y + 19.0),
        ],
        egui::Stroke::new(1.0, theme::alpha(theme::BORDER, 130)),
    );

    let list_top = head_y + 24.0;
    let list_rect = Rect::from_min_max(Pos2::new(content.left(), list_top), content.max);
    if filtered.is_empty() {
        let c = list_rect.center();
        let (msg, sub) = if snap.flows.is_empty() {
            (
                "Waiting for traffic…",
                "Flows appear here as packets are captured",
            )
        } else {
            (
                "No flows match this filter",
                "Clear search or choose another class",
            )
        };
        painter.text(
            Pos2::new(c.x, c.y - 8.0),
            Align2::CENTER_CENTER,
            msg,
            theme::sans_sb(12.5),
            theme::TEXT,
        );
        painter.text(
            Pos2::new(c.x, c.y + 12.0),
            Align2::CENTER_CENTER,
            sub,
            theme::sans(11.0),
            theme::FAINT,
        );
        return;
    }

    let row_h = 30.0;
    let row_w = (list_rect.width() - 8.0).max(160.0);
    let list_painter = painter.with_clip_rect(list_rect);
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(list_rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            egui::ScrollArea::vertical()
                .id_salt("traffic-flows-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for f in &filtered {
                        let (row, resp) =
                            ui.allocate_exact_size(Vec2::new(row_w, row_h), Sense::click());
                        if row.bottom() < list_rect.top() - row_h
                            || row.top() > list_rect.bottom() + row_h
                        {
                            continue;
                        }
                        list_painter.line_segment(
                            [
                                Pos2::new(row.left(), row.bottom() - 0.5),
                                Pos2::new(row.right(), row.bottom() - 0.5),
                            ],
                            egui::Stroke::new(1.0, theme::alpha(theme::BORDER, 150)),
                        );
                        if resp.hovered() {
                            list_painter.rect_filled(
                                row,
                                egui::CornerRadius::ZERO,
                                theme::alpha(theme::DEEP, 160),
                            );
                        }
                        let cy = row.center().y;
                        let ccol = theme::class_color(&f.class_label);
                        status_dot(&list_painter, Pos2::new(x0 + 5.0, cy), ccol, false);

                        let dev = if f.device_name.is_empty() {
                            f.device_ip.to_string()
                        } else {
                            f.device_name.clone()
                        };
                        list_painter.text(
                            Pos2::new(x_dev, cy),
                            Align2::LEFT_CENTER,
                            w::fit_text(&list_painter, &dev, &theme::sans_md(11.5), device_w),
                            theme::sans_md(11.5),
                            theme::TEXT,
                        );
                        let mut peer = String::new();
                        if !f.peer_label.is_empty() {
                            peer.push_str(&f.peer_label);
                            peer.push_str(" · ");
                        }
                        peer.push_str(&f.peer_ip.to_string());
                        peer.push(':');
                        peer.push_str(&f.peer_port.to_string());
                        list_painter.text(
                            Pos2::new(x_peer, cy),
                            Align2::LEFT_CENTER,
                            w::fit_text(&list_painter, &peer, &theme::sans(11.5), peer_w),
                            theme::sans(11.5),
                            if f.peer_label.is_empty() {
                                theme::DIM
                            } else {
                                theme::TEXT
                            },
                        );
                        let (chip_label, chip_col) = if f.own_scan {
                            ("own scan".to_owned(), theme::CYAN)
                        } else {
                            (f.class_label.clone(), ccol)
                        };
                        let _ = w::paint_chip(
                            &list_painter,
                            Pos2::new(x_class, cy - 8.5),
                            &chip_label,
                            chip_col,
                            false,
                            Some(class_w - 2.0),
                        );
                        list_painter.text(
                            Pos2::new(x_rate_r, cy),
                            Align2::RIGHT_CENTER,
                            w::mbps(f.rate_mbps),
                            theme::sans_md(11.0),
                            theme::CYAN,
                        );
                        list_painter.text(
                            Pos2::new(x_bytes_r, cy),
                            Align2::RIGHT_CENTER,
                            w::human_bytes(f.bytes),
                            theme::sans(11.0),
                            theme::DIM,
                        );
                        list_painter.text(
                            Pos2::new(x_pkts_r, cy),
                            Align2::RIGHT_CENTER,
                            w::compact_count(f.packets),
                            theme::sans(11.0),
                            theme::DIM,
                        );
                        list_painter.text(
                            Pos2::new(x_age_r, cy),
                            Align2::RIGHT_CENTER,
                            w::age_from(f.last_seen, snap.now),
                            theme::sans(10.5),
                            theme::FAINT,
                        );
                        if resp.double_clicked() {
                            state.inspect(f.device_ip);
                        }
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if f.own_scan {
                            resp.on_hover_text(
                                "Generated by networkpanda's own scan — excluded from risk",
                            );
                        }
                    }
                });
        },
    );
}
