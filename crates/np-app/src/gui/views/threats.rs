use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{
    self, Align, Align2, Layout, Painter, Pos2, Rect, Sense, Stroke, Ui, UiBuilder, Vec2,
};
use np_core::model::{Finding, Snapshot};

fn draw_wrapped(
    painter: &Painter,
    pos: Pos2,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
    width: f32,
) -> f32 {
    if width < 20.0 || text.trim().is_empty() {
        return 0.0;
    }
    let galley = w::layout_wrapped(painter, text, font, color, width);
    let h = galley.size().y;
    painter.galley(pos, galley, color);
    h
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink(10.0);
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    let gap = 10.0;
    let left_w = (area.width() * 0.42).clamp(310.0, 470.0);
    let list_rect = Rect::from_min_size(area.min, Vec2::new(left_w, area.height()));
    let detail_rect = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, area.top()),
        Vec2::new(area.width() - left_w - gap, area.height()),
    );

    let mut sorted: Vec<&Finding> = snap.findings.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
            b.last_seen
                .partial_cmp(&a.last_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });

    let active_id = state
        .selected_finding
        .clone()
        .filter(|id| sorted.iter().any(|f| &f.id == id))
        .or_else(|| sorted.first().map(|f| f.id.clone()));
    let selected = active_id
        .as_ref()
        .and_then(|id| sorted.iter().find(|f| &f.id == id).copied());

    // ---- Findings list ----
    let header_right = format!("{} active", sorted.len());
    let l_content = w::panel_with_header(
        &painter,
        list_rect,
        "Findings",
        Some(&header_right),
        if snap.totals.findings_high > 0 {
            theme::RED
        } else {
            theme::AMBER
        },
    );
    if l_content.width() > 100.0 && l_content.height() > 30.0 {
        if sorted.is_empty() {
            let c = l_content.center();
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
                    "You are clear for now — new issues appear here",
                    &theme::mono(9.5),
                    l_content.width() - 20.0,
                ),
                theme::mono(9.5),
                theme::FAINT,
            );
        } else {
            let row_w = (l_content.width() - 8.0).max(140.0);
            let row_h = 66.0;
            let list_painter = painter.with_clip_rect(l_content);
            ui.scope_builder(
                UiBuilder::new()
                    .max_rect(l_content)
                    .layout(Layout::top_down(Align::LEFT)),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("threats-list-scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for f in &sorted {
                                let (row, resp) = ui.allocate_exact_size(
                                    Vec2::new(row_w, row_h),
                                    Sense::click(),
                                );
                                if row.bottom() < l_content.top() - row_h
                                    || row.top() > l_content.bottom() + row_h
                                {
                                    continue;
                                }
                                let is_sel = selected.map(|s| s.id == f.id).unwrap_or(false);
                                if is_sel {
                                    list_painter.rect_filled(
                                        row,
                                        egui::CornerRadius::same(2),
                                        theme::alpha(theme::CYAN, 18),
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
                                let sev_col = theme::severity_color(f.severity);
                                let _ = w::paint_chip(
                                    &list_painter,
                                    Pos2::new(row.left() + 10.0, row.top() + 8.0),
                                    f.severity.label(),
                                    sev_col,
                                    f.severity.rank() >= 3,
                                    None,
                                );
                                let cat = f.category.to_ascii_uppercase();
                                let cat_x = row.left() + 10.0
                                    + w::measure(&list_painter, f.severity.label(), &theme::mono_md(9.5))
                                    + 20.0;
                                list_painter.text(
                                    Pos2::new(cat_x, row.top() + 11.0),
                                    Align2::LEFT_TOP,
                                    &cat,
                                    theme::mono_md(9.0),
                                    theme::FAINT,
                                );
                                let age_txt = w::age_from(f.last_seen, snap.now);
                                let aw = w::measure(&list_painter, &age_txt, &theme::mono(9.0));
                                list_painter.text(
                                    Pos2::new(row.right() - aw - 4.0, row.top() + 11.0),
                                    Align2::LEFT_TOP,
                                    age_txt,
                                    theme::mono(9.0),
                                    theme::FAINT,
                                );
                                list_painter.text(
                                    Pos2::new(row.left() + 10.0, row.top() + 29.0),
                                    Align2::LEFT_TOP,
                                    w::fit_text(
                                        &list_painter,
                                        &f.title,
                                        &theme::mono_bd(11.0),
                                        row.width() - 20.0,
                                    ),
                                    theme::mono_bd(11.0),
                                    theme::TEXT,
                                );
                                let detail = if f.device_name.is_empty() {
                                    f.detail.clone()
                                } else {
                                    format!("{} · {}", f.device_name, f.detail)
                                };
                                list_painter.text(
                                    Pos2::new(row.left() + 10.0, row.top() + 46.0),
                                    Align2::LEFT_TOP,
                                    w::fit_text(
                                        &list_painter,
                                        &detail,
                                        &theme::mono(9.5),
                                        row.width() - 20.0,
                                    ),
                                    theme::mono(9.5),
                                    theme::DIM,
                                );
                                list_painter.line_segment(
                                    [
                                        Pos2::new(row.left() + 4.0, row.bottom()),
                                        Pos2::new(row.right() - 4.0, row.bottom()),
                                    ],
                                    Stroke::new(1.0, theme::alpha(theme::BORDER, 110)),
                                );
                                if resp.clicked() {
                                    state.selected_finding = Some(f.id.clone());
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

    // ---- Detail panel ----
    match selected {
        None => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("all clear"),
                theme::LIME,
            );
            if content.width() < 160.0 || content.height() < 80.0 {
                return;
            }
            let left = content.left();
            let right = content.right();
            let mut y = content.top() + 6.0;
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                "ALL CLEAR",
                theme::display(25.0),
                theme::LIME,
            );
            y += 38.0;
            let sub = if snap.devices.is_empty() {
                "No devices yet — run a network scan to start watching."
            } else {
                "No port scans, DNS tunneling or data exfiltration detected."
            };
            y += draw_wrapped(
                &painter,
                Pos2::new(left, y),
                sub,
                theme::mono(11.0),
                theme::DIM,
                right - left,
            ) + 18.0;
            w::caption(&painter, Pos2::new(left, y), "WHAT WE WATCH", theme::FAINT);
            y += 20.0;
            let checks = [
                ("Port scans and risky exposed services", theme::CYAN),
                ("DNS tunneling and data exfiltration", theme::VIOLET),
                ("Device anomalies and unusual traffic", theme::AMBER),
            ];
            for (txt, col) in checks {
                if y + 20.0 > content.bottom() {
                    break;
                }
                status_dot(&painter, Pos2::new(left + 5.0, y + 7.0), col, false);
                painter.text(
                    Pos2::new(left + 16.0, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, txt, &theme::mono(10.0), right - left - 20.0),
                    theme::mono(10.0),
                    theme::TEXT,
                );
                y += 23.0;
            }
            y += 12.0;
            if y + 26.0 < content.bottom() {
                let stats = format!(
                    "{} devices monitored · {} flows · {} packets analysed",
                    snap.devices.len(),
                    snap.totals.flows_total,
                    w::compact_count(snap.capture.packets)
                );
                painter.text(
                    Pos2::new(left, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &stats, &theme::mono(9.5), right - left),
                    theme::mono(9.5),
                    theme::FAINT,
                );
            }
        }
        Some(f) => {
            let sev_col = theme::severity_color(f.severity);
            let d_content = w::panel_with_header(
                &painter,
                detail_rect,
                "Finding",
                Some(&f.category.to_ascii_uppercase()),
                sev_col,
            );
            if d_content.width() < 160.0 || d_content.height() < 100.0 {
                return;
            }
            let left = d_content.left();
            let right = d_content.right();
            let width = d_content.width();
            let mut y = d_content.top();

            // Severity + meta line
            let chip_w = w::paint_chip(
                &painter,
                Pos2::new(left, y - 2.0),
                f.severity.label(),
                sev_col,
                true,
                None,
            );
            let meta = format!(
                "first {} · last {} · {} hit{}",
                w::age_from(f.first_seen, snap.now),
                w::age_from(f.last_seen, snap.now),
                f.hits,
                if f.hits == 1 { "" } else { "s" }
            );
            let mw = w::measure(&painter, &meta, &theme::mono(9.0));
            if left + chip_w + mw + 28.0 < right {
                painter.text(
                    Pos2::new(right - mw, y + 3.0),
                    Align2::LEFT_TOP,
                    meta,
                    theme::mono(9.0),
                    theme::FAINT,
                );
            }
            y += 26.0;

            // Title
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                w::fit_text(&painter, &f.title, &theme::display(16.0), width),
                theme::display(16.0),
                theme::TEXT,
            );
            y += 26.0;

            // Device + action button
            let mut dev_txt = String::new();
            if !f.device_name.is_empty() {
                dev_txt.push_str(&f.device_name);
            }
            if let Some(ip) = f.device_ip {
                if !dev_txt.is_empty() && !dev_txt.contains(&ip.to_string()) {
                    dev_txt.push_str(" · ");
                }
                dev_txt.push_str(&ip.to_string());
            }
            let btn_w = 118.0;
            let has_btn = f.device_ip.is_some();
            let dev_max = if has_btn { width - btn_w - 16.0 } else { width };
            if !dev_txt.is_empty() {
                painter.text(
                    Pos2::new(left, y + 2.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &dev_txt, &theme::mono(10.0), dev_max.max(40.0)),
                    theme::mono(10.0),
                    theme::DIM,
                );
            }
            if let Some(ip) = f.device_ip {
                let btn = Rect::from_min_size(
                    Pos2::new(right - btn_w, y - 3.0),
                    Vec2::new(btn_w, 24.0),
                );
                let resp = ui.interact(btn, ui.scope_id().with(("threat-open", f.id.as_str())), Sense::click());
                let hovered = resp.hovered();
                w::panel_bg(
                    &painter,
                    btn,
                    if hovered { theme::RAISED } else { theme::PANEL2 },
                    if hovered { theme::CYAN } else { theme::BORDER },
                );
                let label = "OPEN DEVICE";
                let lw = w::measure(&painter, label, &theme::mono_md(9.5));
                painter.text(
                    Pos2::new(btn.center().x - lw / 2.0, btn.center().y),
                    Align2::LEFT_CENTER,
                    label,
                    theme::mono_md(9.5),
                    if hovered { theme::CYAN } else { theme::TEXT },
                );
                if hovered {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    state.inspect(ip);
                }
            }
            y += 26.0;
            painter.line_segment(
                [
                    Pos2::new(left, y),
                    Pos2::new(right, y),
                ],
                Stroke::new(1.0, theme::alpha(theme::BORDER, 140)),
            );
            y += 14.0;

            // Observed
            w::caption(&painter, Pos2::new(left, y), "OBSERVED", theme::FAINT);
            y += 17.0;
            y += draw_wrapped(&painter, Pos2::new(left, y), &f.detail, theme::mono(10.5), theme::TEXT, width);
            y += 16.0;

            // Meaning
            if y + 30.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "WHY IT MATTERS", theme::FAINT);
                y += 17.0;
                y += draw_wrapped(
                    &painter,
                    Pos2::new(left, y),
                    &f.meaning,
                    theme::mono(10.5),
                    theme::DIM,
                    width,
                );
                y += 16.0;
            }

            // Advice box
            if y + 44.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "WHAT TO DO", sev_col);
                y += 17.0;
                let avail_h = (d_content.bottom() - y).max(20.0);
                let galley = w::layout_wrapped(
                    &painter,
                    &f.advice,
                    theme::mono(10.5),
                    theme::TEXT,
                    width - 22.0,
                );
                let box_h = (galley.size().y + 16.0).min(avail_h);
                let adv_rect =
                    Rect::from_min_size(Pos2::new(left, y), Vec2::new(width, box_h));
                painter.rect_filled(adv_rect, egui::CornerRadius::same(2), theme::alpha(sev_col, 16));
                painter.rect_stroke(
                    adv_rect,
                    egui::CornerRadius::same(2),
                    Stroke::new(1.0, theme::alpha(sev_col, 90)),
                    egui::StrokeKind::Inside,
                );
                let adv_painter = painter.with_clip_rect(adv_rect.shrink(2.0));
                adv_painter.galley(Pos2::new(left + 11.0, y + 8.0), galley, theme::TEXT);
                y += box_h + 14.0;
            }

            // Related flows
            if y + 50.0 < d_content.bottom() {
                if let Some(ip) = f.device_ip {
                    let mut flows: Vec<&np_core::model::FlowView> = snap
                        .flows
                        .iter()
                        .filter(|fl| fl.src_ip == ip || fl.dst_ip == ip)
                        .collect();
                    flows.sort_by(|a, b| b.bytes.cmp(&a.bytes));
                    flows.truncate(3);
                    if !flows.is_empty() {
                        w::caption(&painter, Pos2::new(left, y), "RELATED FLOWS", theme::FAINT);
                        y += 17.0;
                        for fl in flows {
                            if y + 20.0 > d_content.bottom() {
                                break;
                            }
                            let ccol = theme::class_color(&fl.class_label);
                            status_dot(&painter, Pos2::new(left + 5.0, y + 7.0), ccol, false);
                            let peer = if !fl.peer_label.is_empty() {
                                format!("{} · {}", fl.peer_label, fl.peer_ip)
                            } else {
                                format!("{}:{}", fl.peer_ip, fl.peer_port)
                            };
                            let meta = format!(
                                "{} · {} · {}",
                                fl.class_label,
                                w::human_bytes(fl.bytes),
                                fl.proto
                            );
                            let mw = w::measure(&painter, &meta, &theme::mono(9.5));
                            painter.text(
                                Pos2::new(right - mw, y),
                                Align2::LEFT_TOP,
                                meta,
                                theme::mono(9.5),
                                theme::FAINT,
                            );
                            let max_peer = (width - mw - 24.0).max(40.0);
                            painter.text(
                                Pos2::new(left + 15.0, y),
                                Align2::LEFT_TOP,
                                w::fit_text(&painter, &peer, &theme::mono(10.0), max_peer),
                                theme::mono(10.0),
                                theme::TEXT,
                            );
                            y += 21.0;
                        }
                    }
                }
            }
        }
    }
}
