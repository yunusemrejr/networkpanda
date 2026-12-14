use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{
    self, Align, Align2, Color32, Layout, Painter, Pos2, Rect, Sense, Stroke, Ui, UiBuilder, Vec2,
};
use np_core::model::{Finding, Snapshot};

fn draw_wrapped(
    painter: &Painter,
    pos: Pos2,
    text: &str,
    font: egui::FontId,
    color: Color32,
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

fn sentence(s: &str) -> String {
    let cleaned = s.replace('_', " ").replace('-', " ");
    let mut chars = cleaned.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    let gap = 24.0;
    let left_w = (area.width() * 0.4).clamp(330.0, 450.0);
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
    let l_content = w::panel_with_header(
        &painter,
        list_rect,
        "Findings",
        Some(&format!("{} active", sorted.len())),
        theme::BORDER,
    );
    if l_content.width() > 100.0 && l_content.height() > 30.0 {
        if sorted.is_empty() {
            let c = l_content.center();
            status_dot(&painter, Pos2::new(c.x, c.y - 20.0), theme::LIME, false);
            painter.text(
                Pos2::new(c.x, c.y - 2.0),
                Align2::CENTER_CENTER,
                "No active findings",
                theme::sans_sb(13.0),
                theme::TEXT,
            );
            painter.text(
                Pos2::new(c.x, c.y + 18.0),
                Align2::CENTER_CENTER,
                w::fit_text(
                    &painter,
                    "New issues will appear here as traffic is analysed.",
                    &theme::sans(11.5),
                    l_content.width() - 24.0,
                ),
                theme::sans(11.5),
                theme::FAINT,
            );
        } else {
            let row_w = l_content.width().max(140.0);
            let row_h = 64.0;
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
                                let (row, resp) =
                                    ui.allocate_exact_size(Vec2::new(row_w, row_h), Sense::click());
                                if row.bottom() < l_content.top() - row_h
                                    || row.top() > l_content.bottom() + row_h
                                {
                                    continue;
                                }
                                let is_sel = selected.map(|s| s.id == f.id).unwrap_or(false);
                                if is_sel {
                                    list_painter.rect_filled(
                                        row,
                                        egui::CornerRadius::ZERO,
                                        theme::alpha(theme::CYAN, 18),
                                    );
                                    list_painter.rect_stroke(
                                        row,
                                        egui::CornerRadius::ZERO,
                                        egui::Stroke::new(1.0, theme::alpha(theme::CYAN, 80)),
                                        egui::StrokeKind::Inside,
                                    );
                                } else if resp.hovered() {
                                    list_painter.rect_filled(
                                        row,
                                        egui::CornerRadius::ZERO,
                                        theme::alpha(theme::RAISED, 150),
                                    );
                                }
                                let sev_col = theme::severity_color(f.severity);
                                let sev_font = theme::sans_md(10.5);
                                let sev_w =
                                    w::measure(&list_painter, f.severity.label(), &sev_font);
                                list_painter.text(
                                    Pos2::new(row.left() + 12.0, row.top() + 10.0),
                                    Align2::LEFT_CENTER,
                                    f.severity.label(),
                                    sev_font,
                                    sev_col,
                                );
                                let cat = sentence(&f.category);
                                let cat_x = row.left() + 12.0 + sev_w + 10.0;
                                list_painter.text(
                                    Pos2::new(cat_x, row.top() + 10.0),
                                    Align2::LEFT_CENTER,
                                    &cat,
                                    theme::sans(10.5),
                                    theme::FAINT,
                                );
                                let age_txt = w::age_from(f.last_seen, snap.now);
                                let age_font = theme::sans(10.5);
                                let aw = w::measure(&list_painter, &age_txt, &age_font);
                                list_painter.text(
                                    Pos2::new(row.right() - aw - 2.0, row.top() + 10.0),
                                    Align2::LEFT_CENTER,
                                    &age_txt,
                                    age_font,
                                    theme::FAINT,
                                );
                                let title_max = row.width() - 16.0;
                                list_painter.text(
                                    Pos2::new(row.left() + 12.0, row.top() + 30.0),
                                    Align2::LEFT_TOP,
                                    w::fit_text(
                                        &list_painter,
                                        &f.title,
                                        &theme::sans_sb(12.0),
                                        title_max,
                                    ),
                                    theme::sans_sb(12.0),
                                    theme::TEXT,
                                );
                                let detail = if f.device_name.is_empty() {
                                    f.detail.clone()
                                } else {
                                    format!("{} · {}", f.device_name, f.detail)
                                };
                                list_painter.text(
                                    Pos2::new(row.left() + 12.0, row.top() + 48.0),
                                    Align2::LEFT_TOP,
                                    w::fit_text(
                                        &list_painter,
                                        &detail,
                                        &theme::sans(11.0),
                                        title_max,
                                    ),
                                    theme::sans(11.0),
                                    theme::DIM,
                                );
                                list_painter.line_segment(
                                    [
                                        Pos2::new(row.left(), row.bottom()),
                                        Pos2::new(row.right(), row.bottom()),
                                    ],
                                    Stroke::new(1.0, theme::alpha(theme::BORDER, 170)),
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

    // ---- Detail ----
    match selected {
        None => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("nothing active"),
                theme::LIME,
            );
            if content.width() < 160.0 || content.height() < 80.0 {
                return;
            }
            let left = content.left();
            let right = content.right();
            let mut y = content.top() + 10.0;
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                "All clear",
                theme::display(26.0),
                theme::LIME,
            );
            y += 40.0;
            let sub = if snap.devices.is_empty() {
                "No devices yet — run a network scan to start watching."
            } else {
                "No port scans, DNS tunneling or data exfiltration detected."
            };
            y += draw_wrapped(
                &painter,
                Pos2::new(left, y),
                sub,
                theme::sans(12.5),
                theme::DIM,
                (right - left).min(680.0),
            ) + 24.0;
            w::caption(&painter, Pos2::new(left, y), "What we watch", theme::FAINT);
            y += 22.0;
            let checks = [
                ("Port scans and risky exposed services", theme::CYAN),
                ("DNS tunneling and data exfiltration", theme::VIOLET),
                ("Device anomalies and unusual traffic", theme::AMBER),
            ];
            for (txt, col) in checks {
                if y + 22.0 > content.bottom() {
                    break;
                }
                status_dot(&painter, Pos2::new(left + 4.0, y + 7.5), col, false);
                painter.text(
                    Pos2::new(left + 16.0, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, txt, &theme::sans(12.0), right - left - 20.0),
                    theme::sans(12.0),
                    theme::TEXT,
                );
                y += 26.0;
            }
            y += 14.0;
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
                    w::fit_text(&painter, &stats, &theme::sans(11.0), right - left),
                    theme::sans(11.0),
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
                Some(&sentence(&f.category)),
                sev_col,
            );
            if d_content.width() < 160.0 || d_content.height() < 100.0 {
                return;
            }
            let left = d_content.left();
            let right = d_content.right();
            let width = (d_content.width() - 8.0).min(820.0);
            let mut y = d_content.top() + 4.0;

            let sev_font = theme::sans_md(11.5);
            let sev_txt = f.severity.label();
            let sw = w::measure(&painter, sev_txt, &sev_font);
            painter.text(
                Pos2::new(left, y + 4.0),
                Align2::LEFT_CENTER,
                sev_txt,
                sev_font,
                sev_col,
            );
            let meta = format!(
                "First {} · last {} · {} hit{}",
                w::age_from(f.first_seen, snap.now),
                w::age_from(f.last_seen, snap.now),
                f.hits,
                if f.hits == 1 { "" } else { "s" }
            );
            let meta_font = theme::sans(11.0);
            let mw = w::measure(&painter, &meta, &meta_font);
            if left + sw + mw + 32.0 < right {
                painter.text(
                    Pos2::new(right - mw, y + 4.0),
                    Align2::LEFT_CENTER,
                    meta,
                    meta_font,
                    theme::FAINT,
                );
            }
            y += 30.0;

            let title_galley =
                w::layout_wrapped(&painter, &f.title, theme::display(22.0), theme::TEXT, width);
            let title_h = title_galley.size().y;
            painter.galley(Pos2::new(left, y), title_galley, theme::TEXT);
            y += title_h + 12.0;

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
            if !dev_txt.is_empty() {
                painter.text(
                    Pos2::new(left, y + 2.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &dev_txt, &theme::sans_md(12.0), width - 140.0),
                    theme::sans_md(12.0),
                    theme::DIM,
                );
            }
            if let Some(ip) = f.device_ip {
                let btn = Rect::from_min_size(
                    Pos2::new(left + width - 112.0, y - 12.0),
                    Vec2::new(112.0, 28.0),
                );
                let resp = ui.interact(
                    btn,
                    ui.scope_id().with(("threat-open", f.id.as_str())),
                    Sense::click(),
                );
                let hovered = resp.hovered();
                painter.rect_filled(
                    btn,
                    egui::CornerRadius::same(2),
                    if hovered { theme::CYAN } else { theme::PANEL },
                );
                painter.rect_stroke(
                    btn,
                    egui::CornerRadius::same(2),
                    Stroke::new(1.0, theme::CYAN),
                    egui::StrokeKind::Inside,
                );
                let label = "Open device";
                let font = theme::sans_md(11.5);
                let lw = w::measure(&painter, label, &font);
                painter.text(
                    Pos2::new(btn.center().x - lw / 2.0, btn.center().y),
                    Align2::LEFT_CENTER,
                    label,
                    font,
                    if hovered { theme::PANEL } else { theme::CYAN },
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
                [Pos2::new(left, y), Pos2::new(left + width, y)],
                Stroke::new(1.0, theme::BORDER),
            );
            y += 18.0;

            w::caption(
                &painter,
                Pos2::new(left, y),
                "What we observed",
                theme::FAINT,
            );
            y += 19.0;
            y += draw_wrapped(
                &painter,
                Pos2::new(left, y),
                &f.detail,
                theme::sans(12.5),
                theme::TEXT,
                width,
            );
            y += 20.0;

            if y + 46.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "Why it matters", theme::FAINT);
                y += 19.0;
                y += draw_wrapped(
                    &painter,
                    Pos2::new(left, y),
                    &f.meaning,
                    theme::sans(12.5),
                    theme::DIM,
                    width,
                );
                y += 20.0;
            }

            if y + 54.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "What to do", sev_col);
                y += 20.0;
                let galley = w::layout_wrapped(
                    &painter,
                    &f.advice,
                    theme::sans(12.5),
                    theme::TEXT,
                    width - 34.0,
                );
                let gh = galley.size().y;
                if y + gh < d_content.bottom() + 2.0 {
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(left, y - 4.0), Vec2::new(width, gh + 16.0)),
                        egui::CornerRadius::ZERO,
                        theme::alpha(sev_col, 14),
                    );
                    painter.rect_filled(
                        Rect::from_center_size(
                            Pos2::new(left + 12.0, y + 6.0),
                            Vec2::new(5.0, 5.0),
                        ),
                        egui::CornerRadius::ZERO,
                        sev_col,
                    );
                    painter.galley(Pos2::new(left + 24.0, y + 2.0), galley, theme::TEXT);
                    y += gh + 26.0;
                }
            }

            if y + 56.0 < d_content.bottom() {
                if let Some(ip) = f.device_ip {
                    let mut flows: Vec<&np_core::model::FlowView> = snap
                        .flows
                        .iter()
                        .filter(|fl| fl.src_ip == ip || fl.dst_ip == ip)
                        .collect();
                    flows.sort_by(|a, b| b.bytes.cmp(&a.bytes));
                    flows.truncate(4);
                    if !flows.is_empty() {
                        w::caption(&painter, Pos2::new(left, y), "Related flows", theme::FAINT);
                        y += 21.0;
                        for fl in flows {
                            if y + 22.0 > d_content.bottom() {
                                break;
                            }
                            let ccol = theme::class_color(&fl.class_label);
                            status_dot(&painter, Pos2::new(left + 4.0, y + 7.0), ccol, false);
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
                            let meta_font = theme::sans(11.0);
                            let mw = w::measure(&painter, &meta, &meta_font);
                            painter.text(
                                Pos2::new(left + width - mw, y),
                                Align2::LEFT_TOP,
                                meta,
                                meta_font,
                                theme::FAINT,
                            );
                            let max_peer = (width - mw - 26.0).max(40.0);
                            painter.text(
                                Pos2::new(left + 16.0, y),
                                Align2::LEFT_TOP,
                                w::fit_text(&painter, &peer, &theme::sans(12.0), max_peer),
                                theme::sans(12.0),
                                theme::TEXT,
                            );
                            y += 24.0;
                        }
                    }
                }
            }
        }
    }
}
