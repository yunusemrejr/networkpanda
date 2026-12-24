use crate::gui::views::search_box;
use crate::gui::{theme, widgets as w, UiState};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Painter, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, UiBuilder, Vec2,
};
use np_core::model::{Finding, Severity, Snapshot};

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
    let cleaned = s.replace(['_', '-'], " ");
    let mut chars = cleaned.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn finding_brief(f: &Finding, snap: &Snapshot, state: &UiState) -> String {
    let dev = finding_device_name(f, snap, state);
    let ip = f
        .device_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "network-wide".to_owned());
    format!(
        "[{sev}] {title}\nDevice: {dev} ({ip})\nCategory: {cat} · hits {hits} · first {first} · last {last}\n\nWhat we observed\n{detail}\n\nWhy it matters\n{meaning}\n\nWhat to do\n{advice}\n",
        sev = f.severity.label(),
        title = f.title,
        cat = f.category,
        hits = f.hits,
        first = w::utc_datetime(f.first_seen),
        last = w::utc_datetime(f.last_seen),
        detail = f.detail,
        meaning = f.meaning,
        advice = f.advice
    )
}

fn finding_device_name(f: &Finding, snap: &Snapshot, state: &UiState) -> String {
    if let Some(ip) = f.device_ip {
        if let Some(d) = snap.devices.iter().find(|d| d.ip == ip) {
            let name = state.profile.device_name(d);
            if !name.is_empty() {
                return name;
            }
        }
    }
    f.device_name.clone()
}

fn threat_button(
    ui: &mut Ui,
    painter: &Painter,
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
    let ctx = ui.ctx().clone();
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }

    // ---- Search + severity / mute filter band ----
    let search_w = (area.width() * 0.26).clamp(200.0, 300.0);
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, 27.0));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.threat_search,
        "title, device, category, evidence…",
        &mut state.focus_threat_search,
    );
    let muted_count = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id))
        .count();
    let active_count = snap.findings.len().saturating_sub(muted_count);
    let summary = format!("{active_count} active · {muted_count} muted");
    let summary_font = theme::sans(11.0);
    let sw = w::measure(&painter, &summary, &summary_font);
    if area.right() - sw > search_rect.right() + 12.0 {
        painter.text(
            Pos2::new(area.right(), area.top() + 7.0),
            Align2::RIGHT_TOP,
            &summary,
            summary_font,
            theme::FAINT,
        );
    }

    let chips_y = area.top() + 34.0;
    let chips_rect = Rect::from_min_size(
        Pos2::new(area.left(), chips_y),
        Vec2::new(area.width(), 26.0),
    );
    let mut chosen_sev: Option<Option<Severity>> = None;
    let mut toggle_muted = false;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(chips_rect)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let sev_counts = |sev: Severity| -> usize {
                snap.findings
                    .iter()
                    .filter(|f| {
                        f.severity == sev && state.finding_muted(&f.id) == state.show_muted_findings
                    })
                    .count()
            };
            if w::chip_widget(
                ui,
                "All",
                theme::ACCENT,
                state.threat_severity.is_none(),
                false,
                None,
            )
            .clicked()
            {
                chosen_sev = Some(None);
            }
            for (sev, title, col) in [
                (Severity::Critical, "Critical", theme::CRITICAL),
                (Severity::High, "High", theme::HIGH),
                (Severity::Medium, "Medium", theme::WARN),
                (Severity::Low, "Low", theme::FILE),
                (Severity::Info, "Info", theme::INFO),
            ] {
                let short = format!("{} {}", title, sev_counts(sev));
                if w::chip_widget(
                    ui,
                    &short,
                    col,
                    state.threat_severity == Some(sev),
                    true,
                    None,
                )
                .clicked()
                {
                    chosen_sev = Some(Some(sev));
                }
            }
            let muted_label = format!("Muted {}", muted_count);
            if w::chip_widget(
                ui,
                &muted_label,
                theme::FAINT,
                state.show_muted_findings,
                true,
                None,
            )
            .clicked()
            {
                toggle_muted = true;
            }
        },
    );
    if let Some(sev) = chosen_sev {
        state.threat_severity = sev;
    }
    if toggle_muted {
        state.show_muted_findings = !state.show_muted_findings;
    }

    let body_top = chips_y + 26.0 + 10.0;
    let compact = area.width() < 860.0;
    let gap = if compact { 14.0 } else { 24.0 };
    let left_w = if compact {
        (area.width() * 0.43).clamp(220.0, 280.0)
    } else {
        (area.width() * 0.4).clamp(330.0, 450.0)
    };
    let list_rect = Rect::from_min_size(
        Pos2::new(area.left(), body_top),
        Vec2::new(left_w, (area.bottom() - body_top).max(80.0)),
    );
    let detail_rect = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, body_top),
        Vec2::new(
            area.width() - left_w - gap,
            (area.bottom() - body_top).max(80.0),
        ),
    );

    let query = state.threat_search.trim().to_ascii_lowercase();
    let mut sorted: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id) == state.show_muted_findings)
        .filter(|f| {
            state
                .threat_severity
                .map(|s| f.severity == s)
                .unwrap_or(true)
        })
        .filter(|f| {
            if query.is_empty() {
                return true;
            }
            let dev = finding_device_name(f, snap, state);
            let hay = format!(
                "{} {} {} {} {} {}",
                f.title, f.detail, f.meaning, f.advice, f.category, dev
            )
            .to_ascii_lowercase();
            hay.contains(&query)
        })
        .collect();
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
    let header_meta = if state.show_muted_findings {
        format!("{} muted", sorted.len())
    } else if sorted.len() == active_count {
        format!("{} active", sorted.len())
    } else {
        format!("{} of {} active", sorted.len(), active_count)
    };
    let l_content = w::panel_with_header(
        &painter,
        list_rect,
        if state.show_muted_findings {
            "Muted findings"
        } else {
            "Findings"
        },
        Some(&header_meta),
        if state.show_muted_findings {
            theme::FAINT
        } else {
            theme::BORDER
        },
    );
    if l_content.width() > 100.0 && l_content.height() > 30.0 {
        if sorted.is_empty() {
            let c = l_content.center();
            let (headline, hint, dot_col) = if state.show_muted_findings {
                (
                    "No muted findings",
                    "Mute a noisy finding from its detail to keep it out of the active list.",
                    theme::FAINT,
                )
            } else if snap.findings.is_empty() || active_count == 0 {
                (
                    "No active findings",
                    "New issues will appear here as traffic is analysed.",
                    theme::OK,
                )
            } else {
                (
                    "No findings match this filter",
                    "Clear the search, choose All, or switch to Muted.",
                    theme::WARN,
                )
            };
            let _ = dot_col;
            painter.text(
                Pos2::new(c.x, c.y - 2.0),
                Align2::CENTER_CENTER,
                headline,
                theme::sans_sb(13.0),
                theme::TEXT,
            );
            painter.text(
                Pos2::new(c.x, c.y + 18.0),
                Align2::CENTER_CENTER,
                w::fit_text(&painter, hint, &theme::sans(11.5), l_content.width() - 24.0),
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
                                if state.finding_muted(&f.id) {
                                    let muted_x = cat_x
                                        + w::measure(&list_painter, &cat, &theme::sans(10.5))
                                        + 8.0;
                                    list_painter.text(
                                        Pos2::new(muted_x, row.top() + 10.0),
                                        Align2::LEFT_CENTER,
                                        "MUTED",
                                        theme::sans_md(9.5),
                                        theme::WARN,
                                    );
                                }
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
                                let dev_name = finding_device_name(f, snap, state);
                                let detail = if dev_name.is_empty() {
                                    f.detail.clone()
                                } else {
                                    format!("{} · {}", dev_name, f.detail)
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
                                    state.open_finding(f.id.clone(), state.show_muted_findings);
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
    let any_active = active_count > 0;
    match selected {
        None if any_active || muted_count > 0 || !snap.findings.is_empty() => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("no matches"),
                theme::WARN,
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
                if state.show_muted_findings {
                    "No muted findings"
                } else {
                    "No matching findings"
                },
                theme::display(24.0),
                theme::WARN,
            );
            y += 40.0;
            let sub = if state.show_muted_findings {
                "Mute a noisy finding from its detail to hide it from the active list. Muted findings stay recoverable here."
            } else if !state.threat_search.trim().is_empty() || state.threat_severity.is_some() {
                "Clear the search or choose All to see every active finding."
            } else {
                "Active findings are hidden by the current filter. Press Esc to reset."
            };
            let _ = draw_wrapped(
                &painter,
                Pos2::new(left, y),
                sub,
                theme::sans(12.5),
                theme::DIM,
                (right - left).min(680.0),
            );
        }
        None => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("nothing active"),
                theme::OK,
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
                theme::OK,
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
                ("Port scans and risky exposed services", theme::ACCENT),
                ("DNS tunneling and data exfiltration", theme::DNS),
                ("Device anomalies and unusual traffic", theme::WARN),
            ];
            for (txt, col) in checks {
                if y + 22.0 > content.bottom() {
                    break;
                }
                painter.rect_filled(
                    Rect::from_min_size(Pos2::new(left, y + 2.0), Vec2::new(2.0, 11.0)),
                    egui::CornerRadius::ZERO,
                    col,
                );
                painter.text(
                    Pos2::new(left + 11.0, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, txt, &theme::sans(12.0), right - left - 14.0),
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
            let compact_detail = d_content.width() < 420.0;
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

            let title_galley = w::layout_wrapped(
                &painter,
                &f.title,
                theme::display(if compact_detail { 20.0 } else { 22.0 }),
                theme::TEXT,
                width,
            );
            let title_h = title_galley.size().y;
            painter.galley(Pos2::new(left, y), title_galley, theme::TEXT);
            y += title_h + 12.0;

            let dev_name = finding_device_name(f, snap, state);
            let mut dev_txt = String::new();
            if !dev_name.is_empty() {
                dev_txt.push_str(&dev_name);
            }
            if let Some(ip) = f.device_ip {
                if !dev_txt.is_empty() && !dev_txt.contains(&ip.to_string()) {
                    dev_txt.push_str(" · ");
                }
                dev_txt.push_str(&ip.to_string());
            }
            if !dev_txt.is_empty() {
                let dev_max = if compact_detail {
                    width
                } else {
                    (width - 252.0).max(60.0)
                };
                painter.text(
                    Pos2::new(left, y + 2.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &dev_txt, &theme::sans_md(12.0), dev_max),
                    theme::sans_md(12.0),
                    theme::DIM,
                );
            }
            // Action buttons sit beside the entity line on wide panels and on
            // their own row when the panel is narrow.
            let (open_w, copy_w, mute_w) = if compact_detail {
                (88.0, 52.0, 68.0)
            } else {
                (96.0, 54.0, 76.0)
            };
            let btn_y = if compact_detail {
                let by = y + 22.0;
                y = by + 28.0 + 12.0;
                by
            } else {
                y - 12.0
            };
            let open_rect = Rect::from_min_size(
                Pos2::new(left + width - open_w, btn_y),
                Vec2::new(open_w, 28.0),
            );
            let copy_rect = Rect::from_min_size(
                Pos2::new(open_rect.left() - 6.0 - copy_w, btn_y),
                Vec2::new(copy_w, 28.0),
            );
            let mute_rect = Rect::from_min_size(
                Pos2::new(copy_rect.left() - 6.0 - mute_w, btn_y),
                Vec2::new(mute_w, 28.0),
            );
            let muted = state.finding_muted(&f.id);
            if threat_button(
                ui,
                &painter,
                mute_rect,
                if muted { "Unmute" } else { "Mute" },
                "threat-mute",
                false,
                theme::WARN,
            ) {
                let now_muted = state.profile.toggle_finding_muted(&f.id);
                state.selected_finding = None;
                state.toast(if now_muted {
                    "Finding muted · recover it under Muted"
                } else {
                    "Finding restored to active list"
                });
            }
            if threat_button(
                ui,
                &painter,
                copy_rect,
                "Copy",
                "threat-copy",
                false,
                theme::ACCENT,
            ) {
                let brief = finding_brief(f, snap, state);
                state.copy_text(&ctx, "Finding brief", brief);
            }
            if let Some(ip) = f.device_ip {
                if threat_button(
                    ui,
                    &painter,
                    open_rect,
                    "Open device",
                    "threat-open",
                    true,
                    theme::ACCENT,
                ) {
                    state.inspect(ip);
                }
            }
            if !compact_detail {
                y += 26.0;
            }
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

            if y + 54.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "What to do", sev_col);
                y += 20.0;
                let galley = w::layout_wrapped(
                    &painter,
                    &f.advice,
                    theme::sans(12.5),
                    theme::TEXT,
                    width - 24.0,
                );
                let gh = galley.size().y;
                if y + gh < d_content.bottom() + 2.0 {
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(left, y - 4.0), Vec2::new(width, gh + 16.0)),
                        egui::CornerRadius::ZERO,
                        theme::alpha(sev_col, 14),
                    );
                    painter.rect_filled(
                        Rect::from_min_size(
                            Pos2::new(left, y - 4.0),
                            Vec2::new(2.0, gh + 16.0),
                        ),
                        egui::CornerRadius::ZERO,
                        sev_col,
                    );
                    painter.galley(Pos2::new(left + 13.0, y + 2.0), galley, theme::TEXT);
                    y += gh + 26.0;
                }
            }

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

            if y + 56.0 < d_content.bottom() {
                if let Some(ip) = f.device_ip {
                    let mut flows: Vec<&np_core::model::FlowView> = snap
                        .flows
                        .iter()
                        .filter(|fl| fl.src_ip == ip || fl.dst_ip == ip)
                        .collect();
                    flows.sort_by_key(|b| std::cmp::Reverse(b.bytes));
                    flows.truncate(4);
                    if !flows.is_empty() {
                        w::caption(&painter, Pos2::new(left, y), "Related flows", theme::FAINT);
                        y += 21.0;
                        for fl in flows {
                            if y + 22.0 > d_content.bottom() {
                                break;
                            }
                            let _ccol = theme::class_color(&fl.class_label);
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
                            let max_peer = (width - mw - 12.0).max(40.0);
                            let frow = Rect::from_min_size(
                                Pos2::new(left, y - 3.0),
                                Vec2::new(width, 23.0),
                            );
                            let fresp = ui.interact(
                                frow,
                                ui.scope_id().with(("threat-flow", fl.id)),
                                Sense::click(),
                            );
                            if fresp.hovered() {
                                painter.rect_filled(
                                    frow,
                                    egui::CornerRadius::ZERO,
                                    theme::alpha(theme::DEEP, 170),
                                );
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            painter.text(
                                Pos2::new(left + 2.0, y),
                                Align2::LEFT_TOP,
                                w::fit_text(&painter, &peer, &theme::sans(12.0), max_peer),
                                theme::sans(12.0),
                                theme::TEXT,
                            );
                            if fresp.clicked() {
                                state.inspect_flow(fl.id);
                            }
                            y += 24.0;
                        }
                    }
                }
            }
        }
    }
}
