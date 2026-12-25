use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, UiState};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Painter, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, UiBuilder, Vec2,
};
use np_core::model::{Finding, Severity, Snapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FindingLens {
    Active,
    Muted,
    Resolved,
}

fn active_lens(state: &UiState) -> FindingLens {
    if state.show_resolved_findings {
        FindingLens::Resolved
    } else if state.show_muted_findings {
        FindingLens::Muted
    } else {
        FindingLens::Active
    }
}

fn lens_counts(snap: &Snapshot, state: &UiState) -> (usize, usize, usize) {
    let muted = snap
        .findings
        .iter()
        .filter(|f| state.finding_muted(&f.id))
        .count();
    let active = snap.findings.len().saturating_sub(muted);
    let resolved = snap.resolved_findings.len();
    (active, muted, resolved)
}

fn severity_count(snap: &Snapshot, state: &UiState, sev: Severity) -> usize {
    match active_lens(state) {
        FindingLens::Resolved => snap
            .resolved_findings
            .iter()
            .filter(|f| f.severity == sev)
            .count(),
        FindingLens::Muted => snap
            .findings
            .iter()
            .filter(|f| f.severity == sev && state.finding_muted(&f.id))
            .count(),
        FindingLens::Active => snap
            .findings
            .iter()
            .filter(|f| f.severity == sev && !state.finding_muted(&f.id))
            .count(),
    }
}

fn filter_findings<'a>(snap: &'a Snapshot, state: &UiState) -> Vec<&'a Finding> {
    let lens = active_lens(state);
    let query = state.threat_search.trim().to_ascii_lowercase();
    let source: Vec<&'a Finding> = match lens {
        FindingLens::Resolved => snap.resolved_findings.iter().collect(),
        FindingLens::Muted => snap
            .findings
            .iter()
            .filter(|f| state.finding_muted(&f.id))
            .collect(),
        FindingLens::Active => snap
            .findings
            .iter()
            .filter(|f| !state.finding_muted(&f.id))
            .collect(),
    };
    let mut filtered: Vec<&'a Finding> = source
        .into_iter()
        .filter(|f| state.threat_severity.is_none_or(|s| f.severity == s))
        .filter(|f| {
            state
                .threat_category
                .as_deref()
                .is_none_or(|cat| f.category.eq_ignore_ascii_case(cat))
        })
        .filter(|f| {
            if query.is_empty() {
                return true;
            }
            let dev = finding_device_name(f, snap, state);
            let ip = f.device_ip.map(|ip| ip.to_string()).unwrap_or_default();
            let hay = format!(
                "{} {} {} {} {} {} {}",
                f.title, f.detail, f.meaning, f.advice, f.category, dev, ip
            )
            .to_ascii_lowercase();
            hay.contains(&query)
        })
        .collect();
    match lens {
        FindingLens::Resolved => filtered.sort_by(|a, b| {
            let ta = a.resolved_at.unwrap_or(a.last_seen);
            let tb = b.resolved_at.unwrap_or(b.last_seen);
            tb.partial_cmp(&ta)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
        }),
        FindingLens::Active | FindingLens::Muted => filtered.sort_by(|a, b| {
            b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
                b.last_seen
                    .partial_cmp(&a.last_seen)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        }),
    }
    filtered
}

fn has_threat_filters(state: &UiState) -> bool {
    !state.threat_search.trim().is_empty()
        || state.threat_severity.is_some()
        || state.threat_category.is_some()
        || state.show_muted_findings
        || state.show_resolved_findings
}

fn available_categories(snap: &Snapshot, state: &UiState) -> Vec<(String, usize)> {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let lens = active_lens(state);
    let iter: Box<dyn Iterator<Item = &Finding> + '_> = match lens {
        FindingLens::Resolved => Box::new(snap.resolved_findings.iter()),
        FindingLens::Muted => Box::new(snap.findings.iter().filter(|f| state.finding_muted(&f.id))),
        FindingLens::Active => Box::new(snap.findings.iter().filter(|f| !state.finding_muted(&f.id))),
    };
    for f in iter {
        if !f.category.trim().is_empty() {
            *counts.entry(f.category.to_ascii_lowercase()).or_insert(0) += 1;
        }
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(6);
    out
}

fn finding_meta_line(f: &Finding, now: f64, is_resolved: bool, compact: bool) -> String {
    let plural = if f.hits == 1 { "" } else { "s" };
    if is_resolved {
        let cleared = f.resolved_at.unwrap_or(f.last_seen);
        if compact {
            format!(
                "Cleared {} · lasted {}",
                w::age_from(cleared, now),
                w::age(f.duration(now)),
            )
        } else {
            format!(
                "Cleared {} ({}) · lasted {} · {} hit{}",
                w::age_from(cleared, now),
                w::utc_hms(cleared),
                w::age(f.duration(now)),
                f.hits,
                plural,
            )
        }
    } else if compact {
        format!("Last {} · {} hit{}", w::age_from(f.last_seen, now), f.hits, plural)
    } else {
        format!(
            "First {} · last {} · {} hit{}",
            w::age_from(f.first_seen, now),
            w::age_from(f.last_seen, now),
            f.hits,
            plural,
        )
    }
}

fn risk_chart_height(avail_h: f32, compact_detail: bool) -> Option<f32> {
    if !compact_detail && avail_h >= 106.0 {
        Some(74.0)
    } else if avail_h >= 84.0 {
        Some(56.0)
    } else {
        None
    }
}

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
    let status_line = if let Some(resolved_at) = f.resolved_at {
        format!(
            "Status: RESOLVED · cleared {} · duration {}\n",
            w::utc_datetime(resolved_at),
            w::age(f.duration(snap.now)),
        )
    } else {
        String::new()
    };
    format!(
        "[{sev}] {title}\nDevice: {dev} ({ip})\n{status_line}Category: {cat} · hits {hits} · first {first} · last {last}\n\nWhat we observed\n{detail}\n\nWhy it matters\n{meaning}\n\nWhat to do\n{advice}\n",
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
        let hover_fill = if accent == theme::accent() {
            theme::accent_hover()
        } else {
            accent
        };
        if hovered {
            (hover_fill, hover_fill, theme::on_accent())
        } else {
            (accent, accent, theme::on_accent())
        }
    } else if hovered {
        (theme::raised(), theme::alpha(accent, 180), accent)
    } else {
        (theme::panel2(), theme::border(), accent)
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
    let mut right_of_search = search_rect.right() + 8.0;
    if has_threat_filters(state) {
        let clr_rect = Rect::from_min_size(Pos2::new(right_of_search, area.top() + 2.0), Vec2::new(82.0, 23.0));
        if clr_rect.right() <= area.right() {
            if w::clear_filters_button(ui, &painter, clr_rect, "threats_clear_filters") {
                state.threat_search.clear();
                state.threat_severity = None;
                state.threat_category = None;
                state.show_muted_findings = false;
                state.show_resolved_findings = false;
                state.selected_finding = None;
            }
            right_of_search = clr_rect.right() + 10.0;
        }
    }
    let (active_count, muted_count, resolved_count) = lens_counts(snap, state);
    let summary = format!("{active_count} active · {muted_count} muted · {resolved_count} resolved");
    let summary_font = theme::sans(11.0);
    let sw = w::measure(&painter, &summary, &summary_font);
    if area.right() - sw > right_of_search + 6.0 {
        painter.text(
            Pos2::new(area.right(), area.top() + 7.0),
            Align2::RIGHT_TOP,
            &summary,
            summary_font,
            theme::faint(),
        );
    }

    let chips_y = area.top() + 34.0;
    let chips_rect = Rect::from_min_size(
        Pos2::new(area.left(), chips_y),
        Vec2::new(area.width(), 26.0),
    );
    let mut chosen_sev: Option<Option<Severity>> = None;
    let mut toggle_muted = false;
    let mut toggle_resolved = false;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(chips_rect)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if w::chip_widget(
                ui,
                "All",
                theme::accent(),
                state.threat_severity.is_none(),
                false,
                None,
            )
            .clicked()
            {
                chosen_sev = Some(None);
            }
            for (sev, title, col) in [
                (Severity::Critical, "Critical", theme::critical()),
                (Severity::High, "High", theme::high()),
                (Severity::Medium, "Medium", theme::warn()),
                (Severity::Low, "Low", theme::file()),
                (Severity::Info, "Info", theme::info()),
            ] {
                let short = format!("{} {}", title, severity_count(snap, state, sev));
                if w::chip_widget(
                    ui,
                    &short,
                    col,
                    state.threat_severity == Some(sev),
                    false,
                    None,
                )
                .clicked()
                {
                    chosen_sev = Some(Some(sev));
                }
            }
            let muted_label = format!("Muted {muted_count}");
            if w::chip_widget(
                ui,
                &muted_label,
                theme::faint(),
                state.show_muted_findings,
                false,
                None,
            )
            .clicked()
            {
                toggle_muted = true;
            }
            let resolved_label = format!("Resolved {resolved_count}");
            if w::chip_widget(
                ui,
                &resolved_label,
                theme::ok(),
                state.show_resolved_findings,
                false,
                None,
            )
            .clicked()
            {
                toggle_resolved = true;
            }
        },
    );
    if let Some(sev) = chosen_sev {
        state.threat_severity = sev;
    }
    if toggle_muted {
        state.show_muted_findings = !state.show_muted_findings;
        state.show_resolved_findings = false;
    }
    if toggle_resolved {
        state.show_resolved_findings = !state.show_resolved_findings;
        state.show_muted_findings = false;
    }
    let lens = active_lens(state);
    let categories = available_categories(snap, state);
    let mut body_top = chips_y + 26.0 + 10.0;
    if categories.len() >= 2 {
        let cat_y = chips_y + 30.0;
        let mut cx = area.left();
        let all_lbl = "All categories";
        let all_w = w::measure(&painter, all_lbl, &theme::sans_md(10.5)) + 16.0;
        let all_r = Rect::from_min_size(Pos2::new(cx, cat_y), Vec2::new(all_w, 22.0));
        if w::filter_tab(ui, &painter, all_r, all_lbl, state.threat_category.is_none(), theme::accent(), "th_cat_all") {
            state.threat_category = None;
            state.selected_finding = None;
        }
        cx = all_r.right() + 6.0;
        for (cat, cnt) in &categories {
            let lbl = format!("{} {}", sentence(cat), cnt);
            let cw = w::measure(&painter, &lbl, &theme::sans_md(10.5)) + 16.0;
            if cx + cw > area.right() {
                break;
            }
            let cr = Rect::from_min_size(Pos2::new(cx, cat_y), Vec2::new(cw, 22.0));
            let active = state.threat_category.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(cat));
            if w::filter_tab(ui, &painter, cr, &lbl, active, theme::info(), &format!("th_cat_{cat}")) {
                state.threat_category = if active { None } else { Some(cat.clone()) };
                state.selected_finding = None;
            }
            cx = cr.right() + 6.0;
        }
        body_top = cat_y + 22.0 + 10.0;
    }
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

    let sorted = filter_findings(snap, state);

    let active_id = state
        .selected_finding
        .clone()
        .filter(|id| sorted.iter().any(|f| &f.id == id))
        .or_else(|| sorted.first().map(|f| f.id.clone()));
    let selected = active_id
        .as_ref()
        .and_then(|id| sorted.iter().find(|f| &f.id == id).copied());

    // ---- Findings list ----
    let (list_title, header_meta, list_accent) = match lens {
        FindingLens::Resolved => (
            "Resolved findings",
            format!("{} resolved", sorted.len()),
            theme::ok(),
        ),
        FindingLens::Muted => (
            "Muted findings",
            format!("{} muted", sorted.len()),
            theme::faint(),
        ),
        FindingLens::Active => (
            "Findings",
            if sorted.len() == active_count {
                format!("{} active", sorted.len())
            } else {
                format!("{} of {} active", sorted.len(), active_count)
            },
            theme::border(),
        ),
    };
    let l_content = w::panel_with_header(
        &painter,
        list_rect,
        list_title,
        Some(&header_meta),
        list_accent,
    );
    if l_content.width() > 100.0 && l_content.height() > 30.0 {
        if sorted.is_empty() {
            let c = l_content.center();
            let (headline, hint) = match lens {
                FindingLens::Resolved if resolved_count == 0 => (
                    "No resolved findings",
                    "Findings that clear during this session are archived here.",
                ),
                FindingLens::Resolved => (
                    "No resolved findings match this filter",
                    "Clear the search or choose All to see every resolved finding.",
                ),
                FindingLens::Muted => (
                    "No muted findings",
                    "Mute a noisy finding from its detail to keep it out of the active list.",
                ),
                FindingLens::Active if active_count == 0 => (
                    "No active findings",
                    "New issues will appear here as traffic is analysed.",
                ),
                FindingLens::Active => (
                    "No findings match this filter",
                    "Clear the search, choose All, or switch to Muted or Resolved.",
                ),
            };
            painter.text(
                Pos2::new(c.x, c.y - 2.0),
                Align2::CENTER_CENTER,
                headline,
                theme::sans_sb(13.0),
                theme::text(),
            );
            painter.text(
                Pos2::new(c.x, c.y + 18.0),
                Align2::CENTER_CENTER,
                w::fit_text(&painter, hint, &theme::sans(11.5), l_content.width() - 24.0),
                theme::sans(11.5),
                theme::faint(),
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
                                        CornerRadius::ZERO,
                                        theme::alpha(theme::accent(), 18),
                                    );
                                    list_painter.rect_stroke(
                                        row,
                                        CornerRadius::ZERO,
                                        Stroke::new(1.0, theme::alpha(theme::accent(), 80)),
                                        StrokeKind::Inside,
                                    );
                                } else if resp.hovered() {
                                    list_painter.rect_filled(
                                        row,
                                        CornerRadius::ZERO,
                                        theme::alpha(theme::raised(), 150),
                                    );
                                }
                                let sev_col = theme::severity_color(f.severity);
                                let sev_font = theme::sans_md(10.5);
                                let sev_w =
                                    w::measure(&list_painter, f.severity.label(), &sev_font);
                                list_painter.text(
                                    Pos2::new(row.left() + 12.0, row.top() + 13.0),
                                    Align2::LEFT_CENTER,
                                    f.severity.label(),
                                    sev_font,
                                    sev_col,
                                );
                                let cat = sentence(&f.category);
                                let cat_x = row.left() + 12.0 + sev_w + 10.0;
                                list_painter.text(
                                    Pos2::new(cat_x, row.top() + 13.0),
                                    Align2::LEFT_CENTER,
                                    &cat,
                                    theme::sans(10.5),
                                    theme::faint(),
                                );
                                let tag_x = cat_x
                                    + w::measure(&list_painter, &cat, &theme::sans(10.5))
                                    + 8.0;
                                if lens == FindingLens::Resolved || f.resolved_at.is_some() {
                                    list_painter.text(
                                        Pos2::new(tag_x, row.top() + 13.0),
                                        Align2::LEFT_CENTER,
                                        "RESOLVED",
                                        theme::sans_md(9.5),
                                        theme::ok(),
                                    );
                                } else if state.finding_muted(&f.id) {
                                    list_painter.text(
                                        Pos2::new(tag_x, row.top() + 13.0),
                                        Align2::LEFT_CENTER,
                                        "MUTED",
                                        theme::sans_md(9.5),
                                        theme::warn(),
                                    );
                                }
                                let ts = if lens == FindingLens::Resolved {
                                    f.resolved_at.unwrap_or(f.last_seen)
                                } else {
                                    f.last_seen
                                };
                                let age_txt = w::age_from(ts, snap.now);
                                let age_font = theme::data(10.0);
                                let aw = w::measure(&list_painter, &age_txt, &age_font);
                                list_painter.text(
                                    Pos2::new(row.right() - aw - 2.0, row.top() + 13.0),
                                    Align2::LEFT_CENTER,
                                    &age_txt,
                                    age_font,
                                    theme::faint(),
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
                                    theme::text(),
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
                                    theme::dim(),
                                );
                                list_painter.line_segment(
                                    [
                                        Pos2::new(row.left(), row.bottom()),
                                        Pos2::new(row.right(), row.bottom()),
                                    ],
                                    Stroke::new(1.0, theme::alpha(theme::border(), 170)),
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
        None if lens == FindingLens::Resolved => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("resolved archive"),
                theme::ok(),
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
                if resolved_count == 0 {
                    "No resolved findings yet"
                } else {
                    "No matching resolved findings"
                },
                theme::display(24.0),
                theme::ok(),
            );
            y += 40.0;
            let sub = if resolved_count == 0 {
                "When an active threat clears, its evidence and duration are archived here for post-incident review."
            } else {
                "Clear the search or pick All severities to inspect every cleared finding."
            };
            let _ = draw_wrapped(
                &painter,
                Pos2::new(left, y),
                sub,
                theme::sans(12.5),
                theme::dim(),
                (right - left).min(680.0),
            );
        }
        None if lens == FindingLens::Muted || active_count > 0 => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("no matches"),
                theme::warn(),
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
                if lens == FindingLens::Muted {
                    "No muted findings"
                } else {
                    "No matching findings"
                },
                theme::display(24.0),
                theme::warn(),
            );
            y += 40.0;
            let sub = if lens == FindingLens::Muted {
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
                theme::dim(),
                (right - left).min(680.0),
            );
        }
        None => {
            let content = w::panel_with_header(
                &painter,
                detail_rect,
                "Summary",
                Some("nothing active"),
                theme::ok(),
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
                theme::ok(),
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
                theme::dim(),
                (right - left).min(680.0),
            ) + 24.0;
            w::caption(&painter, Pos2::new(left, y), "What we watch", theme::faint());
            y += 22.0;
            let checks = [
                ("Port scans and risky exposed services", theme::accent()),
                ("DNS tunneling and data exfiltration", theme::dns()),
                ("Device anomalies and unusual traffic", theme::warn()),
            ];
            for (txt, col) in checks {
                if y + 22.0 > content.bottom() {
                    break;
                }
                painter.rect_filled(
                    Rect::from_min_size(Pos2::new(left, y + 6.0), Vec2::new(6.0, 2.0)),
                    CornerRadius::ZERO,
                    col,
                );
                painter.text(
                    Pos2::new(left + 12.0, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, txt, &theme::sans(12.0), right - left - 14.0),
                    theme::sans(12.0),
                    theme::text(),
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
                    theme::faint(),
                );
            }
        }
        Some(f) => {
            let is_resolved = lens == FindingLens::Resolved || f.resolved_at.is_some();
            let sev_col = theme::severity_color(f.severity);
            let d_content = w::panel_with_header(
                &painter,
                detail_rect,
                if is_resolved { "Resolved finding" } else { "Finding" },
                Some(&sentence(&f.category)),
                if is_resolved { theme::ok() } else { sev_col },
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
            let mut tag_end = left + sw;
            if is_resolved {
                let rtag = "RESOLVED";
                let rfont = theme::sans_md(10.0);
                painter.text(
                    Pos2::new(tag_end + 10.0, y + 4.0),
                    Align2::LEFT_CENTER,
                    rtag,
                    rfont.clone(),
                    theme::ok(),
                );
                tag_end += 10.0 + w::measure(&painter, rtag, &rfont);
            }
            let meta = finding_meta_line(f, snap.now, is_resolved, compact_detail);
            let meta_font = theme::data(10.0);
            let mw = w::measure(&painter, &meta, &meta_font);
            if tag_end + mw + 20.0 < right {
                painter.text(
                    Pos2::new(right - mw, y + 4.0),
                    Align2::LEFT_CENTER,
                    meta,
                    meta_font,
                    theme::faint(),
                );
            }
            y += 28.0;

            let title_galley = w::layout_wrapped(
                &painter,
                &f.title,
                theme::display(if compact_detail { 19.5 } else { 22.0 }),
                theme::text(),
                width,
            );
            let title_h = title_galley.size().y;
            painter.galley(Pos2::new(left, y), title_galley, theme::text());
            y += title_h + 12.0;

            let dev_name = finding_device_name(f, snap, state);
            let dev_max = if compact_detail {
                width
            } else {
                (width - 252.0).max(60.0)
            };
            if !dev_name.is_empty() {
                let name_fit = w::fit_text(&painter, &dev_name, &theme::sans_md(12.0), dev_max);
                let nw = w::measure(&painter, &name_fit, &theme::sans_md(12.0));
                painter.text(
                    Pos2::new(left, y + 2.0),
                    Align2::LEFT_CENTER,
                    &name_fit,
                    theme::sans_md(12.0),
                    theme::dim(),
                );
                if let Some(ip) = f.device_ip {
                    let ip_txt = ip.to_string();
                    if !dev_name.contains(&ip_txt) {
                        let ip_x = left + nw + 10.0;
                        let ip_w = w::measure(&painter, &ip_txt, &theme::data(10.5));
                        if ip_x + ip_w <= left + dev_max {
                            painter.text(
                                Pos2::new(ip_x, y + 2.0),
                                Align2::LEFT_CENTER,
                                ip_txt,
                                theme::data(10.5),
                                theme::faint(),
                            );
                        }
                    }
                }
            } else if let Some(ip) = f.device_ip {
                painter.text(
                    Pos2::new(left, y + 2.0),
                    Align2::LEFT_CENTER,
                    ip.to_string(),
                    theme::data(11.0),
                    theme::dim(),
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
            if !is_resolved {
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
                    theme::warn(),
                ) {
                    let now_muted = state.profile.toggle_finding_muted(&f.id);
                    state.selected_finding = None;
                    state.toast(if now_muted {
                        "Finding muted · recover it under Muted"
                    } else {
                        "Finding restored to active list"
                    });
                }
            }
            if threat_button(
                ui,
                &painter,
                copy_rect,
                "Copy",
                "threat-copy",
                false,
                theme::accent(),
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
                    theme::accent(),
                ) {
                    state.inspect(ip);
                }
            }
            if !compact_detail {
                y += 26.0;
            }
            painter.line_segment(
                [Pos2::new(left, y), Pos2::new(left + width, y)],
                Stroke::new(1.0, theme::border()),
            );
            y += 16.0;

            w::caption(
                &painter,
                Pos2::new(left, y),
                "What we observed",
                theme::faint(),
            );
            y += 18.0;
            y += draw_wrapped(
                &painter,
                Pos2::new(left, y),
                &f.detail,
                theme::sans(12.2),
                theme::text(),
                width,
            );
            y += 16.0;

            if y + 50.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "What to do", sev_col);
                y += 18.0;
                let galley = w::layout_wrapped(
                    &painter,
                    &f.advice,
                    theme::sans(12.2),
                    theme::text(),
                    (width - 24.0).max(60.0),
                );
                let gh = galley.size().y;
                if y + gh < d_content.bottom() + 2.0 {
                    let box_rect =
                        Rect::from_min_size(Pos2::new(left, y - 3.0), Vec2::new(width, gh + 14.0));
                    painter.rect_filled(
                        box_rect,
                        CornerRadius::same(2),
                        theme::alpha(sev_col, if theme::is_light() { 18 } else { 14 }),
                    );
                    painter.rect_stroke(
                        box_rect,
                        CornerRadius::same(2),
                        Stroke::new(1.0, theme::alpha(sev_col, 130)),
                        StrokeKind::Inside,
                    );
                    painter.galley(Pos2::new(left + 12.0, y + 4.0), galley, theme::text());
                    y += gh + 22.0;
                }
            }

            if y + 44.0 < d_content.bottom() {
                w::caption(&painter, Pos2::new(left, y), "Why it matters", theme::faint());
                y += 18.0;
                y += draw_wrapped(
                    &painter,
                    Pos2::new(left, y),
                    &f.meaning,
                    theme::sans(12.2),
                    theme::dim(),
                    width,
                );
                y += 16.0;
            }

            // Calibrated device risk trajectory when the linked device has history.
            if let Some(ip) = f.device_ip {
                if let Some(dev) = snap.devices.iter().find(|d| d.ip == ip) {
                    if dev.risk_history.len() >= 2 {
                        if let Some(ch) = risk_chart_height(d_content.bottom() - y, compact_detail) {
                            let rcol = theme::risk_color(dev.risk_level);
                            w::caption(
                                &painter,
                                Pos2::new(left, y),
                                "Device risk trajectory",
                                theme::faint(),
                            );
                            let score_txt = format!("{:.0}/100 · {}", dev.risk.clamp(0.0, 100.0), dev.risk_level.label());
                            painter.text(
                                Pos2::new(left + width, y),
                                Align2::RIGHT_TOP,
                                score_txt,
                                theme::data_md(10.0),
                                rcol,
                            );
                            y += 18.0;
                            let chart_rect = Rect::from_min_size(Pos2::new(left, y), Vec2::new(width, ch));
                            charts::risk_trajectory_chart(
                                ui,
                                &painter,
                                chart_rect,
                                &dev.risk_history,
                                rcol,
                                "threat-risk-chart",
                            );
                            y += ch + 14.0;
                        }
                    }
                }
            }

            if y + 52.0 < d_content.bottom() {
                if let Some(ip) = f.device_ip {
                    let mut flows: Vec<&np_core::model::FlowView> = snap
                        .flows
                        .iter()
                        .filter(|fl| fl.src_ip == ip || fl.dst_ip == ip)
                        .collect();
                    flows.sort_by_key(|b| std::cmp::Reverse(b.bytes));
                    flows.truncate(4);
                    if !flows.is_empty() {
                        w::caption(&painter, Pos2::new(left, y), "Related flows", theme::faint());
                        y += 20.0;
                        for fl in flows {
                            if y + 22.0 > d_content.bottom() {
                                break;
                            }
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
                            let meta_font = theme::data(10.5);
                            let mw = w::measure(&painter, &meta, &meta_font);
                            painter.text(
                                Pos2::new(left + width - mw, y),
                                Align2::LEFT_TOP,
                                meta,
                                meta_font,
                                theme::faint(),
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
                                    CornerRadius::ZERO,
                                    theme::alpha(theme::raised(), 150),
                                );
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            painter.text(
                                Pos2::new(left + 2.0, y),
                                Align2::LEFT_TOP,
                                w::fit_text(&painter, &peer, &theme::sans(11.8), max_peer),
                                theme::sans(11.8),
                                theme::text(),
                            );
                            if fresp.clicked() {
                                state.inspect_flow(fl.id);
                            }
                            y += 23.0;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Backend;
    use crate::preview::PreviewBackend;

    #[test]
    fn lens_counts_partition_active_muted_and_resolved() {
        let snap = PreviewBackend::new().snapshot();
        let mut state = UiState::default();
        let (a0, m0, r0) = lens_counts(&snap, &state);
        assert_eq!(a0, snap.findings.len());
        assert_eq!(m0, 0);
        assert_eq!(r0, snap.resolved_findings.len());
        assert!(r0 >= 1);

        let first_id = snap.findings[0].id.clone();
        state.profile.set_finding_muted(&first_id, true);
        let (a1, m1, r1) = lens_counts(&snap, &state);
        assert_eq!(a1, a0 - 1);
        assert_eq!(m1, 1);
        assert_eq!(r1, r0);
    }

    #[test]
    fn filter_findings_supports_resolved_lens_and_search() {
        let snap = PreviewBackend::new().snapshot();
        let mut state = UiState {
            show_resolved_findings: true,
            ..Default::default()
        };
        let resolved = filter_findings(&snap, &state);
        assert_eq!(resolved.len(), snap.resolved_findings.len());
        assert!(resolved.iter().all(|f| f.resolved_at.is_some()));

        let brief = finding_brief(resolved[0], &snap, &state);
        assert!(brief.contains("RESOLVED"));

        state.show_resolved_findings = false;
        state.threat_search = "dropzone".to_owned();
        let matched = filter_findings(&snap, &state);
        assert!(!matched.is_empty());
        assert!(matched.iter().all(|f| {
            f.title.to_ascii_lowercase().contains("dropzone")
                || f.detail.to_ascii_lowercase().contains("dropzone")
        }));
    }

    #[test]
    fn risk_chart_height_adapts_to_available_space() {
        assert_eq!(risk_chart_height(300.0, false), Some(74.0));
        assert_eq!(risk_chart_height(300.0, true), Some(56.0));
        assert_eq!(risk_chart_height(60.0, false), None);
    }

    #[test]
    fn threat_category_filter_and_active_detection() {
        let snap = PreviewBackend::new().snapshot();
        let mut state = UiState::default();
        assert!(!has_threat_filters(&state));
        let cats = available_categories(&snap, &state);
        assert!(!cats.is_empty());
        let target = cats[0].0.clone();
        state.threat_category = Some(target.clone());
        assert!(has_threat_filters(&state));
        let matched = filter_findings(&snap, &state);
        assert!(!matched.is_empty());
        assert!(matched.iter().all(|f| f.category.eq_ignore_ascii_case(&target)));
    }
}
