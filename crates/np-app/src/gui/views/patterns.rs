//! Autonomous pattern watch view for IT-admin diagnostics.

use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, UiState};
use egui::{
    Align, Align2, CornerRadius, CursorIcon, Layout, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, Vec2,
};
use np_core::model::{NetworkPattern, Snapshot};

const RHYTHMS: [&str; 6] = [
    "streaming",
    "periodic",
    "beacon",
    "bursty",
    "interactive",
    "probe",
];

fn matches_search(pat: &NetworkPattern, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    if pat.device_name.to_ascii_lowercase().contains(&q)
        || pat.service_owner.to_ascii_lowercase().contains(&q)
        || pat.service_role.to_ascii_lowercase().contains(&q)
        || pat.rhythm.to_ascii_lowercase().contains(&q)
    {
        return true;
    }
    if let Some(ref hint) = pat.owner_hint {
        if hint.to_ascii_lowercase().contains(&q) {
            return true;
        }
    }
    pat.observed_hosts
        .iter()
        .any(|h| h.to_ascii_lowercase().contains(&q))
}

fn matches_rhythm(pat: &NetworkPattern, rhythm: Option<&str>) -> bool {
    match rhythm {
        None => true,
        Some(r) => pat.rhythm.eq_ignore_ascii_case(r),
    }
}

fn matches_owner(pat: &NetworkPattern, owner: Option<&str>) -> bool {
    match owner {
        None => true,
        Some(o) => pat.service_owner.eq_ignore_ascii_case(o),
    }
}

fn has_pattern_filters(state: &UiState) -> bool {
    !state.pattern_search.trim().is_empty()
        || state.pattern_rhythm.is_some()
        || state.pattern_owner_filter.is_some()
}

fn available_owners(patterns: &[NetworkPattern], indices: &[usize]) -> Vec<(String, usize)> {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for &i in indices {
        let owner = patterns[i].service_owner.trim();
        if !owner.is_empty() {
            *counts.entry(owner.to_owned()).or_insert(0) += 1;
        }
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(6);
    out
}

fn filtered_ranked_indices_scoped(
    patterns: &[NetworkPattern],
    query: &str,
    rhythm: Option<&str>,
    owner: Option<&str>,
) -> Vec<usize> {
    let mut order: Vec<usize> = patterns
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            matches_search(p, query) && matches_rhythm(p, rhythm) && matches_owner(p, owner)
        })
        .map(|(i, _)| i)
        .collect();
    order.sort_by(|&a, &b| {
        let pa = &patterns[a];
        let pb = &patterns[b];
        pb.severity
            .rank()
            .cmp(&pa.severity.rank())
            .then_with(|| {
                pb.rate_mbps
                    .partial_cmp(&pa.rate_mbps)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| pb.flow_count.cmp(&pa.flow_count))
            .then_with(|| pb.bytes.cmp(&pa.bytes))
            .then_with(|| pa.id.cmp(&pb.id))
    });
    order
}

#[cfg(test)]
fn filtered_ranked_indices(
    patterns: &[NetworkPattern],
    query: &str,
    rhythm: Option<&str>,
) -> Vec<usize> {
    filtered_ranked_indices_scoped(patterns, query, rhythm, None)
}

fn toggle_rhythm_filter(current: &mut Option<String>, clicked: &str) {
    if current
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case(clicked))
    {
        *current = None;
    } else {
        *current = Some(clicked.to_owned());
    }
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    if rect.width() < 240.0 || rect.height() < 180.0 {
        return;
    }
    let compact = rect.width() < 900.0 || rect.height() < 560.0;
    let area = if compact {
        rect.shrink2(Vec2::new(14.0, 10.0))
    } else {
        rect.shrink2(Vec2::new(22.0, 14.0))
    };
    if area.width() < 220.0 || area.height() < 160.0 {
        return;
    }

    // ---- Top filter band: search box + rhythm filter tabs ----
    let search_matched: Vec<usize> = snap
        .patterns
        .iter()
        .enumerate()
        .filter(|(_, p)| matches_search(p, &state.pattern_search))
        .map(|(i, _)| i)
        .collect();
    let filter_bottom = draw_filter_band(ui, area, snap, state, &search_matched, compact);

    let order = filtered_ranked_indices_scoped(
        &snap.patterns,
        &state.pattern_search,
        state.pattern_rhythm.as_deref(),
        state.pattern_owner_filter.as_deref(),
    );

    if state.selected_pattern.is_none() {
        state.selected_pattern = order.first().map(|&i| snap.patterns[i].id.clone());
    }
    let selected_idx = state
        .selected_pattern
        .as_deref()
        .and_then(|id| order.iter().copied().find(|&i| snap.patterns[i].id == id))
        .or_else(|| order.first().copied());

    let gap = if compact { 10.0 } else { 14.0 };
    let body_top = filter_bottom + if compact { 8.0 } else { 10.0 };
    let body_h = (area.bottom() - body_top).max(160.0);
    let bottom_h = if compact {
        (body_h * 0.34).clamp(132.0, 158.0)
    } else {
        (body_h * 0.31).clamp(186.0, 224.0)
    };
    let top_h = (body_h - bottom_h - gap).max(120.0);
    let top_rect = Rect::from_min_size(Pos2::new(area.left(), body_top), Vec2::new(area.width(), top_h));
    let bot_rect = Rect::from_min_size(
        Pos2::new(area.left(), top_rect.bottom() + gap),
        Vec2::new(area.width(), (area.bottom() - top_rect.bottom() - gap).max(80.0)),
    );

    let list_w = if compact {
        (top_rect.width() * 0.42).clamp(180.0, 276.0)
    } else {
        (top_rect.width() * 0.37).clamp(280.0, 410.0)
    };
    let list_rect = Rect::from_min_size(top_rect.min, Vec2::new(list_w, top_rect.height()));
    let detail_rect = Rect::from_min_size(
        Pos2::new(list_rect.right() + gap, top_rect.top()),
        Vec2::new(
            (top_rect.right() - list_rect.right() - gap).max(120.0),
            top_rect.height(),
        ),
    );

    draw_list(ui, list_rect, snap, state, &order, selected_idx, compact);
    if let Some(idx) = selected_idx {
        draw_detail(ui, detail_rect, &snap.patterns[idx], snap, state, compact);
    } else {
        let p = ui.painter().with_clip_rect(detail_rect);
        let inner = w::panel_with_header(&p, detail_rect, "Pattern detail", None, theme::accent());
        let empty_msg = if snap.patterns.is_empty() {
            "No autonomous patterns detected yet — waiting for passive metadata."
        } else {
            "No patterns match the current search or rhythm filter."
        };
        p.text(
            inner.center(),
            Align2::CENTER_CENTER,
            w::fit_text(&p, empty_msg, &theme::sans(12.0), (inner.width() - 16.0).max(40.0)),
            theme::sans(12.0),
            theme::faint(),
        );
    }

    // Bottom analytics row: interactive Frequency Distribution + Device x Service Matrix.
    let half_w = (bot_rect.width() - gap) * 0.5;
    let freq_rect = Rect::from_min_size(bot_rect.min, Vec2::new(half_w, bot_rect.height()));
    let heat_rect = Rect::from_min_size(
        Pos2::new(freq_rect.right() + gap, bot_rect.top()),
        Vec2::new(
            (bot_rect.right() - freq_rect.right() - gap).max(120.0),
            bot_rect.height(),
        ),
    );
    let p = ui.painter().clone();
    let fh = w::panel_with_header(
        &p,
        freq_rect,
        "Flow rhythm distribution (flow-level)",
        Some(&format!("{} flows", snap.flows.len())),
        theme::info(),
    );
    if let Some(clicked_rhythm) = charts::frequency_distribution_chart(
        ui,
        &p.with_clip_rect(fh),
        fh,
        &snap.frequency_buckets,
        state.pattern_rhythm.as_deref(),
    ) {
        let has_matching = snap
            .patterns
            .iter()
            .any(|pat| pat.rhythm.eq_ignore_ascii_case(&clicked_rhythm));
        if has_matching || state.pattern_rhythm.as_deref() == Some(clicked_rhythm.as_str()) {
            toggle_rhythm_filter(&mut state.pattern_rhythm, &clicked_rhythm);
        } else {
            state.toast(format!(
                "No active patterns classified as {clicked_rhythm} (flow-level rhythm only)"
            ));
        }
    }

    let hh = w::panel_with_header(
        &p,
        heat_rect,
        "Device × service matrix (Mbps)",
        Some(&format!("{} patterns", snap.patterns.len())),
        theme::upload(),
    );
    if let Some(pid) = charts::device_service_heatmap(
        ui,
        &p.with_clip_rect(hh),
        hh,
        &snap.patterns,
        state.selected_pattern.as_deref(),
    ) {
        if !order.iter().any(|&i| snap.patterns[i].id == pid) {
            state.pattern_rhythm = None;
            state.pattern_search.clear();
        }
        state.selected_pattern = Some(pid);
    }
}

fn draw_filter_band(
    ui: &mut Ui,
    area: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    search_matched: &[usize],
    compact: bool,
) -> f32 {
    let single_row = !compact && area.width() >= 860.0;
    let search_w = if single_row {
        (area.width() * 0.24).clamp(200.0, 270.0)
    } else {
        (area.width() * 0.50).clamp(170.0, 260.0)
    };
    let search_h = if single_row { 27.0 } else { 26.0 };
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, search_h));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.pattern_search,
        "device, service, host, owner, rhythm…",
        &mut state.focus_pattern_search,
    );
    let mut after_search = search_rect.right() + 8.0;
    if has_pattern_filters(state) {
        let clr = Rect::from_min_size(Pos2::new(after_search, area.top() + 2.0), Vec2::new(82.0, 23.0));
        let p = ui.painter().clone();
        if clr.right() <= area.right() && w::clear_filters_button(ui, &p, clr, "pat_clear_filters") {
            state.pattern_search.clear();
            state.pattern_rhythm = None;
            state.pattern_owner_filter = None;
            state.selected_pattern = None;
        }
        after_search = clr.right() + 10.0;
    }

    let rhythm_count = |rhythm: &str| -> usize {
        search_matched
            .iter()
            .filter(|&&i| {
                snap.patterns[i].rhythm.eq_ignore_ascii_case(rhythm)
                    && matches_owner(&snap.patterns[i], state.pattern_owner_filter.as_deref())
            })
            .count()
    };

    let chips_rect = if single_row {
        Rect::from_min_size(
            Pos2::new(after_search, area.top()),
            Vec2::new((area.right() - after_search).max(120.0), 60.0),
        )
    } else {
        Rect::from_min_size(
            Pos2::new(area.left(), search_rect.bottom() + 4.0),
            Vec2::new(area.width(), 64.0),
        )
    };

    let mut chosen_rhythm: Option<Option<String>> = None;
    let mut chips_h = 26.0_f32;
    let current = state.pattern_rhythm.clone();

    ui.scope_builder(
        UiBuilder::new()
            .max_rect(chips_rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(2.0, 2.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                let all_lbl = format!("All {} pat", search_matched.len());
                if w::chip_widget(
                    ui,
                    &all_lbl,
                    theme::accent(),
                    current.is_none(),
                    false,
                    Some("Show all traffic rhythms"),
                )
                .clicked()
                {
                    chosen_rhythm = Some(None);
                }
                for rhythm in RHYTHMS {
                    let cnt = rhythm_count(rhythm);
                    let lbl = format!("{rhythm} {cnt}");
                    let sel = current
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(rhythm));
                    if w::chip_widget(
                        ui,
                        &lbl,
                        charts::rhythm_color(rhythm),
                        sel,
                        false,
                        Some("Filter patterns by rhythm"),
                    )
                    .clicked()
                    {
                        chosen_rhythm = Some(Some(rhythm.to_owned()));
                    }
                }
            });
            chips_h = ui.min_rect().height().max(26.0);
        },
    );

    if let Some(next) = chosen_rhythm {
        state.pattern_rhythm = next;
    }

    let mut bottom_y = if single_row {
        area.top() + chips_h.max(search_h)
    } else {
        chips_rect.top() + chips_h
    };

    let rhythm_matched: Vec<usize> = search_matched
        .iter()
        .copied()
        .filter(|&i| matches_rhythm(&snap.patterns[i], state.pattern_rhythm.as_deref()))
        .collect();
    let owners = available_owners(&snap.patterns, &rhythm_matched);
    if owners.len() >= 2 {
        let owner_y = bottom_y + 4.0;
        let p = ui.painter().clone();
        let mut ox = area.left();
        let all_lbl = "All owners";
        let all_w = w::measure(&p, all_lbl, &theme::sans_md(10.5)) + 16.0;
        let all_r = Rect::from_min_size(Pos2::new(ox, owner_y), Vec2::new(all_w, 22.0));
        if w::filter_tab(
            ui,
            &p,
            all_r,
            all_lbl,
            state.pattern_owner_filter.is_none(),
            theme::accent(),
            "pat_owner_all",
        ) {
            state.pattern_owner_filter = None;
            state.selected_pattern = None;
        }
        ox = all_r.right() + 6.0;
        for (owner, cnt) in &owners {
            let lbl = format!("{owner} {cnt}");
            let ow = w::measure(&p, &lbl, &theme::sans_md(10.5)) + 16.0;
            if ox + ow > area.right() {
                break;
            }
            let or = Rect::from_min_size(Pos2::new(ox, owner_y), Vec2::new(ow, 22.0));
            let active = state
                .pattern_owner_filter
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case(owner));
            if w::filter_tab(
                ui,
                &p,
                or,
                &lbl,
                active,
                theme::info(),
                &format!("pat_owner_{owner}"),
            ) {
                state.pattern_owner_filter = if active { None } else { Some(owner.clone()) };
                state.selected_pattern = None;
            }
            ox = or.right() + 6.0;
        }
        bottom_y = owner_y + 22.0;
    }
    bottom_y
}

fn draw_list(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    order: &[usize],
    selected_idx: Option<usize>,
    compact: bool,
) {
    let p = ui.painter();
    let count_lbl = if order.len() == snap.patterns.len() {
        format!("{} active", order.len())
    } else {
        format!("{} of {} patterns", order.len(), snap.patterns.len())
    };
    let inner = w::panel_with_header(
        p,
        rect,
        "Autonomous patterns",
        Some(&count_lbl),
        theme::accent(),
    );
    let row_h = if compact { 52.0 } else { 62.0 };
    let clip = inner.shrink2(Vec2::new(0.0, 2.0));
    if order.is_empty() {
        let empty_msg = if snap.patterns.is_empty() {
            "No service patterns yet"
        } else {
            "No matching patterns"
        };
        ui.painter().with_clip_rect(clip).text(
            clip.center(),
            Align2::CENTER_CENTER,
            empty_msg,
            theme::sans(11.5),
            theme::faint(),
        );
        return;
    }
    ui.scope_builder(UiBuilder::new().max_rect(clip), |ui| {
        egui::ScrollArea::vertical()
            .id_salt("patterns_list_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                let avail_w = (ui.available_width() - 6.0).max(120.0);
                for &idx in order {
                    let pat = &snap.patterns[idx];
                    let (row, resp) = ui.allocate_exact_size(
                        Vec2::new(avail_w, row_h - 4.0),
                        Sense::click(),
                    );
                    let lp = ui.painter().with_clip_rect(row);
                    let active = selected_idx == Some(idx);
                    let bg = if active {
                        theme::alpha(theme::accent(), if theme::is_light() { 26 } else { 22 })
                    } else if resp.hovered() {
                        theme::panel2()
                    } else {
                        theme::panel()
                    };
                    let border_col = if active {
                        theme::alpha(theme::accent(), 180)
                    } else if resp.hovered() {
                        theme::border()
                    } else {
                        theme::alpha(theme::border(), 95)
                    };
                    lp.rect_filled(row, CornerRadius::same(2), bg);
                    lp.rect_stroke(
                        row,
                        CornerRadius::same(2),
                        Stroke::new(1.0, border_col),
                        StrokeKind::Inside,
                    );

                    let rcol = charts::rhythm_color(&pat.rhythm);
                    let rhythm_font = theme::sans_md(9.5);
                    let rhythm_w = w::measure(&lp, &pat.rhythm, &rhythm_font);
                    lp.text(
                        Pos2::new(row.right() - 8.0, row.top() + 13.0),
                        Align2::RIGHT_CENTER,
                        &pat.rhythm,
                        rhythm_font,
                        rcol,
                    );

                    let title = format!("{} → {}", pat.device_name, pat.service_owner);
                    let title_max = (row.width() - rhythm_w - 24.0).max(40.0);
                    let title_fit = w::fit_text(&lp, &title, &theme::sans_sb(11.5), title_max);
                    lp.text(
                        Pos2::new(row.left() + 8.0, row.top() + 13.0),
                        Align2::LEFT_CENTER,
                        title_fit,
                        theme::sans_sb(11.5),
                        theme::text(),
                    );

                    let scol = theme::severity_color(pat.severity);
                    let sev_lbl = pat.severity.label();
                    let sev_font = theme::sans_bd(9.0);
                    let sev_w = w::measure(&lp, sev_lbl, &sev_font);
                    lp.text(
                        Pos2::new(row.left() + 8.0, row.top() + 29.0),
                        Align2::LEFT_CENTER,
                        sev_lbl,
                        sev_font,
                        scol,
                    );

                    let sub = if compact {
                        format!("{} · {} Mbps", pat.service_role, w::mbps(pat.rate_mbps))
                    } else if let Some(ref hint) = pat.owner_hint {
                        let short = hint.replace(" (from hostname)", "?");
                        format!("{} · {}", pat.service_role, short)
                    } else {
                        pat.service_role.clone()
                    };
                    let sub_x = row.left() + 8.0 + sev_w + 8.0;
                    let sub_max = (row.right() - sub_x - 8.0).max(24.0);
                    let sub_fit = w::fit_text(&lp, &sub, &theme::sans(10.0), sub_max);
                    lp.text(
                        Pos2::new(sub_x, row.top() + 29.0),
                        Align2::LEFT_CENTER,
                        sub_fit,
                        theme::sans(10.0),
                        theme::dim(),
                    );

                    if !compact {
                        let linked_lbl = "finding linked";
                        let linked_font = theme::sans_md(9.5);
                        let linked_w = if pat.finding_id.is_some() {
                            w::measure(&lp, linked_lbl, &linked_font) + 10.0
                        } else {
                            0.0
                        };
                        let meta = if pat.flow_count > 0 {
                            format!(
                                "{} flows · {} · {} Mbps",
                                pat.flow_count,
                                w::human_bytes(pat.bytes),
                                w::mbps(pat.rate_mbps)
                            )
                        } else {
                            format!(
                                "long-lived · {} · {} Mbps",
                                w::human_bytes(pat.bytes),
                                w::mbps(pat.rate_mbps)
                            )
                        };
                        let meta_max = (row.width() - 16.0 - linked_w).max(40.0);
                        let meta_fit = w::fit_text(&lp, &meta, &theme::data(9.5), meta_max);
                        lp.text(
                            Pos2::new(row.left() + 8.0, row.top() + 45.0),
                            Align2::LEFT_CENTER,
                            meta_fit,
                            theme::data(9.5),
                            theme::faint(),
                        );
                        if pat.finding_id.is_some() {
                            lp.text(
                                Pos2::new(row.right() - 8.0, row.top() + 45.0),
                                Align2::RIGHT_CENTER,
                                linked_lbl,
                                linked_font,
                                theme::warn(),
                            );
                        }
                    }

                    if resp.clicked() {
                        state.selected_pattern = Some(pat.id.clone());
                    }
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                }
            });
    });
}

fn draw_detail(
    ui: &mut Ui,
    rect: Rect,
    pat: &NetworkPattern,
    _snap: &Snapshot,
    state: &mut UiState,
    compact: bool,
) {
    let p = ui.painter();
    let header = format!("{} · {}", pat.device_name, pat.service_owner);
    let inner = w::panel_with_header(
        p,
        rect,
        &header,
        Some(&pat.rhythm),
        theme::severity_color(pat.severity),
    );
    let pad = 2.0;
    let x = inner.left() + pad;
    let max_w = (inner.width() - pad * 2.0).max(80.0);
    let mut y = inner.top();
    let clip = p.with_clip_rect(inner);

    // Headline metadata: severity + owner hint + IP.
    let scol = theme::severity_color(pat.severity);
    let sev_lbl = pat.severity.label();
    let sev_font = theme::sans_bd(9.5);
    let sev_w = w::measure(&clip, sev_lbl, &sev_font);
    clip.text(Pos2::new(x, y + 7.0), Align2::LEFT_CENTER, sev_lbl, sev_font, scol);

    let ip_str = format!("{}", pat.device_ip);
    let ip_font = theme::data(10.0);
    let ip_w = w::measure(&clip, &ip_str, &ip_font);
    clip.text(
        Pos2::new(inner.right() - pad, y + 7.0),
        Align2::RIGHT_CENTER,
        ip_str,
        ip_font,
        theme::faint(),
    );

    let owner_x = x + sev_w + 10.0;
    let owner_max = (inner.right() - pad - ip_w - 10.0 - owner_x).max(20.0);
    let owner_txt = pat.owner_hint.as_deref().unwrap_or("Owner unknown");
    clip.text(
        Pos2::new(owner_x, y + 7.0),
        Align2::LEFT_CENTER,
        w::fit_text(&clip, owner_txt, &theme::sans_md(10.0), owner_max),
        theme::sans_md(10.0),
        theme::dim(),
    );
    y += 18.0;

    // Summary headline.
    let sum_galley = clip.layout(
        pat.summary.clone(),
        theme::sans_sb(if compact { 11.2 } else { 12.5 }),
        theme::text(),
        max_w,
    );
    let sum_h = sum_galley.size().y;
    clip.galley(Pos2::new(x, y), sum_galley, theme::text());
    y += sum_h + if compact { 4.0 } else { 6.0 };

    // Key metrics strip (omit CV when not applicable to long-lived flows).
    let cv_suffix = pat
        .interval_cv
        .map(|c| format!(" · CV {c:.2}"))
        .unwrap_or_default();
    let metrics = if pat.flow_count > 0 {
        format!(
            "{} flows · {:.1}/min · {} · {} Mbps{cv_suffix}",
            pat.flow_count,
            pat.requests_per_min,
            w::human_bytes(pat.bytes),
            w::mbps(pat.rate_mbps),
        )
    } else {
        format!(
            "long-lived · {} · {} Mbps{cv_suffix}",
            w::human_bytes(pat.bytes),
            w::mbps(pat.rate_mbps),
        )
    };
    clip.text(
        Pos2::new(x, y + 6.0),
        Align2::LEFT_CENTER,
        w::fit_text(&clip, &metrics, &theme::data(10.0), max_w),
        theme::data(10.0),
        theme::accent(),
    );
    y += 16.0;

    // Observed hosts (strictly passive SNI/HTTP Host/DNS).
    if !pat.observed_hosts.is_empty() {
        let hosts = format!("Hosts: {}", pat.observed_hosts.join(", "));
        clip.text(
            Pos2::new(x, y + 6.0),
            Align2::LEFT_CENTER,
            w::fit_text(&clip, &hosts, &theme::data(10.0), max_w),
            theme::data(10.0),
            theme::info(),
        );
        y += 16.0;
    }

    // Action row anchored cleanly to the bottom of the detail panel.
    let btn_h = if compact { 24.0 } else { 26.0 };
    let btn_y = inner.bottom() - btn_h;
    let btn_gap = 6.0;
    let has_find = pat.finding_id.is_some();
    let n_btns = if has_find { 3.0 } else { 2.0 };
    let fit_w = ((max_w - btn_gap * (n_btns - 1.0)) / n_btns).floor();
    let w_copy = fit_w.clamp(74.0, 122.0);
    let w_dev = fit_w.clamp(64.0, 102.0);
    let w_find = fit_w.clamp(64.0, 108.0);
    let mut bx = x;
    let copy_btn = Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_copy, btn_h));
    bx += w_copy + btn_gap;
    let dev_btn = Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_dev, btn_h));
    bx += w_dev + btn_gap;
    let find_btn = if has_find && bx + w_find <= inner.right() - pad + 2.0 {
        Some(Rect::from_min_size(Pos2::new(bx, btn_y), Vec2::new(w_find, btn_h)))
    } else {
        None
    };

    for (btn, label, primary) in [
        (Some(copy_btn), "Copy owner note", true),
        (Some(dev_btn), "Open device", false),
        (find_btn, "Open finding", false),
    ] {
        if let Some(br) = btn {
            let resp = ui.interact(br, ui.scope_id().with(("pat_btn", label, &pat.id)), Sense::click());
            let bg = if primary {
                if resp.hovered() {
                    theme::accent_hover()
                } else {
                    theme::accent()
                }
            } else if resp.hovered() {
                theme::raised()
            } else {
                theme::panel2()
            };
            let fg = if primary { theme::on_accent() } else { theme::text() };
            clip.rect_filled(br, CornerRadius::same(2), bg);
            if !primary {
                clip.rect_stroke(
                    br,
                    CornerRadius::same(2),
                    Stroke::new(1.0, theme::border()),
                    StrokeKind::Inside,
                );
            }
            clip.text(
                br.center(),
                Align2::CENTER_CENTER,
                w::fit_text(&clip, label, &theme::sans_md(10.5), (br.width() - 8.0).max(16.0)),
                theme::sans_md(10.5),
                fg,
            );
            if resp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if resp.clicked() {
                if label == "Copy owner note" {
                    ui.ctx().copy_text(pat.contact_note.clone());
                    state.toast("Copied owner message to clipboard");
                } else if label == "Open device" {
                    state.inspect(pat.device_ip);
                } else if let Some(ref fid) = pat.finding_id {
                    state.open_finding(fid.clone(), state.finding_muted(fid));
                }
            }
        }
    }

    let avail_bottom = btn_y - 8.0;

    // Rate/cadence trend chart with avg baseline and hover tooltip.
    let rem_before_chart = avail_bottom - y;
    let chart_h = if compact {
        if rem_before_chart >= 96.0 {
            Some(56.0)
        } else {
            None
        }
    } else if rem_before_chart >= 120.0 {
        Some(84.0)
    } else if rem_before_chart >= 76.0 {
        Some(64.0)
    } else {
        None
    };
    if let Some(ch) = chart_h {
        y += 2.0;
        let chart_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(max_w, ch));
        charts::pattern_trend_chart(
            ui,
            &clip,
            chart_rect,
            &pat.trend,
            charts::rhythm_color(&pat.rhythm),
            "pat_trend_chart",
        );
        y = chart_rect.bottom() + if compact { 6.0 } else { 8.0 };
    }

    // Body prose: why it matters, admin action, owner note, visibility honesty note.
    if y + 14.0 < avail_bottom {
        let prose_rect = Rect::from_min_max(
            Pos2::new(x, y),
            Pos2::new(inner.right() - pad, avail_bottom),
        );
        ui.scope_builder(UiBuilder::new().max_rect(prose_rect), |ui| {
            egui::ScrollArea::vertical()
                .id_salt(("pat_detail_prose", &pat.id))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let prose_w = (ui.available_width() - 4.0).max(60.0);
                    ui.spacing_mut().item_spacing.y = if compact { 4.0 } else { 6.0 };
                    paint_prose_block(
                        ui,
                        prose_w,
                        &format!("Why it matters: {}", pat.why_it_matters),
                        theme::sans(if compact { 10.2 } else { 10.8 }),
                        theme::dim(),
                    );
                    paint_prose_block(
                        ui,
                        prose_w,
                        &format!("Admin action: {}", pat.admin_action),
                        theme::sans(if compact { 10.2 } else { 10.8 }),
                        theme::text(),
                    );
                    paint_prose_block(
                        ui,
                        prose_w,
                        &format!("Owner note: \"{}\"", pat.contact_note),
                        theme::sans(if compact { 9.8 } else { 10.2 }),
                        theme::faint(),
                    );
                    if !compact && !pat.visibility_note.trim().is_empty() {
                        paint_prose_block(
                            ui,
                            prose_w,
                            &pat.visibility_note,
                            theme::sans(9.5),
                            theme::faint(),
                        );
                    }
                });
        });
    }
}

fn paint_prose_block(
    ui: &mut Ui,
    width: f32,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
) {
    if text.trim().is_empty() {
        return;
    }
    let galley = ui.painter().layout(text.to_owned(), font, color, width);
    let size = galley.size();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, size.y), Sense::hover());
    ui.painter().galley(rect.min, galley, color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use np_core::model::Severity;
    use std::net::Ipv4Addr;

    #[allow(clippy::too_many_arguments)]
    fn sample_pattern(
        id: &str,
        sev: Severity,
        device: &str,
        owner: &str,
        role: &str,
        rhythm: &str,
        rate_mbps: f32,
        flow_count: u32,
        hosts: &[&str],
        owner_hint: Option<&str>,
    ) -> NetworkPattern {
        NetworkPattern {
            id: id.to_owned(),
            severity: sev,
            device_ip: Ipv4Addr::new(192, 168, 1, 10),
            device_name: device.to_owned(),
            service_owner: owner.to_owned(),
            service_role: role.to_owned(),
            rhythm: rhythm.to_owned(),
            rate_mbps,
            flow_count,
            bytes: (rate_mbps * 1_000_000.0) as u64,
            observed_hosts: hosts.iter().map(|s| (*s).to_owned()).collect(),
            owner_hint: owner_hint.map(str::to_owned),
            ..NetworkPattern::default()
        }
    }

    fn fixture() -> Vec<NetworkPattern> {
        vec![
            sample_pattern(
                "p_low_stream",
                Severity::Low,
                "living-room-tv",
                "Netflix",
                "Video streaming",
                "streaming",
                18.4,
                4,
                &["nflxvideo.net"],
                Some("Media room"),
            ),
            sample_pattern(
                "p_high_beacon",
                Severity::High,
                "cam-lobby-02",
                "Unverified external",
                "Periodic outbound beacon",
                "beacon",
                0.4,
                64,
                &["sync.unknown-relay.example"],
                Some("Facilities team"),
            ),
            sample_pattern(
                "p_med_fast",
                Severity::Medium,
                "build-mac-01",
                "GitHub",
                "CI artifact upload",
                "bursty",
                12.5,
                10,
                &["objects.githubusercontent.com"],
                Some("Platform eng"),
            ),
            sample_pattern(
                "p_med_slow_many",
                Severity::Medium,
                "printer-floor3",
                "HP Cloud",
                "Telemetry poll",
                "periodic",
                1.2,
                40,
                &["telemetry.hpcloud.example"],
                None,
            ),
            sample_pattern(
                "p_med_slow_few",
                Severity::Medium,
                "nas-backup",
                "Backblaze",
                "Scheduled sync",
                "periodic",
                1.2,
                6,
                &["s3.backblazeb2.com"],
                Some("Infra ops"),
            ),
        ]
    }

    #[test]
    fn search_filters_by_device_service_host_owner_and_rhythm() {
        let pats = fixture();
        assert_eq!(filtered_ranked_indices(&pats, "", None).len(), pats.len());
        assert_eq!(filtered_ranked_indices(&pats, "   ", None).len(), pats.len());

        // Device name (case-insensitive)
        let by_dev = filtered_ranked_indices(&pats, "LIVING-ROOM", None);
        assert_eq!(by_dev, vec![0]);

        // Service owner
        let by_svc = filtered_ranked_indices(&pats, "github", None);
        assert_eq!(by_svc, vec![2]);

        // Service role
        let by_role = filtered_ranked_indices(&pats, "artifact upload", None);
        assert_eq!(by_role, vec![2]);

        // Observed host
        let by_host = filtered_ranked_indices(&pats, "unknown-relay.example", None);
        assert_eq!(by_host, vec![1]);

        // Owner hint
        let by_hint = filtered_ranked_indices(&pats, "infra ops", None);
        assert_eq!(by_hint, vec![4]);

        // Rhythm via search text
        let by_rhythm_txt = filtered_ranked_indices(&pats, "beacon", None);
        assert_eq!(by_rhythm_txt, vec![1]);

        // Unmatched query
        assert!(filtered_ranked_indices(&pats, "nonexistent-host", None).is_empty());
    }

    #[test]
    fn rhythm_filter_and_combined_search_intersect() {
        let pats = fixture();
        let periodic = filtered_ranked_indices(&pats, "", Some("periodic"));
        assert_eq!(periodic, vec![3, 4]);

        let periodic_case = filtered_ranked_indices(&pats, "", Some("PERIODIC"));
        assert_eq!(periodic_case, vec![3, 4]);

        // Combined search + rhythm
        let combined = filtered_ranked_indices(&pats, "backblaze", Some("periodic"));
        assert_eq!(combined, vec![4]);

        // Search matches streaming, rhythm requires beacon -> empty
        assert!(filtered_ranked_indices(&pats, "netflix", Some("beacon")).is_empty());
    }

    #[test]
    fn ranking_orders_by_severity_then_rate_then_flow_count() {
        let pats = fixture();
        let ranked = filtered_ranked_indices(&pats, "", None);
        let ids: Vec<&str> = ranked.iter().map(|&i| pats[i].id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "p_high_beacon",   // High severity first
                "p_med_fast",      // Medium, highest rate (12.5)
                "p_med_slow_many", // Medium, rate 1.2, 40 flows
                "p_med_slow_few",  // Medium, rate 1.2, 6 flows
                "p_low_stream",    // Low severity last despite 18.4 Mbps
            ]
        );
    }

    #[test]
    fn toggle_rhythm_filter_clears_when_reclicked() {
        let mut active: Option<String> = None;
        toggle_rhythm_filter(&mut active, "beacon");
        assert_eq!(active.as_deref(), Some("beacon"));

        toggle_rhythm_filter(&mut active, "streaming");
        assert_eq!(active.as_deref(), Some("streaming"));

        toggle_rhythm_filter(&mut active, "streaming");
        assert_eq!(active, None);
    }

    #[test]
    fn owner_filter_scopes_patterns_and_tracks_active_state() {
        let pats = fixture();
        let all: Vec<usize> = (0..pats.len()).collect();
        let owners = available_owners(&pats, &all);
        assert!(owners.len() >= 2);
        let backblaze = filtered_ranked_indices_scoped(&pats, "", None, Some("backblaze"));
        assert_eq!(backblaze, vec![4]);
        let mut state = UiState::default();
        assert!(!has_pattern_filters(&state));
        state.pattern_owner_filter = Some("Backblaze".to_owned());
        assert!(has_pattern_filters(&state));
    }
}
