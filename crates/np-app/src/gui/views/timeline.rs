//! Timeline: one chronological story of findings, device activity and scans.
//! Selecting an event opens a brief with lifecycle, risk trend and jump actions.

use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, TimelineLens, UiState};
#[cfg(test)]
use crate::gui::View;
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Layout, Painter, Pos2, Rect,
    Sense, Shape, Stroke, StrokeKind, Ui, UiBuilder, Vec2,
};
use np_core::model::{Device, EventItem, Finding, Snapshot};
use std::net::Ipv4Addr;

pub fn event_key(ev: &EventItem) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        ev.t.to_bits(),
        ev.kind,
        ev.finding_id.as_deref().unwrap_or(""),
        ev.device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        ev.text
    )
}

fn latest_scan_event(snap: &Snapshot) -> Option<&EventItem> {
    snap.events
        .iter()
        .rev()
        .find(|ev| ev.kind == "scan" && ev.finding_id.is_none())
}

fn is_threat_event(ev: &EventItem) -> bool {
    ev.kind != "resolved" && ev.finding_id.is_some()
}

fn matches_device(ev: &EventItem, device: Option<Ipv4Addr>) -> bool {
    device.is_none_or(|ip| ev.device_ip == Some(ip))
}

fn matches_lens(ev: &EventItem, lens: TimelineLens) -> bool {
    match lens {
        TimelineLens::All => true,
        TimelineLens::Threats => is_threat_event(ev),
        TimelineLens::Devices => {
            ev.device_ip.is_some()
                && ev.finding_id.is_none()
                && ev.kind != "resolved"
                && ev.kind != "scan"
        }
        TimelineLens::Scans => ev.kind == "scan" && ev.finding_id.is_none(),
        TimelineLens::Resolved => ev.kind == "resolved",
    }
}

fn has_timeline_filters(state: &UiState) -> bool {
    !state.timeline_search.trim().is_empty()
        || state.timeline_lens != TimelineLens::All
        || state.timeline_device.is_some()
}

fn matches_search(ev: &EventItem, snap: &Snapshot, state: &UiState, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    if ev.text.to_ascii_lowercase().contains(&q)
        || ev.kind.to_ascii_lowercase().contains(&q)
        || ev.severity.label().to_ascii_lowercase().contains(&q)
    {
        return true;
    }
    if let Some(ref fid) = ev.finding_id {
        if fid.to_ascii_lowercase().contains(&q) {
            return true;
        }
    }
    if let Some(ip) = ev.device_ip {
        if ip.to_string().contains(&q) {
            return true;
        }
        if let Some(d) = snap.devices.iter().find(|d| d.ip == ip) {
            if state.device_label(d).to_ascii_lowercase().contains(&q) {
                return true;
            }
        }
    }
    false
}

fn filtered_events_search<'a>(
    snap: &'a Snapshot,
    lens: TimelineLens,
    device: Option<Ipv4Addr>,
    state: &UiState,
    query: &str,
) -> Vec<&'a EventItem> {
    let mut events: Vec<&'a EventItem> = snap
        .events
        .iter()
        .filter(|ev| {
            matches_lens(ev, lens)
                && matches_device(ev, device)
                && matches_search(ev, snap, state, query)
        })
        .collect();
    events.sort_by(|a, b| {
        b.t.partial_cmp(&a.t)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
    });
    events
}

#[cfg(test)]
fn filtered_events(
    snap: &Snapshot,
    lens: TimelineLens,
    device: Option<Ipv4Addr>,
) -> Vec<&EventItem> {
    filtered_events_search(snap, lens, device, &UiState::default(), "")
}

fn event_color(ev: &EventItem) -> Color32 {
    if ev.kind == "resolved" {
        return theme::ok();
    }
    if ev.finding_id.is_some() {
        return theme::severity_color(ev.severity);
    }
    match ev.kind.as_str() {
        "scan" => theme::file(),
        "device" => theme::info(),
        "streaming" => theme::upload(),
        "remote" => theme::high(),
        "iot" => theme::accent(),
        _ => theme::severity_color(ev.severity),
    }
}

fn risk_delta_style(delta: f32) -> (String, Color32, bool) {
    if delta.abs() < 0.05 {
        ("steady".to_owned(), theme::faint(), false)
    } else if delta > 0.0 {
        (format!("+{delta:.1}"), theme::warn(), true)
    } else {
        (format!("-{:.1}", delta.abs()), theme::ok(), true)
    }
}

fn risk_chart_height(avail_h: f32, has_finding: bool, compact: bool) -> Option<f32> {
    if !compact && avail_h >= if has_finding { 290.0 } else { 200.0 } {
        Some(82.0)
    } else if !compact && avail_h >= if has_finding { 220.0 } else { 150.0 } {
        Some(74.0)
    } else if avail_h >= if has_finding { 185.0 } else { 125.0 } {
        Some(60.0)
    } else if avail_h >= 118.0 {
        Some(48.0)
    } else {
        None
    }
}

fn title_case(s: &str) -> String {
    let cleaned = s.replace(['_', '-'], " ");
    let mut chars = cleaned.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn draw_wrapped(
    painter: &Painter,
    pos: Pos2,
    text: &str,
    font: FontId,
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

fn duration_label(seconds: f64) -> String {
    let s = seconds.max(0.0);
    if s < 60.0 {
        format!("{:.0}s", s)
    } else if s < 3600.0 {
        format!("{:.0}m {:.0}s", (s / 60.0).floor(), s % 60.0)
    } else {
        format!("{:.1}h", s / 3600.0)
    }
}

fn device_label(state: &UiState, device: Option<&Device>, ev: &EventItem) -> String {
    if let Some(d) = device {
        let name = state.device_label(d);
        if name == d.ip.to_string() {
            name
        } else {
            format!("{name} · {}", d.ip)
        }
    } else if let Some(ip) = ev.device_ip {
        ip.to_string()
    } else {
        "Network-wide".to_owned()
    }
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }

    // ---- Search + Lens band ----
    let single_row = area.width() >= 960.0;
    let search_w = if single_row {
        (area.width() * 0.22).clamp(180.0, 250.0)
    } else {
        (area.width() * 0.44).clamp(170.0, 260.0)
    };
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, 27.0));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.timeline_search,
        "event, device, IP, finding…",
        &mut state.focus_timeline_search,
    );
    let mut next_x = search_rect.right() + 8.0;
    if has_timeline_filters(state) {
        let clr = Rect::from_min_size(Pos2::new(next_x, area.top() + 2.0), Vec2::new(82.0, 23.0));
        if clr.right() <= area.right() {
            if w::clear_filters_button(ui, &painter, clr, "timeline_clear_filters") {
                state.timeline_search.clear();
                state.timeline_lens = TimelineLens::All;
                state.timeline_device = None;
                state.selected_event = None;
            }
            next_x = clr.right() + 10.0;
        }
    }
    let lens_h = 28.0_f32;
    let lens_rect = if single_row {
        Rect::from_min_size(
            Pos2::new(next_x, area.top()),
            Vec2::new((area.right() - next_x).max(120.0), lens_h),
        )
    } else {
        Rect::from_min_size(
            Pos2::new(area.left(), search_rect.bottom() + 6.0),
            Vec2::new(area.width(), lens_h),
        )
    };
    let device_filter = state.timeline_device;
    let query_snapshot = state.timeline_search.clone();
    let counts = |lens: TimelineLens| -> usize {
        snap.events
            .iter()
            .filter(|ev| {
                matches_lens(ev, lens)
                    && matches_device(ev, device_filter)
                    && matches_search(ev, snap, state, &query_snapshot)
            })
            .count()
    };
    let mut chosen_lens: Option<TimelineLens> = None;
    let defs = [
        (
            TimelineLens::All,
            format!("All {}", counts(TimelineLens::All)),
            theme::accent(),
        ),
        (
            TimelineLens::Threats,
            format!("Threats {}", counts(TimelineLens::Threats)),
            theme::high(),
        ),
        (
            TimelineLens::Devices,
            format!("Devices {}", counts(TimelineLens::Devices)),
            theme::info(),
        ),
        (
            TimelineLens::Scans,
            format!("Scans {}", counts(TimelineLens::Scans)),
            theme::file(),
        ),
        (
            TimelineLens::Resolved,
            format!("Resolved {}", counts(TimelineLens::Resolved)),
            theme::ok(),
        ),
    ];
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(lens_rect)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (lens, label, col) in defs {
                let resp = w::chip_widget(
                    ui,
                    &label,
                    col,
                    state.timeline_lens == lens,
                    false,
                    None,
                );
                if resp.clicked() {
                    chosen_lens = Some(lens);
                }
            }
        },
    );
    if let Some(lens) = chosen_lens {
        state.timeline_lens = lens;
    }

    let summary = format!(
        "{} active findings · {} resolved",
        snap.findings.len(),
        snap.resolved_findings.len()
    );
    let summary_font = theme::sans(11.0);
    let sw = w::measure(&painter, &summary, &summary_font);
    if single_row {
        if lens_rect.right() - sw - 12.0 > lens_rect.left() + 400.0 {
            painter.text(
                Pos2::new(lens_rect.right() - 4.0, lens_rect.center().y),
                Align2::RIGHT_CENTER,
                summary,
                summary_font,
                theme::faint(),
            );
        }
    } else if area.right() - sw > next_x + 8.0 {
        painter.text(
            Pos2::new(area.right() - 4.0, search_rect.center().y),
            Align2::RIGHT_CENTER,
            summary,
            summary_font,
            theme::faint(),
        );
    }

    // ---- Device filter bar (present after "Timeline" from a device) ----
    let mut clear_device_filter = false;
    let mut cursor_y = lens_rect.bottom() + 8.0;
    if let Some(ip) = device_filter {
        let frect = Rect::from_min_size(Pos2::new(area.left(), cursor_y), Vec2::new(area.width(), 24.0));
        let resp = ui.interact(
            frect,
            ui.scope_id().with("tl-device-filter"),
            Sense::click(),
        );
        let hov = resp.hovered();
        painter.rect_filled(frect, CornerRadius::same(2), theme::panel());
        painter.rect_filled(
            frect,
            CornerRadius::same(2),
            theme::alpha(
                theme::accent(),
                if hov {
                    if theme::is_light() { 26 } else { 22 }
                } else if theme::is_light() {
                    16
                } else {
                    12
                },
            ),
        );
        painter.rect_stroke(
            frect,
            CornerRadius::same(2),
            Stroke::new(
                1.0,
                if hov {
                    theme::accent()
                } else {
                    theme::alpha(theme::accent(), 145)
                },
            ),
            StrokeKind::Inside,
        );
        let device = snap.devices.iter().find(|d| d.ip == ip);
        let name = device
            .map(|d| state.device_label(d))
            .unwrap_or_else(|| ip.to_string());
        let clear_label = "Show all devices";
        let clear_font = theme::sans_md(10.5);
        let cw = w::measure(&painter, clear_label, &clear_font);
        let ip_str = ip.to_string();
        let text_font = theme::sans_md(11.0);
        let ip_font = theme::data(10.5);
        let prefix = if name == ip_str {
            "Device timeline · ".to_owned()
        } else {
            format!("Device timeline · {name} · ")
        };
        let ip_w = w::measure(&painter, &ip_str, &ip_font);
        let max_prefix_w = (frect.width() - cw - ip_w - 34.0).max(40.0);
        let fitted_prefix = w::fit_text(&painter, &prefix, &text_font, max_prefix_w);
        let pw = w::measure(&painter, &fitted_prefix, &text_font);
        painter.text(
            Pos2::new(frect.left() + 10.0, frect.center().y),
            Align2::LEFT_CENTER,
            &fitted_prefix,
            text_font,
            theme::text(),
        );
        painter.text(
            Pos2::new(frect.left() + 10.0 + pw, frect.center().y),
            Align2::LEFT_CENTER,
            &ip_str,
            ip_font,
            theme::dim(),
        );
        painter.text(
            Pos2::new(frect.right() - 10.0, frect.center().y),
            Align2::RIGHT_CENTER,
            clear_label,
            clear_font,
            if hov { theme::accent() } else { theme::dim() },
        );
        if hov {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.clicked() {
            clear_device_filter = true;
        }
        cursor_y += 30.0;
    }
    if clear_device_filter {
        state.timeline_device = None;
        state.selected_event = None;
    }

    // ---- Filtered event stream ----
    let events = filtered_events_search(
        snap,
        state.timeline_lens,
        state.timeline_device,
        state,
        &state.timeline_search,
    );

    // ---- Chronological event density strip ----
    if area.height() >= 250.0 {
        let strip_h = 24.0;
        let strip_band = Rect::from_min_size(
            Pos2::new(area.left(), cursor_y),
            Vec2::new(area.width(), strip_h),
        );
        let lbl = "Event density";
        let lbl_font = theme::sans_md(10.5);
        let lbl_w = w::measure(&painter, lbl, &lbl_font);
        painter.text(
            Pos2::new(strip_band.left(), strip_band.center().y),
            Align2::LEFT_CENTER,
            lbl,
            lbl_font,
            theme::dim(),
        );
        let show_legend = area.width() >= 620.0;
        let legend_w = if show_legend { 134.0 } else { 0.0 };
        let strip_left = strip_band.left() + lbl_w + 12.0;
        let strip_right = strip_band.right() - legend_w;
        if strip_right - strip_left >= 120.0 {
            let strip_rect = Rect::from_min_max(
                Pos2::new(strip_left, strip_band.top()),
                Pos2::new(strip_right, strip_band.bottom()),
            );
            if events.is_empty() {
                painter.rect_filled(strip_rect, CornerRadius::same(2), theme::deep());
                painter.rect_stroke(
                    strip_rect,
                    CornerRadius::same(2),
                    Stroke::new(1.0, theme::alpha(theme::border(), 140)),
                    StrokeKind::Inside,
                );
                painter.text(
                    strip_rect.center(),
                    Align2::CENTER_CENTER,
                    "No events in current filter",
                    theme::sans(10.0),
                    theme::faint(),
                );
            } else {
                let owned_events: Vec<EventItem> = events.iter().map(|e| (*e).clone()).collect();
                charts::timeline_density_strip(&painter, strip_rect, &owned_events, snap.now);
            }
        }
        if show_legend {
            let cy = strip_band.center().y;
            let leg_font = theme::sans(10.0);
            let act_lbl = "Activity";
            let thr_lbl = "Threats";
            let act_w = w::measure(&painter, act_lbl, &leg_font);
            let thr_w = w::measure(&painter, thr_lbl, &leg_font);
            let act_x = strip_band.right() - act_w;
            painter.text(
                Pos2::new(act_x, cy),
                Align2::LEFT_CENTER,
                act_lbl,
                leg_font.clone(),
                theme::dim(),
            );
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(act_x - 10.0, cy - 3.0), Vec2::new(6.0, 6.0)),
                CornerRadius::same(1),
                theme::alpha(theme::info(), 190),
            );
            let thr_x = act_x - 20.0 - thr_w;
            painter.text(
                Pos2::new(thr_x, cy),
                Align2::LEFT_CENTER,
                thr_lbl,
                leg_font,
                theme::dim(),
            );
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(thr_x - 10.0, cy - 3.0), Vec2::new(6.0, 6.0)),
                CornerRadius::same(1),
                theme::critical(),
            );
        }
        cursor_y += strip_h + 10.0;
    }

    // ---- Columns ----
    let top = cursor_y;
    let body_h = (area.bottom() - top).max(120.0);
    let compact = area.width() < 760.0;
    let gap = if compact { 14.0 } else { 24.0 };
    let left_w = if compact {
        ((area.width() - gap) * 0.52).clamp(230.0, 340.0)
    } else {
        ((area.width() - gap) * 0.56).clamp(330.0, 680.0)
    };
    let list_rect = Rect::from_min_size(Pos2::new(area.left(), top), Vec2::new(left_w, body_h));
    let detail_rect = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, top),
        Vec2::new(area.width() - left_w - gap, body_h),
    );

    let header_meta = if state.timeline_device.is_some() {
        format!("{} for device · {} total", events.len(), snap.events.len())
    } else {
        format!("{} shown · {} total", events.len(), snap.events.len())
    };
    let l_content = w::panel_with_header(
        &painter,
        list_rect,
        "Activity timeline",
        Some(&header_meta),
        theme::accent(),
    );
    if l_content.width() < 120.0 || l_content.height() < 60.0 {
        return;
    }

    let selected_key = state
        .selected_event
        .clone()
        .filter(|k| events.iter().any(|ev| event_key(ev) == *k))
        .or_else(|| events.first().map(|ev| event_key(ev)));
    let mut pick_event: Option<String> = None;
    if events.is_empty() {
        let c = l_content.center();
        let (empty_title, empty_hint) = if device_filter.is_some() {
            (
                "No events for this device",
                "Clear the device filter above to see network-wide activity.",
            )
        } else {
            (
                "No events in this lens",
                "Choose All or start a scan to generate activity.",
            )
        };
        painter.text(
            Pos2::new(c.x, c.y - 4.0),
            Align2::CENTER_CENTER,
            empty_title,
            theme::sans_sb(13.0),
            theme::text(),
        );
        painter.text(
            Pos2::new(c.x, c.y + 16.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                &painter,
                empty_hint,
                &theme::sans(11.5),
                l_content.width() - 20.0,
            ),
            theme::sans(11.5),
            theme::faint(),
        );
    } else {
        let list_painter = painter.with_clip_rect(l_content);
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(l_content)
                .layout(Layout::top_down(Align::LEFT)),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("timeline-events-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for ev in &events {
                            let key = event_key(ev);
                            let row_h = 60.0;
                            let (row, resp) = ui.allocate_exact_size(
                                Vec2::new(l_content.width().max(140.0), row_h),
                                Sense::click(),
                            );
                            let selected = selected_key.as_deref() == Some(key.as_str());
                            let hovered = resp.hovered();
                            let col = event_color(ev);
                            if selected {
                                list_painter.rect_filled(
                                    row,
                                    CornerRadius::ZERO,
                                    theme::alpha(col, if theme::is_light() { 24 } else { 18 }),
                                );
                                list_painter.rect_stroke(
                                    row,
                                    CornerRadius::ZERO,
                                    Stroke::new(1.0, theme::alpha(col, 150)),
                                    StrokeKind::Inside,
                                );
                            } else if hovered {
                                list_painter.rect_filled(
                                    row,
                                    CornerRadius::ZERO,
                                    theme::alpha(theme::raised(), 150),
                                );
                            }

                            // Time gutter (fixed-width data font).
                            let time_x = row.left() + 8.0;
                            list_painter.text(
                                Pos2::new(time_x, row.top() + 20.0),
                                Align2::LEFT_CENTER,
                                w::utc_hms(ev.t),
                                if selected {
                                    theme::data_md(10.5)
                                } else {
                                    theme::data(10.5)
                                },
                                if selected { theme::text() } else { theme::dim() },
                            );
                            list_painter.text(
                                Pos2::new(time_x, row.top() + 38.0),
                                Align2::LEFT_CENTER,
                                w::age_from(ev.t, snap.now),
                                theme::data(10.0),
                                theme::faint(),
                            );

                            // Hairline rail + flat geometric tick / threat diamond.
                            let rail_x = row.left() + 92.0;
                            list_painter.line_segment(
                                [
                                    Pos2::new(rail_x, row.top()),
                                    Pos2::new(rail_x, row.bottom()),
                                ],
                                Stroke::new(1.0, theme::alpha(theme::border(), 150)),
                            );
                            let cy = row.top() + 28.0;
                            if is_threat_event(ev) {
                                let r = 2.8_f32;
                                list_painter.add(Shape::convex_polygon(
                                    vec![
                                        Pos2::new(rail_x, cy - r),
                                        Pos2::new(rail_x + r, cy),
                                        Pos2::new(rail_x, cy + r),
                                        Pos2::new(rail_x - r, cy),
                                    ],
                                    col,
                                    Stroke::NONE,
                                ));
                                list_painter.rect_filled(
                                    Rect::from_min_size(
                                        Pos2::new(rail_x + r + 1.0, cy - 1.0),
                                        Vec2::new(if selected { 7.0 } else { 5.0 }, 2.0),
                                    ),
                                    CornerRadius::ZERO,
                                    col,
                                );
                            } else {
                                list_painter.rect_filled(
                                    Rect::from_min_size(
                                        Pos2::new(rail_x, cy - 1.0),
                                        Vec2::new(if selected { 9.0 } else { 6.0 }, 2.0),
                                    ),
                                    CornerRadius::ZERO,
                                    col,
                                );
                            }

                            // Event copy (proportional UI type).
                            let text_x = rail_x + 18.0;
                            let text_w = (row.right() - text_x - 10.0).max(60.0);
                            let kind_label = title_case(&ev.kind);
                            list_painter.text(
                                Pos2::new(text_x, row.top() + 14.0),
                                Align2::LEFT_CENTER,
                                kind_label.to_uppercase(),
                                theme::sans_md(9.5),
                                col,
                            );
                            if is_threat_event(ev) {
                                let sev = ev.severity.label();
                                let sev_font = theme::sans_md(9.5);
                                let sev_w = w::measure(
                                    &list_painter,
                                    &kind_label.to_uppercase(),
                                    &theme::sans_md(9.5),
                                );
                                list_painter.text(
                                    Pos2::new(text_x + sev_w + 10.0, row.top() + 14.0),
                                    Align2::LEFT_CENTER,
                                    sev,
                                    sev_font,
                                    theme::severity_color(ev.severity),
                                );
                            }
                            list_painter.text(
                                Pos2::new(text_x, row.top() + 33.0),
                                Align2::LEFT_CENTER,
                                w::fit_text(&list_painter, &ev.text, &theme::sans_sb(12.0), text_w),
                                theme::sans_sb(12.0),
                                if selected { theme::text() } else { theme::dim() },
                            );
                            let dev = ev
                                .device_ip
                                .and_then(|ip| snap.devices.iter().find(|d| d.ip == ip));
                            let meta = if ev.kind == "resolved" {
                                let by = dev
                                    .map(|d| state.device_label(d))
                                    .or_else(|| ev.device_ip.map(|ip| ip.to_string()));
                                match by {
                                    Some(name) => format!("{name} · cleared"),
                                    None => "Cleared".to_owned(),
                                }
                            } else if ev.kind == "scan" && ev.finding_id.is_none() {
                                if latest_scan_event(snap).map(event_key) == Some(key.clone()) {
                                    let hc = snap.scan.hosts_found;
                                    let sc = snap.scan.subnets.len();
                                    format!(
                                        "{hc} {} · {sc} {}",
                                        if hc == 1 { "host" } else { "hosts" },
                                        if sc == 1 { "subnet" } else { "subnets" },
                                    )
                                } else {
                                    "Earlier scan".to_owned()
                                }
                            } else {
                                device_label(state, dev, ev)
                            };
                            list_painter.text(
                                Pos2::new(text_x, row.top() + 49.0),
                                Align2::LEFT_CENTER,
                                w::fit_text(&list_painter, &meta, &theme::sans(10.5), text_w),
                                theme::sans(10.5),
                                theme::faint(),
                            );
                            if !selected {
                                list_painter.line_segment(
                                    [
                                        Pos2::new(row.left(), row.bottom()),
                                        Pos2::new(row.right(), row.bottom()),
                                    ],
                                    Stroke::new(1.0, theme::alpha(theme::border(), 140)),
                                );
                            }
                            if resp.clicked() {
                                pick_event = Some(key);
                            }
                            if hovered {
                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                            }
                            if selected {
                                resp.on_hover_text("Inspecting this event");
                            }
                        }
                    });
            },
        );
    }
    if let Some(key) = pick_event {
        state.selected_event = Some(key);
    }

    // ---- Brief ----
    let selected = state
        .selected_event
        .clone()
        .and_then(|key| events.iter().find(|ev| event_key(ev) == key).copied())
        .or_else(|| events.first().copied());

    let Some(ev) = selected else {
        let content = w::panel_with_header(
            &painter,
            detail_rect,
            "Incident brief",
            Some("no selection"),
            theme::faint(),
        );
        if content.width() < 120.0 || content.height() < 80.0 {
            return;
        }
        let c = content.center();
        painter.text(
            Pos2::new(c.x, c.y - 12.0),
            Align2::CENTER_CENTER,
            "Nothing to inspect",
            theme::sans_sb(13.0),
            theme::text(),
        );
        painter.text(
            Pos2::new(c.x, c.y + 10.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                &painter,
                "Activity appears here as traffic is analysed.",
                &theme::sans(11.5),
                content.width() - 20.0,
            ),
            theme::sans(11.5),
            theme::faint(),
        );
        return;
    };

    let linked_active: Option<&Finding> = ev
        .finding_id
        .as_deref()
        .and_then(|id| snap.findings.iter().find(|f| f.id == id));
    let linked_resolved: Option<&Finding> = ev
        .finding_id
        .as_deref()
        .and_then(|id| snap.resolved_findings.iter().find(|f| f.id == id));
    let finding = linked_active.or(linked_resolved);
    let finding_active = linked_active.is_some();
    let linked_device: Option<&Device> = ev
        .device_ip
        .or_else(|| finding.and_then(|f| f.device_ip))
        .and_then(|ip| snap.devices.iter().find(|d| d.ip == ip));

    let col = event_color(ev);
    let panel_meta = if ev.kind == "resolved" {
        "cleared"
    } else if finding_active {
        "active finding"
    } else if ev.kind == "scan" && ev.finding_id.is_none() {
        "scan"
    } else {
        "activity"
    };
    let d_content = w::panel_with_header(
        &painter,
        detail_rect,
        "Incident brief",
        Some(panel_meta),
        col,
    );
    if d_content.width() < 140.0 || d_content.height() < 120.0 {
        return;
    }
    let left = d_content.left();
    let right = d_content.right();
    let width = d_content.width();
    let actions_y = d_content.bottom() - 34.0;
    let text_bottom = actions_y - 10.0;
    let key = event_key(ev);
    let mut y = d_content.top() + 2.0;

    // Kicker line: kind / status on left, full time on right.
    let kicker = if ev.kind == "resolved" {
        "RESOLVED".to_owned()
    } else if is_threat_event(ev) {
        format!(
            "{} · {}",
            ev.severity.label(),
            title_case(&ev.kind).to_uppercase()
        )
    } else {
        title_case(&ev.kind).to_uppercase()
    };
    painter.text(
        Pos2::new(left, y + 4.0),
        Align2::LEFT_CENTER,
        &kicker,
        theme::sans_md(10.5),
        col,
    );
    let time_txt = format!("{} UTC", w::utc_hms(ev.t));
    let time_font = theme::data(10.5);
    let time_w = w::measure(&painter, &time_txt, &time_font);
    if left + 120.0 + time_w < right {
        painter.text(
            Pos2::new(right, y + 4.0),
            Align2::RIGHT_CENTER,
            time_txt,
            time_font,
            theme::faint(),
        );
    }
    y += 22.0;

    // Headline.
    let headline = if ev.text.is_empty() {
        title_case(&ev.kind)
    } else {
        ev.text.clone()
    };
    let title_galley = w::layout_wrapped(
        &painter,
        &headline,
        theme::display(if compact { 17.5 } else { 20.0 }),
        theme::text(),
        width,
    );
    let title_h = title_galley.size().y;
    painter.galley(Pos2::new(left, y), title_galley, theme::text());
    y += title_h + 8.0;

    // Entity + lifecycle line.
    let dev_txt = device_label(state, linked_device, ev);
    let mut meta = dev_txt;
    if let Some(f) = finding {
        let state_txt = if let Some(resolved_at) = f.resolved_at {
            format!(
                "Resolved after {} · {} {}",
                duration_label(f.duration(resolved_at)),
                f.hits,
                if f.hits == 1 { "hit" } else { "hits" }
            )
        } else {
            format!(
                "Active {} · {} {}",
                duration_label(f.duration(snap.now)),
                f.hits,
                if f.hits == 1 { "hit" } else { "hits" }
            )
        };
        meta.push_str(" · ");
        meta.push_str(&state_txt);
    } else {
        meta.push_str(" · ");
        meta.push_str(&w::age_from(ev.t, snap.now));
    }
    painter.text(
        Pos2::new(left, y),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, &meta, &theme::sans_md(11.5), width),
        theme::sans_md(11.5),
        theme::dim(),
    );
    y += 22.0;

    // Calibrated 0–100 risk trajectory for the linked device.
    if let Some(d) = linked_device {
        if d.risk_history.len() >= 2 && y + 26.0 < text_bottom {
            let rcol = theme::risk_color(d.risk_level);
            let (delta_txt, delta_col, _) = risk_delta_style(d.risk_delta);
            let risk_txt = format!("Risk {:.0}/100", d.risk.clamp(0.0, 100.0));
            painter.text(
                Pos2::new(left, y + 8.0),
                Align2::LEFT_CENTER,
                &risk_txt,
                theme::data_md(10.5),
                rcol,
            );
            let rw = w::measure(&painter, &risk_txt, &theme::data_md(10.5));
            painter.text(
                Pos2::new(left + rw + 8.0, y + 8.0),
                Align2::LEFT_CENTER,
                delta_txt,
                theme::data(10.0),
                delta_col,
            );
            painter.text(
                Pos2::new(right, y + 8.0),
                Align2::RIGHT_CENTER,
                "5m risk trend",
                theme::sans(9.5),
                theme::faint(),
            );
            y += 20.0;
            if let Some(ch) = risk_chart_height(text_bottom - y, finding.is_some(), compact) {
                let chart_rect = Rect::from_min_size(Pos2::new(left, y), Vec2::new(width, ch));
                charts::risk_trajectory_chart(
                    ui,
                    &painter,
                    chart_rect,
                    &d.risk_history,
                    rcol,
                    "tl-risk-chart",
                );
                y += ch + 8.0;
            }
        }
    }

    painter.line_segment(
        [Pos2::new(left, y), Pos2::new(right, y)],
        Stroke::new(1.0, theme::border()),
    );
    y += 14.0;

    // Body: finding brief, scan summary or activity context.
    if let Some(f) = finding {
        let sev_col = theme::severity_color(f.severity);
        let add_section =
            |y: &mut f32, label: &str, body: &str, color: Color32, label_col: Color32| {
                if *y + 36.0 > text_bottom {
                    return;
                }
                w::caption(&painter, Pos2::new(left, *y), label, label_col);
                *y += 18.0;
                let max_h = (text_bottom - *y).max(0.0);
                if max_h < 14.0 {
                    return;
                }
                let galley = w::layout_wrapped(&painter, body, theme::sans(12.0), color, width);
                if galley.size().y > max_h && max_h < 34.0 {
                    return;
                }
                let h = galley.size().y;
                painter.galley(Pos2::new(left, *y), galley, color);
                *y += h + 14.0;
            };
        add_section(
            &mut y,
            "What we observed",
            &f.detail,
            theme::text(),
            theme::faint(),
        );
        if y + 30.0 < text_bottom {
            add_section(
                &mut y,
                "Why it matters",
                &f.meaning,
                theme::dim(),
                theme::faint(),
            );
        }
        if y + 52.0 < text_bottom {
            w::caption(&painter, Pos2::new(left, y), "What to do", sev_col);
            y += 18.0;
            let galley = w::layout_wrapped(
                &painter,
                &f.advice,
                theme::sans(12.0),
                theme::text(),
                (width - 24.0).max(60.0),
            );
            let gh = galley.size().y;
            if y + gh + 14.0 <= text_bottom {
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
            }
        }
    } else if ev.kind == "scan" {
        let is_latest = latest_scan_event(snap).map(event_key) == Some(key.clone());
        if is_latest {
            let hosts = snap.scan.hosts_found;
            let dur = snap.scan.duration_ms as f64 / 1000.0;
            let subnets = snap.scan.subnets.join(", ");
            let stats = format!(
                "{hosts} hosts answered across {dur:.1}s on {}.",
                if subnets.is_empty() {
                    "local subnets".to_owned()
                } else {
                    subnets
                }
            );
            y += draw_wrapped(
                &painter,
                Pos2::new(left, y),
                &stats,
                theme::sans(12.0),
                theme::text(),
                width,
            ) + 14.0;
            for note in snap.scan.notes.iter().take(4) {
                if y + 20.0 > text_bottom {
                    break;
                }
                painter.text(
                    Pos2::new(left + 4.0, y + 2.0),
                    Align2::LEFT_TOP,
                    "·",
                    theme::sans(11.5),
                    theme::dim(),
                );
                painter.text(
                    Pos2::new(left + 16.0, y),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, note, &theme::sans(11.5), width - 16.0),
                    theme::sans(11.5),
                    theme::dim(),
                );
                y += 22.0;
            }
        } else {
            let text = format!(
                "{} — this is an earlier scan; the Network view shows the most recent results.",
                ev.text
            );
            draw_wrapped(
                &painter,
                Pos2::new(left, y),
                &text,
                theme::sans(12.0),
                theme::dim(),
                width,
            );
        }
    } else if let Some(d) = linked_device {
        let summary = if d.is_gateway {
            "Gateway for this network. It routes traffic between the LAN and the internet."
                .to_owned()
        } else if d.is_local {
            "This computer — the capture source for the current session.".to_owned()
        } else {
            format!(
                "{} · {:.0}% fingerprint confidence",
                title_case(&d.device_type),
                d.type_confidence * 100.0
            )
        };
        y += draw_wrapped(
            &painter,
            Pos2::new(left, y),
            &summary,
            theme::sans(12.0),
            theme::text(),
            width,
        ) + 14.0;
        let mut facts: Vec<String> = Vec::new();
        if let Some(v) = &d.vendor {
            facts.push(format!("Vendor · {v}"));
        }
        if let Some(m) = &d.mac {
            facts.push(format!("MAC · {m}"));
        }
        facts.push(if d.open_ports.is_empty() {
            "Open ports · none".to_owned()
        } else {
            format!(
                "Open ports · {}",
                d.open_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        });
        facts.push(format!(
            "Session traffic · {} down · {} up",
            w::human_bytes(d.bytes_down),
            w::human_bytes(d.bytes_up)
        ));
        facts.push(format!(
            "{} active flow{} · {} peer{}",
            d.active_flows,
            if d.active_flows == 1 { "" } else { "s" },
            d.unique_peers,
            if d.unique_peers == 1 { "" } else { "s" }
        ));
        for fact in facts {
            if y + 20.0 > text_bottom {
                break;
            }
            painter.text(
                Pos2::new(left + 4.0, y + 2.0),
                Align2::LEFT_TOP,
                "·",
                theme::sans(11.5),
                theme::dim(),
            );
            painter.text(
                Pos2::new(left + 16.0, y),
                Align2::LEFT_TOP,
                w::fit_text(&painter, &fact, &theme::sans(11.5), width - 16.0),
                theme::sans(11.5),
                theme::dim(),
            );
            y += 22.0;
        }
        if let Some(top) = &d.top_finding {
            if y + 42.0 < text_bottom {
                y += 6.0;
                painter.line_segment(
                    [Pos2::new(left, y), Pos2::new(right, y)],
                    Stroke::new(1.0, theme::alpha(theme::border(), 160)),
                );
                y += 12.0;
                w::caption(&painter, Pos2::new(left, y), "Active concern", theme::faint());
                y += 18.0;
                draw_wrapped(
                    &painter,
                    Pos2::new(left, y),
                    top,
                    theme::sans_sb(12.0),
                    theme::severity_color(
                        snap.findings
                            .iter()
                            .filter(|f| f.device_ip == Some(d.ip))
                            .max_by_key(|f| f.severity.rank())
                            .map(|f| f.severity)
                            .unwrap_or(np_core::model::Severity::Info),
                    ),
                    width,
                );
            }
        }
    } else {
        let context = if ev.device_ip.is_none() {
            "This event is network-wide. Run a scan or open Devices to see who is on the LAN."
        } else {
            "The device is no longer in the current snapshot. The event remains in the timeline for context."
        };
        let _ = draw_wrapped(
            &painter,
            Pos2::new(left, y),
            context,
            theme::sans(12.0),
            theme::dim(),
            width,
        );
    }

    // ---- Action row pinned to the bottom ----
    let mut used_actions = 0usize;
    if let Some(d) = linked_device {
        let btn_w = 112.0;
        let x = left + used_actions as f32 * (btn_w + 10.0);
        let btn = Rect::from_min_size(Pos2::new(x, actions_y), Vec2::new(btn_w, 28.0));
        let resp = ui.interact(
            btn,
            ui.scope_id().with(("tl-open-device", key.as_str())),
            Sense::click(),
        );
        let hovered = resp.hovered();
        painter.rect_filled(
            btn,
            CornerRadius::same(2),
            if hovered { theme::accent_hover() } else { theme::accent() },
        );
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(1.0, if hovered { theme::accent_hover() } else { theme::accent() }),
            StrokeKind::Inside,
        );
        let label = "Open device";
        let font = theme::sans_md(11.5);
        let lw = w::measure(&painter, label, &font);
        painter.text(
            Pos2::new(btn.center().x - lw / 2.0, btn.center().y),
            Align2::LEFT_CENTER,
            label,
            font,
            theme::on_accent(),
        );
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.clicked() {
            state.inspect(d.ip);
            return;
        }
        used_actions += 1;
    }
    if let Some(f) = linked_active {
        let btn_w = 112.0;
        let x = left + used_actions as f32 * (btn_w + 10.0);
        if x + btn_w <= right {
            let btn = Rect::from_min_size(Pos2::new(x, actions_y), Vec2::new(btn_w, 28.0));
            let resp = ui.interact(
                btn,
                ui.scope_id().with(("tl-open-finding", key.as_str())),
                Sense::click(),
            );
            let hovered = resp.hovered();
            painter.rect_filled(
                btn,
                CornerRadius::same(2),
                if hovered { theme::raised() } else { theme::panel2() },
            );
            painter.rect_stroke(
                btn,
                CornerRadius::same(2),
                Stroke::new(1.0, theme::alpha(theme::high(), 180)),
                StrokeKind::Inside,
            );
            let label = "Open finding";
            let font = theme::sans_md(11.5);
            let lw = w::measure(&painter, label, &font);
            painter.text(
                Pos2::new(btn.center().x - lw / 2.0, btn.center().y),
                Align2::LEFT_CENTER,
                label,
                font,
                if hovered { theme::text() } else { theme::high() },
            );
            if hovered {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if resp.clicked() {
                state.open_finding(f.id.clone(), state.finding_muted(&f.id));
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
    fn demo_timeline_lenses_are_disjoint_and_complete() {
        let snap = PreviewBackend::new().snapshot();
        let count = |lens| {
            snap.events
                .iter()
                .filter(|ev| matches_lens(ev, lens))
                .count()
        };
        let all = count(TimelineLens::All);
        let threats = count(TimelineLens::Threats);
        let devices = count(TimelineLens::Devices);
        let scans = count(TimelineLens::Scans);
        let resolved = count(TimelineLens::Resolved);
        assert_eq!(all, snap.events.len());
        assert_eq!((threats, devices, scans, resolved), (5, 4, 1, 1));
        assert_eq!(threats + devices + scans + resolved, all);
        assert!(snap
            .events
            .iter()
            .filter(|ev| matches_lens(ev, TimelineLens::Resolved))
            .all(|ev| !is_threat_event(ev)));
    }

    #[test]
    fn demo_timeline_event_keys_are_unique() {
        let snap = PreviewBackend::new().snapshot();
        let mut keys: Vec<_> = snap.events.iter().map(event_key).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), snap.events.len());
    }

    #[test]
    fn timeline_view_wiring_roundtrips() {
        assert_eq!(View::from_name("timeline"), Some(View::Timeline));
        assert_eq!(View::from_name("5"), Some(View::Timeline));
        assert_eq!(View::from_index(5), View::Timeline);
        assert_eq!(View::Timeline.index(), 5);
        assert_eq!(View::Timeline.name(), "Timeline");
    }
    #[test]
    fn device_filter_keeps_only_that_devices_events() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let target = snap
            .devices
            .iter()
            .find(|d| snap.events.iter().any(|ev| ev.device_ip == Some(d.ip)))
            .map(|d| d.ip)
            .expect("demo has at least one device event");
        assert!(snap.events.iter().any(|ev| matches_device(ev, Some(target))));
        assert!(matches_device(&snap.events[0], None));
        for ev in &snap.events {
            let kept = matches_device(ev, Some(target));
            assert_eq!(kept, ev.device_ip == Some(target));
        }
        let filtered = snap
            .events
            .iter()
            .filter(|ev| matches_lens(ev, TimelineLens::All) && matches_device(ev, Some(target)))
            .count();
        assert!(filtered >= 1);
        assert!(filtered < snap.events.len());
    }

    #[test]
    fn filtered_events_orders_newest_first_and_chart_height_adapts() {
        let snap = PreviewBackend::new().snapshot();
        let ordered = filtered_events(&snap, TimelineLens::All, None);
        assert_eq!(ordered.len(), snap.events.len());
        for pair in ordered.windows(2) {
            assert!(pair[0].t >= pair[1].t);
        }
        assert!(risk_chart_height(260.0, true, false).is_some());
        assert!(risk_chart_height(80.0, true, true).is_none());
        let (txt, _, _) = risk_delta_style(2.5);
        assert_eq!(txt, "+2.5");
        let (steady, _, _) = risk_delta_style(0.0);
        assert_eq!(steady, "steady");
    }

    #[test]
    fn timeline_search_filters_by_text_and_tracks_active_state() {
        let snap = PreviewBackend::new().snapshot();
        let mut state = UiState::default();
        assert!(!has_timeline_filters(&state));
        let sample_word = snap.events[0]
            .text
            .split_whitespace()
            .find(|w| w.len() >= 4)
            .unwrap_or("scan")
            .to_owned();
        state.timeline_search = sample_word.clone();
        assert!(has_timeline_filters(&state));
        let matched = filtered_events_search(&snap, TimelineLens::All, None, &state, &state.timeline_search);
        assert!(!matched.is_empty());
        assert!(matched.len() <= snap.events.len());
        let none = filtered_events_search(&snap, TimelineLens::All, None, &state, "zzz-no-such-event-token");
        assert!(none.is_empty());
    }
}
