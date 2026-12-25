use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, TrafficScope, TrafficSort, UiState};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, Vec2,
};
use np_core::model::{FlowView, Snapshot};

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let ctx = ui.ctx().clone();
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 320.0 || area.height() < 160.0 {
        return;
    }

    // ---- Filter band: search + protocol / TLS / problems filters ----
    let search_w = (area.width() * 0.28).clamp(180.0, 310.0);
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, 27.0));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.traffic_search,
        "ip, host, :port, proto, tls, owner…",
        &mut state.focus_traffic_search,
    );
    let proto_bar = Rect::from_min_size(
        Pos2::new(search_rect.right() + 10.0, area.top() + 2.0),
        Vec2::new((area.right() - search_rect.right() - 10.0).max(0.0), 24.0),
    );
    if proto_bar.width() >= 180.0 {
        let mut px = proto_bar.left();
        for (lbl, val) in [("All L4", None), ("TCP", Some("TCP")), ("UDP", Some("UDP")), ("ICMP", Some("ICMP"))] {
            let bw = w::measure(&painter, lbl, &theme::sans_md(10.5)) + 14.0;
            if px + bw > proto_bar.right() { break; }
            let active = state.traffic_proto.as_deref().map(|p| p.eq_ignore_ascii_case(val.unwrap_or(""))).unwrap_or(val.is_none());
            let br = Rect::from_min_size(Pos2::new(px, proto_bar.top()), Vec2::new(bw, 22.0));
            if w::filter_tab(ui, &painter, br, lbl, active, theme::download(), &format!("tr_proto_{lbl}")) {
                state.traffic_proto = val.map(str::to_owned);
            }
            px += bw + 4.0;
        }
        for (lbl, active, col, salt, kind) in [
            ("TLS", state.traffic_tls_only, theme::info(), "tr_tls_only", 0u8),
            ("Problems", state.traffic_problems_only, theme::warn(), "tr_prob_only", 1u8),
        ] {
            let bw = w::measure(&painter, lbl, &theme::sans_md(10.5)) + 14.0;
            if px + bw > proto_bar.right() { break; }
            let br = Rect::from_min_size(Pos2::new(px, proto_bar.top()), Vec2::new(bw, 22.0));
            if w::filter_tab(ui, &painter, br, lbl, active, col, salt) {
                if kind == 0 {
                    state.traffic_tls_only = !state.traffic_tls_only;
                } else {
                    state.traffic_problems_only = !state.traffic_problems_only;
                }
            }
            px += bw + 4.0;
        }
        let has_tr_filters = !state.traffic_search.is_empty()
            || state.traffic_class.is_some()
            || state.traffic_scope != TrafficScope::All
            || state.traffic_proto.is_some()
            || state.traffic_tls_only
            || state.traffic_problems_only;
        if has_tr_filters && px + 78.0 <= proto_bar.right() + 2.0 {
            let clr = Rect::from_min_size(Pos2::new(proto_bar.right() - 78.0, proto_bar.top()), Vec2::new(78.0, 22.0));
            if w::clear_filters_button(ui, &painter, clr, "tr_clear_filters") {
                state.traffic_search.clear();
                state.traffic_class = None;
                state.traffic_scope = TrafficScope::All;
                state.traffic_proto = None;
                state.traffic_tls_only = false;
                state.traffic_problems_only = false;
            }
        }
    }

    // ---- Filter band: class chips ----
    let classes = class_options(snap);
    let chips_rect = Rect::from_min_size(
        Pos2::new(area.left(), area.top() + 33.0),
        Vec2::new(area.width(), 150.0),
    );
    let mut chips_h = 23.0_f32;
    let mut chosen_class: Option<Option<String>> = None;
    let current = state.traffic_class.clone();
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(chips_rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(2.0, 4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if w::chip_widget(
                    ui,
                    "All classes",
                    theme::accent(),
                    current.is_none(),
                    false,
                    None,
                )
                .clicked()
                {
                    chosen_class = Some(None);
                }
                for (label, _bytes, col) in &classes {
                    let sel = current.as_deref() == Some(label.as_str());
                    if w::chip_widget(ui, label, *col, sel, false, None).clicked() {
                        chosen_class = Some(Some(label.clone()));
                    }
                }
            });
            chips_h = ui.min_rect().height().max(23.0);
        },
    );
    if let Some(c) = chosen_class {
        state.traffic_class = c;
    }

    // ---- Filter band: scope chips ----
    let scope_top = area.top() + 33.0 + chips_h + 4.0;
    let scope_rect = Rect::from_min_size(
        Pos2::new(area.left(), scope_top),
        Vec2::new(area.width(), 27.0),
    );
    let query = state.traffic_search.trim().to_ascii_lowercase();
    let want_class = state.traffic_class.as_deref();
    // Counts for each scope under the current search/class/protocol/TLS/problems filters.
    let base_filtered: Vec<&FlowView> = snap
        .flows
        .iter()
        .filter(|f| flow_matches_filters(f, want_class, state.traffic_proto.as_deref(), state.traffic_tls_only, state.traffic_problems_only, &query))
        .collect();
    let scope_counts = |scope: TrafficScope| -> usize {
        base_filtered
            .iter()
            .filter(|f| scope.matches(f, snap.now))
            .count()
    };
    let mut chosen_scope: Option<TrafficScope> = None;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(scope_rect)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let defs: [(TrafficScope, Color32, bool); 5] = [
                (TrafficScope::All, theme::accent(), false),
                (TrafficScope::Active, theme::ok(), false),
                (TrafficScope::Outbound, theme::upload(), false),
                (TrafficScope::Inbound, theme::download(), false),
                (TrafficScope::Lan, theme::file(), false),
            ];
            for (scope, col, dot) in defs {
                let label = format!("{} {}", scope.label(), scope_counts(scope));
                let resp = w::chip_widget(ui, &label, col, state.traffic_scope == scope, dot, None);
                if resp.clicked() {
                    chosen_scope = Some(scope);
                }
            }
        },
    );
    if let Some(s) = chosen_scope {
        state.traffic_scope = s;
    }

    // ---- Visible flows + sorting ----
    let mut filtered: Vec<&FlowView> = base_filtered
        .into_iter()
        .filter(|f| state.traffic_scope.matches(f, snap.now))
        .collect();
    sort_flows(&mut filtered, snap, state);

    let shown_bytes: u64 = filtered.iter().map(|f| f.bytes).sum();
    let shown_pkts: u64 = filtered.iter().map(|f| f.packets).sum();
    let header_right = format!(
        "{} of {} flows · {} · {} pkts",
        filtered.len(),
        snap.flows.len(),
        w::human_bytes(shown_bytes),
        w::compact_count(shown_pkts)
    );
    let band_h = 33.0 + chips_h + 4.0 + 27.0 + 10.0;
    let mut body_rect = Rect::from_min_max(Pos2::new(area.left(), area.top() + band_h), area.max);
    if body_rect.height() < 80.0 {
        return;
    }

    // ---- Compact analytics strip (class mix + inbound/outbound split) ----
    if body_rect.height() > 220.0 && body_rect.width() >= 360.0 {
        let strip_h = 42.0;
        let strip_rect = Rect::from_min_size(body_rect.min, Vec2::new(body_rect.width(), strip_h));
        w::panel_bg(&painter, strip_rect, theme::panel(), theme::border());
        let inner = strip_rect.shrink2(Vec2::new(12.0, 9.0));
        let strip_gap = (inner.width() * 0.02).clamp(12.0, 20.0);
        let right_w = ((inner.width() - strip_gap) * 0.36)
            .max(168.0)
            .min((inner.width() - strip_gap) * 0.48);
        let left_w = (inner.width() - strip_gap - right_w).max(110.0);
        let mix_rect = Rect::from_min_size(inner.min, Vec2::new(left_w, inner.height()));
        let div_x = mix_rect.right() + strip_gap * 0.5;
        painter.line_segment(
            [Pos2::new(div_x, strip_rect.top() + 7.0), Pos2::new(div_x, strip_rect.bottom() - 7.0)],
            Stroke::new(1.0, theme::alpha(theme::border(), 140)),
        );
        let split_rect = Rect::from_min_size(
            Pos2::new(mix_rect.right() + strip_gap, inner.top()),
            Vec2::new((inner.right() - (mix_rect.right() + strip_gap)).max(80.0), inner.height()),
        );
        let unfiltered = query.is_empty()
            && want_class.is_none()
            && state.traffic_scope == TrafficScope::All;
        if let Some(clicked_class) = charts::class_mix_strip(ui, &painter, mix_rect, &snap.class_totals) {
            if state.traffic_class.as_deref() == Some(clicked_class.as_str()) {
                state.traffic_class = None;
            } else {
                state.traffic_class = Some(clicked_class);
            }
        }
        let (bytes_down, bytes_up) = direction_byte_split(&filtered, snap, unfiltered);
        charts::direction_split_bar(&painter, split_rect, bytes_down, bytes_up);
        body_rect.min.y += strip_h + 10.0;
    }

    // ---- Master / inspector split ----
    let selected_flow = state
        .selected_flow
        .and_then(|id| snap.flows.iter().find(|f| f.id == id));
    let gap = 18.0;
    let inspector_w = if area.width() >= 900.0 {
        360.0
    } else {
        (area.width() * 0.38).clamp(280.0, 340.0)
    };
    let list_w = if selected_flow.is_some() {
        (body_rect.width() - inspector_w - gap).max(300.0)
    } else {
        body_rect.width()
    };
    let table_rect = Rect::from_min_size(body_rect.min, Vec2::new(list_w, body_rect.height()));
    draw_table(
        ui,
        &painter,
        table_rect,
        snap,
        state,
        &filtered,
        &header_right,
    );
    if let Some(f) = selected_flow {
        let insp_rect = Rect::from_min_size(
            Pos2::new(table_rect.right() + gap, body_rect.top()),
            Vec2::new(
                body_rect.right() - (table_rect.right() + gap),
                body_rect.height(),
            ),
        );
        draw_inspector(ui, &ctx, &painter, insp_rect, snap, state, f);
    }
}

/// Inbound (download) vs outbound (upload) byte split for the analytics strip.
/// Uses session totals across devices when unfiltered (falling back to visible
/// flows when device totals are zero), and visible flows when filtered.
fn direction_byte_split(filtered: &[&FlowView], snap: &Snapshot, unfiltered: bool) -> (u64, u64) {
    if unfiltered {
        let session_down: u64 = snap.devices.iter().map(|d| d.bytes_down).sum();
        let session_up: u64 = snap.devices.iter().map(|d| d.bytes_up).sum();
        if session_down > 0 || session_up > 0 {
            return (session_down, session_up);
        }
    }
    let mut down = 0u64;
    let mut up = 0u64;
    for f in filtered {
        match f.direction.as_str() {
            "inbound" => down = down.saturating_add(f.bytes),
            "outbound" | "local" => up = up.saturating_add(f.bytes),
            _ => {
                let total_pkts = f.fwd_packets.saturating_add(f.rev_packets);
                let d = if total_pkts > 0 {
                    ((f.bytes as f64) * (f.rev_packets as f64 / total_pkts as f64)).round() as u64
                } else {
                    f.bytes / 2
                };
                let d = d.min(f.bytes);
                down = down.saturating_add(d);
                up = up.saturating_add(f.bytes.saturating_sub(d));
            }
        }
    }
    (down, up)
}

fn max_flow_rate(flows: &[&FlowView]) -> f32 {
    flows
        .iter()
        .map(|f| f.rate_mbps)
        .filter(|r| r.is_finite() && *r > 0.0)
        .fold(0.0_f32, f32::max)
}

fn normalize_rate(rate_mbps: f32, max_rate: f32) -> f32 {
    if !rate_mbps.is_finite() || !max_rate.is_finite() || rate_mbps <= 0.0 || max_rate <= 0.0 {
        return 0.0;
    }
    (rate_mbps / max_rate).clamp(0.0, 1.0)
}

fn flow_direction_color(direction: &str) -> Color32 {
    match direction {
        "inbound" => theme::download(),
        "outbound" | "local" => theme::upload(),
        _ => theme::accent(),
    }
}

fn class_options(snap: &Snapshot) -> Vec<(String, u64, Color32)> {
    let mut classes: Vec<(String, u64, Color32)> = Vec::new();
    for c in &snap.class_totals {
        classes.push((c.label.clone(), c.bytes, theme::class_color(&c.label)));
    }
    // Include labels that exist on flows but not in class totals (e.g. replay edges).
    for f in &snap.flows {
        if !f.class_label.is_empty() && !classes.iter().any(|(l, _, _)| l == &f.class_label) {
            classes.push((
                f.class_label.clone(),
                f.bytes,
                theme::class_color(&f.class_label),
            ));
        }
    }
    classes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    classes
}

fn flow_matches_base(f: &FlowView, want_class: Option<&str>, query: &str) -> bool {
    if let Some(c) = want_class {
        if !f.class_label.eq_ignore_ascii_case(c) {
            return false;
        }
    }
    if query.is_empty() {
        return true;
    }
    let mut hay = String::with_capacity(96);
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
    if let Some(s) = &f.tls_version {
        hay.push_str(s);
        hay.push(' ');
    }
    if let Some(s) = &f.tls_cipher {
        hay.push_str(s);
        hay.push(' ');
    }
    if let Some(s) = &f.service_owner {
        hay.push_str(s);
        hay.push(' ');
    }
    if let Some(s) = &f.service_role {
        hay.push_str(s);
        hay.push(' ');
    }
    if !f.rhythm.is_empty() {
        hay.push_str(&f.rhythm);
        hay.push(' ');
    }
    hay.push(':');
    hay.push_str(&f.peer_port.to_string());
    hay.to_ascii_lowercase().contains(query)
}

fn flow_has_problem(f: &FlowView) -> bool {
    let legacy_tls = f
        .tls_version
        .as_deref()
        .map(|v| v.contains("1.0") || v.contains("1.1") || v.starts_with("SSL"))
        .unwrap_or(false);
    f.retransmits > 0 || (f.tcp_flags & 0x04) != 0 || f.zero_window > 0 || f.scan_like || legacy_tls
}

fn flow_matches_filters(
    f: &FlowView,
    want_class: Option<&str>,
    want_proto: Option<&str>,
    tls_only: bool,
    problems_only: bool,
    query: &str,
) -> bool {
    if !flow_matches_base(f, want_class, query) {
        return false;
    }
    if let Some(p) = want_proto {
        if p.eq_ignore_ascii_case("IPv6") {
            if !f.proto.to_ascii_lowercase().contains("v6") {
                return false;
            }
        } else if !f.proto.eq_ignore_ascii_case(p) {
            return false;
        }
    }
    if tls_only && f.tls_version.is_none() && f.sni_host.is_none() {
        return false;
    }
    if problems_only && !flow_has_problem(f) {
        return false;
    }
    true
}

fn sort_flows(flows: &mut [&FlowView], snap: &Snapshot, state: &UiState) {
    let desc = state.traffic_sort_desc;
    let device_label = |f: &FlowView| -> String {
        snap.devices
            .iter()
            .find(|d| d.ip == f.device_ip)
            .map(|d| state.profile.device_name(d))
            .unwrap_or_else(|| {
                if f.device_name.is_empty() {
                    f.device_ip.to_string()
                } else {
                    f.device_name.clone()
                }
            })
    };
    flows.sort_by(|a, b| {
        let ord = match state.traffic_sort {
            TrafficSort::Rate => a
                .rate_mbps
                .partial_cmp(&b.rate_mbps)
                .unwrap_or(std::cmp::Ordering::Equal),
            TrafficSort::Traffic => a.bytes.cmp(&b.bytes),
            TrafficSort::Packets => a.packets.cmp(&b.packets),
            TrafficSort::Age => a
                .last_seen
                .partial_cmp(&b.last_seen)
                .unwrap_or(std::cmp::Ordering::Equal),
            TrafficSort::Device => device_label(a)
                .to_ascii_lowercase()
                .cmp(&device_label(b).to_ascii_lowercase()),
            TrafficSort::Class => a
                .class_label
                .to_ascii_lowercase()
                .cmp(&b.class_label.to_ascii_lowercase()),
        };
        let ord = if desc { ord.reverse() } else { ord };
        ord.then_with(|| a.id.cmp(&b.id))
    });
}

fn sort_header(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    sort: TrafficSort,
    state: &mut UiState,
    right_aligned: bool,
) {
    let active = state.traffic_sort == sort;
    let resp = ui.interact(
        rect,
        ui.scope_id().with(("flow-sort", label)),
        Sense::click(),
    );
    let hovered = resp.hovered();
    let col = if active {
        theme::accent()
    } else if hovered {
        theme::text()
    } else {
        theme::faint()
    };
    let arrow = if active {
        if state.traffic_sort_desc {
            " ↓"
        } else {
            " ↑"
        }
    } else {
        ""
    };
    let text = format!("{label}{arrow}");
    let font = theme::sans_md(10.5);
    if right_aligned {
        let tw = w::measure(painter, &text, &font);
        painter.text(
            Pos2::new(rect.right() - tw, rect.top()),
            Align2::LEFT_TOP,
            text,
            font,
            col,
        );
    } else {
        painter.text(
            Pos2::new(rect.left(), rect.top()),
            Align2::LEFT_TOP,
            text,
            font,
            col,
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        if active {
            state.traffic_sort_desc = !state.traffic_sort_desc;
        } else {
            state.traffic_sort = sort;
            state.traffic_sort_desc = !matches!(sort, TrafficSort::Device | TrafficSort::Class);
        }
    }
}

fn draw_table(
    ui: &mut Ui,
    painter: &egui::Painter,
    table_rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    filtered: &[&FlowView],
    header_right: &str,
) {
    let content = w::panel_with_header(
        painter,
        table_rect,
        "Flows",
        Some(header_right),
        theme::accent(),
    );
    if content.width() < 180.0 || content.height() < 40.0 {
        return;
    }
    let head_y = content.top();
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
                "Clear search, pick another class or switch scope",
            )
        };
        painter.text(
            Pos2::new(c.x, c.y - 8.0),
            Align2::CENTER_CENTER,
            msg,
            theme::sans_sb(12.5),
            theme::text(),
        );
        painter.text(
            Pos2::new(c.x, c.y + 12.0),
            Align2::CENTER_CENTER,
            w::fit_text(painter, sub, &theme::sans(11.0), content.width() - 20.0),
            theme::sans(11.0),
            theme::dim(),
        );
        return;
    }

    // Adaptive columns: always show Device, Peer, Class, Rate, Traffic;
    // include Packets/Age when the table has room.
    let show_age = content.width() >= 620.0;
    let show_pkts = content.width() >= 520.0;
    let compact_cols = content.width() < 460.0;
    let right_edge = content.right() - 9.0;
    let age_w = 42.0;
    let pkts_w = 56.0;
    let bytes_w = if compact_cols { 66.0 } else { 74.0 };
    let rate_w = if compact_cols { 80.0 } else { 90.0 };
    let class_w = (content.width() * 0.14).clamp(56.0, 112.0);
    let device_w = (content.width() * 0.17).clamp(64.0, 150.0);
    let x0 = content.left();
    let x_dev = x0;
    let x_age_r = right_edge;
    let x_pkts_r = if show_age {
        x_age_r - age_w
    } else {
        right_edge
    };
    let x_bytes_r = if show_pkts {
        x_pkts_r - pkts_w
    } else {
        x_pkts_r
    };
    let x_rate_r = x_bytes_r - bytes_w;
    let rate_left = x_rate_r - rate_w;
    let peer_min = if compact_cols { 40.0 } else { 60.0 };
    let x_class = (rate_left - 8.0 - class_w).max(x_dev + device_w + peer_min);
    let class_avail = (rate_left - 6.0 - x_class).clamp(24.0, class_w);
    let x_peer = x_dev + device_w + 10.0;
    let peer_w = (x_class - 8.0 - x_peer).max(36.0);

    // Header row with clickable sort targets.
    sort_header(
        ui,
        painter,
        Rect::from_min_max(
            Pos2::new(x_dev - 4.0, head_y),
            Pos2::new(x_dev + device_w, head_y + 18.0),
        ),
        "Device",
        TrafficSort::Device,
        state,
        false,
    );
    painter.text(
        Pos2::new(x_peer, head_y),
        Align2::LEFT_TOP,
        "Peer",
        theme::sans_md(10.5),
        theme::faint(),
    );
    sort_header(
        ui,
        painter,
        Rect::from_min_max(
            Pos2::new(x_class, head_y),
            Pos2::new(x_class + class_w, head_y + 18.0),
        ),
        "Class",
        TrafficSort::Class,
        state,
        false,
    );
    let right_x = |x: f32, w_col: f32| -> Rect {
        Rect::from_min_size(Pos2::new(x - w_col, head_y), Vec2::new(w_col, 18.0))
    };
    sort_header(
        ui,
        painter,
        right_x(x_rate_r, rate_w),
        "Rate (Mbps)",
        TrafficSort::Rate,
        state,
        true,
    );
    sort_header(
        ui,
        painter,
        right_x(x_bytes_r, bytes_w),
        "Traffic",
        TrafficSort::Traffic,
        state,
        true,
    );
    if show_pkts {
        sort_header(
            ui,
            painter,
            right_x(x_pkts_r, pkts_w),
            "Packets",
            TrafficSort::Packets,
            state,
            true,
        );
    }
    if show_age {
        sort_header(
            ui,
            painter,
            right_x(x_age_r, age_w),
            "Age",
            TrafficSort::Age,
            state,
            true,
        );
    }
    painter.line_segment(
        [
            Pos2::new(content.left(), head_y + 19.0),
            Pos2::new(content.right(), head_y + 19.0),
        ],
        Stroke::new(1.0, theme::alpha(theme::border(), 130)),
    );

    let peak_rate = max_flow_rate(filtered);
    let row_h = 32.0;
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
                    for f in filtered {
                        let (row, resp) =
                            ui.allocate_exact_size(Vec2::new(row_w, row_h), Sense::click());
                        if row.bottom() < list_rect.top() - row_h
                            || row.top() > list_rect.bottom() + row_h
                        {
                            continue;
                        }
                        let selected = state.selected_flow == Some(f.id);
                        list_painter.line_segment(
                            [
                                Pos2::new(row.left(), row.bottom() - 0.5),
                                Pos2::new(row.right(), row.bottom() - 0.5),
                            ],
                            Stroke::new(1.0, theme::alpha(theme::border(), 150)),
                        );
                        if selected {
                            list_painter.rect_filled(
                                row,
                                CornerRadius::ZERO,
                                theme::alpha(theme::accent(), 22),
                            );
                            list_painter.rect_stroke(
                                row,
                                CornerRadius::ZERO,
                                Stroke::new(1.0, theme::alpha(theme::accent(), 140)),
                                StrokeKind::Inside,
                            );
                        } else if resp.hovered() {
                            list_painter.rect_filled(
                                row,
                                CornerRadius::ZERO,
                                theme::alpha(theme::raised(), 150),
                            );
                        }
                        let cy = row.center().y;
                        let ccol = theme::class_color(&f.class_label);

                        let dev = snap
                            .devices
                            .iter()
                            .find(|d| d.ip == f.device_ip)
                            .map(|d| state.profile.device_name(d))
                            .unwrap_or_else(|| {
                                if f.device_name.is_empty() {
                                    f.device_ip.to_string()
                                } else {
                                    f.device_name.clone()
                                }
                            });
                        list_painter.text(
                            Pos2::new(x_dev + 4.0, cy),
                            Align2::LEFT_CENTER,
                            w::fit_text(&list_painter, &dev, &theme::sans_md(11.5), (device_w - 4.0).max(20.0)),
                            theme::sans_md(11.5),
                            theme::text(),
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
                                theme::dim()
                            } else {
                                theme::text()
                            },
                        );
                        let (chip_label, chip_col) = if f.own_scan {
                            ("own scan".to_owned(), theme::accent())
                        } else {
                            (f.class_label.clone(), ccol)
                        };
                        let _ = w::paint_chip(
                            &list_painter,
                            Pos2::new(x_class, cy - 8.5),
                            &chip_label,
                            chip_col,
                            false,
                            Some(class_avail - 2.0),
                        );
                        let rate_col = flow_direction_color(&f.direction);
                        let rate_frac = normalize_rate(f.rate_mbps, peak_rate);
                        list_painter.text(
                            Pos2::new(x_rate_r, row.top() + 12.0),
                            Align2::RIGHT_CENTER,
                            w::mbps(f.rate_mbps),
                            theme::data_md(11.0),
                            if f.rate_mbps > 0.0 {
                                rate_col
                            } else {
                                theme::faint()
                            },
                        );
                        let bar_w = (rate_w - 10.0).max(24.0);
                        let bar_track = Rect::from_min_size(
                            Pos2::new(x_rate_r - bar_w, row.bottom() - 7.0),
                            Vec2::new(bar_w, 3.0),
                        );
                        list_painter.rect_filled(
                            bar_track,
                            CornerRadius::same(1),
                            theme::alpha(theme::grid(), 190),
                        );
                        if rate_frac > 0.0 {
                            let fill_w = (bar_w * rate_frac).clamp(2.0, bar_w);
                            list_painter.rect_filled(
                                Rect::from_min_size(bar_track.min, Vec2::new(fill_w, 3.0)),
                                CornerRadius::same(1),
                                theme::alpha(rate_col, 215),
                            );
                        }
                        list_painter.text(
                            Pos2::new(x_bytes_r, cy),
                            Align2::RIGHT_CENTER,
                            w::human_bytes(f.bytes),
                            theme::data(11.0),
                            theme::dim(),
                        );
                        if show_pkts {
                            list_painter.text(
                                Pos2::new(x_pkts_r, cy),
                                Align2::RIGHT_CENTER,
                                w::compact_count(f.packets),
                                theme::data(11.0),
                                theme::dim(),
                            );
                        }
                        if show_age {
                            list_painter.text(
                                Pos2::new(x_age_r, cy),
                                Align2::RIGHT_CENTER,
                                w::age_from(f.last_seen, snap.now),
                                theme::data(10.5),
                                theme::faint(),
                            );
                        }
                        if resp.clicked() {
                            state.selected_flow = Some(f.id);
                        }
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
                        } else if f.scan_like {
                            resp.on_hover_text("Looks like an unanswered SYN probe");
                        }
                    }
                });
        },
    );
}

fn draw_inspector(
    ui: &mut Ui,
    ctx: &egui::Context,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    f: &FlowView,
) {
    let ccol = theme::class_color(&f.class_label);
    let content = w::panel_with_header(
        painter,
        rect,
        "Flow inspector",
        Some(&format!("#{}", f.id)),
        ccol,
    );
    if content.width() < 140.0 || content.height() < 120.0 {
        return;
    }
    let left = content.left();
    let right = content.right();
    let width = content.width();
    let actions_h = 66.0;
    let body_bottom = content.bottom() - actions_h;
    let mut y = content.top();
    let max_y = body_bottom;

    // Device + class + direction.
    let dev_name = snap
        .devices
        .iter()
        .find(|d| d.ip == f.device_ip)
        .map(|d| state.profile.device_name(d))
        .unwrap_or_else(|| {
            if f.device_name.is_empty() {
                f.device_ip.to_string()
            } else {
                f.device_name.clone()
            }
        });
    painter.text(
        Pos2::new(left, y),
        Align2::LEFT_TOP,
        w::fit_text(painter, &dev_name, &theme::display(19.0), width),
        theme::display(19.0),
        theme::text(),
    );
    y += 27.0;
    let direction = match f.direction.as_str() {
        "outbound" => "outbound · device -> internet",
        "inbound" => "inbound · internet -> device",
        "lan" => "LAN · device <-> device",
        "local" => "local · this computer",
        other => other,
    };
    let mut sub = format!("{} · {}", f.proto, direction);
    if f.own_scan {
        sub.push_str(" · own scan");
    }
    painter.text(
        Pos2::new(left, y),
        Align2::LEFT_TOP,
        w::fit_text(painter, &sub, &theme::sans(11.0), width),
        theme::sans(11.0),
        theme::dim(),
    );
    y += 22.0;

    // Endpoint card.
    let ep_h = 52.0;
    if y + ep_h < max_y {
        let ep_rect = Rect::from_min_size(Pos2::new(left, y), Vec2::new(width, ep_h));
        painter.rect_filled(ep_rect, CornerRadius::ZERO, theme::panel2());
        painter.rect_stroke(
            ep_rect,
            CornerRadius::ZERO,
            Stroke::new(1.0, theme::alpha(theme::border(), 140)),
            StrokeKind::Inside,
        );
        let src = format!(
            "{}:{}",
            if f.device_ip.is_unspecified() {
                f.src_ip
            } else {
                f.device_ip
            },
            f.src_port
        );
        let dst = format!(
            "{}:{}",
            if f.direction == "inbound" {
                f.device_ip
            } else {
                f.peer_ip
            },
            f.dst_port
        );
        painter.text(
            Pos2::new(left + 12.0, y + 11.0),
            Align2::LEFT_TOP,
            w::fit_text(
                painter,
                &format!("{src}  ->  {dst}"),
                &theme::data(11.5),
                width - 22.0,
            ),
            theme::data(11.5),
            theme::text(),
        );
        let app = if !f.peer_label.is_empty() {
            f.peer_label.clone()
        } else if let Some(h) = &f.sni_host {
            h.clone()
        } else if let Some(h) = &f.http_host {
            h.clone()
        } else if let Some(d) = &f.dns_name {
            d.clone()
        } else {
            f.class_label.clone()
        };
        painter.text(
            Pos2::new(left + 12.0, y + 29.0),
            Align2::LEFT_TOP,
            w::fit_text(painter, &app, &theme::sans(11.0), width - 22.0),
            theme::sans(11.0),
            ccol,
        );
        y += ep_h + 10.0;
    }

    // Three headline metrics.
    let stat_h = 48.0;
    if y + stat_h < max_y {
        let cols = 3.0;
        let cw = width / cols;
        let rate_col = if f.rate_mbps > 0.0 {
            flow_direction_color(&f.direction)
        } else {
            theme::faint()
        };
        let metrics = [
            ("Rate", format!("{} Mbps", w::mbps(f.rate_mbps)), rate_col),
            ("Traffic", w::human_bytes(f.bytes), theme::text()),
            ("Packets", w::compact_count(f.packets), theme::text()),
        ];
        for (i, (label, value, col)) in metrics.iter().enumerate() {
            let x = left + i as f32 * cw;
            painter.text(
                Pos2::new(x, y),
                Align2::LEFT_TOP,
                *label,
                theme::sans_md(10.0),
                theme::faint(),
            );
            painter.text(
                Pos2::new(x, y + 16.0),
                Align2::LEFT_TOP,
                w::fit_text(painter, value, &theme::data_md(14.5), cw - 6.0),
                theme::data_md(14.5),
                *col,
            );
        }
        y += stat_h;
    }

    // Forward / reverse packet split (dual-tone upload vs download).
    if y + 44.0 < max_y {
        let total = f.fwd_packets.saturating_add(f.rev_packets);
        let fwd_frac = if total > 0 {
            (f.fwd_packets as f32 / total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        painter.text(
            Pos2::new(left, y),
            Align2::LEFT_TOP,
            format!("Forward {}", w::compact_count(f.fwd_packets)),
            theme::data(10.0),
            theme::upload(),
        );
        painter.text(
            Pos2::new(right, y),
            Align2::RIGHT_TOP,
            format!("Reverse {}", w::compact_count(f.rev_packets)),
            theme::data(10.0),
            theme::download(),
        );
        let bar = Rect::from_min_size(Pos2::new(left, y + 17.0), Vec2::new(width, 6.0));
        painter.rect_filled(bar, CornerRadius::same(2), theme::grid());
        if total > 0 {
            let fwd_w = (bar.width() * fwd_frac).round();
            if fwd_w > 0.5 {
                painter.rect_filled(
                    Rect::from_min_size(bar.min, Vec2::new(fwd_w, bar.height())),
                    CornerRadius::same(1),
                    theme::upload(),
                );
            }
            let gap_px = if fwd_w > 0.5 { 1.0 } else { 0.0 };
            let rev_w = (bar.width() - fwd_w - gap_px).max(0.0);
            if rev_w > 0.5 && f.rev_packets > 0 {
                painter.rect_filled(
                    Rect::from_min_size(
                        Pos2::new(bar.left() + fwd_w + gap_px, bar.top()),
                        Vec2::new(rev_w, bar.height()),
                    ),
                    CornerRadius::same(1),
                    theme::download(),
                );
            }
        }
        let dur = (f.last_seen - f.first_seen).max(0.0);
        let last = w::age_from(f.last_seen, snap.now);
        let last_txt = if last == "now" {
            "just now".to_owned()
        } else {
            format!("{last} ago")
        };
        painter.text(
            Pos2::new(left, y + 29.0),
            Align2::LEFT_TOP,
            format!("Seen {:.0}s · last packet {}", dur, last_txt),
            theme::sans(10.5),
            theme::faint(),
        );
        y += 48.0;
    }

    // ML class confidence.
    if y + 36.0 < max_y {
        painter.text(
            Pos2::new(left, y),
            Align2::LEFT_TOP,
            format!(
                "ML class · {} · {:.0}% confidence",
                f.class_label,
                f.confidence * 100.0
            ),
            theme::sans_md(10.5),
            theme::dim(),
        );
        let bar = Rect::from_min_size(Pos2::new(left, y + 17.0), Vec2::new(width, 4.0));
        w::usage_bar(painter, bar, f.confidence, ccol);
        y += 32.0;
    }

    // Application metadata.
    let mut facts: Vec<(&str, String)> = Vec::new();
    if let Some(s) = &f.sni_host {
        facts.push(("SNI", s.clone()));
    }
    if let Some(s) = &f.http_host {
        facts.push(("HTTP Host", s.clone()));
    }
    if let Some(s) = &f.dns_name {
        facts.push(("DNS", s.clone()));
    }
    if let Some(s) = &f.tls_version {
        let tls_val = match &f.tls_cipher {
            Some(c) => format!("{s} · {c}"),
            None => s.clone(),
        };
        facts.push(("TLS", tls_val));
    }
    if f.rtt_ms.is_some() || f.retransmits > 0 || f.zero_window > 0 {
        facts.push((
            "Transport",
            format!(
                "RTT {} · retx {} · 0-win {}",
                w::format_ms(f.rtt_ms),
                f.retransmits,
                f.zero_window
            ),
        ));
    }
    if let Some(owner) = &f.service_owner {
        let svc = match &f.service_role {
            Some(role) => format!("{owner} ({role})"),
            None => owner.clone(),
        };
        facts.push(("Service", svc));
    }
    if !f.rhythm.is_empty() {
        facts.push(("Rhythm", f.rhythm.clone()));
    }
    if f.tcp_flags != 0 {
        facts.push(("TCP flags", tcp_flags_label(f.tcp_flags)));
    }
    if f.scan_like {
        facts.push(("Pattern", "unanswered probe / scan-like".to_owned()));
    }
    if f.own_scan {
        facts.push(("Source", "networkpanda discovery scan".to_owned()));
    }
    if !facts.is_empty() && y + 22.0 < max_y {
        painter.line_segment(
            [Pos2::new(left, y), Pos2::new(right, y)],
            Stroke::new(1.0, theme::alpha(theme::border(), 150)),
        );
        y += 9.0;
        for (label, val) in facts.iter().take(8) {
            if y + 17.0 > max_y {
                break;
            }
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                *label,
                theme::sans(10.5),
                theme::faint(),
            );
            let val_font = if matches!(*label, "SNI" | "HTTP Host" | "DNS" | "TLS" | "Transport" | "TCP flags") {
                theme::data(10.5)
            } else {
                theme::sans(11.0)
            };
            painter.text(
                Pos2::new(left + 74.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, val, &val_font, width - 74.0),
                val_font,
                theme::text(),
            );
            y += 17.0;
        }
    } else if y + 24.0 < max_y {
        painter.text(
            Pos2::new(left, y),
            Align2::LEFT_TOP,
            "No application hostname or TLS metadata captured.",
            theme::sans(11.0),
            theme::faint(),
        );
    }

    // Action row pinned to the bottom of the panel.
    let row1_y = content.bottom() - actions_h + 8.0;
    let row2_y = row1_y + 30.0;
    let open_w = (width * 0.38).clamp(92.0, 138.0);
    let copy_w = (width * 0.32).clamp(76.0, 112.0);
    let close_w = width - open_w - copy_w - 16.0;
    let open_rect = Rect::from_min_size(Pos2::new(left, row1_y), Vec2::new(open_w, 26.0));
    let copy_rect = Rect::from_min_size(
        Pos2::new(left + open_w + 8.0, row1_y),
        Vec2::new(copy_w, 26.0),
    );
    let close_rect = Rect::from_min_size(
        Pos2::new(left + open_w + copy_w + 16.0, row1_y),
        Vec2::new(close_w.max(44.0), 26.0),
    );
    if flow_button(
        ui,
        painter,
        open_rect,
        "Open device",
        "flow-open-dev",
        true,
        theme::accent(),
    ) {
        state.inspect(f.device_ip);
    }
    if flow_button(
        ui,
        painter,
        copy_rect,
        "Copy details",
        "flow-copy",
        false,
        theme::accent(),
    ) {
        let details = flow_details_text(f, snap, state);
        state.copy_text(ctx, "Flow details", details);
    }
    if flow_button(
        ui,
        painter,
        close_rect,
        "Close",
        "flow-close",
        false,
        theme::dim(),
    ) {
        state.selected_flow = None;
    }
    let filter_rect = Rect::from_min_size(
        Pos2::new(left, row2_y),
        Vec2::new((width * 0.62).min(210.0), 26.0),
    );
    if flow_button(
        ui,
        painter,
        filter_rect,
        &format!("Filter to {}", f.class_label),
        "flow-filter-class",
        false,
        ccol,
    ) {
        state.traffic_class = Some(f.class_label.clone());
        state.traffic_search.clear();
        state.traffic_scope = TrafficScope::All;
        state.selected_flow = None;
    }

    // Context strip to the right of the filter button.
    if let Some(d) = snap.devices.iter().find(|d| d.ip == f.device_ip) {
        let risk_txt = format!("{} risk {:.0}", d.risk_level.label(), d.risk);
        let rx = filter_rect.right() + 10.0;
        if rx + 70.0 < right {
            painter.text(
                Pos2::new(right, row2_y + 13.0),
                Align2::RIGHT_CENTER,
                w::fit_text(painter, &risk_txt, &theme::sans_md(10.5), right - rx),
                theme::sans_md(10.5),
                theme::risk_color(d.risk_level),
            );
        }
    }
}

fn flow_button(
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
            (theme::accent_hover(), theme::accent_hover(), theme::on_accent())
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

fn tcp_flags_label(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & 0x01 != 0 {
        parts.push("FIN");
    }
    if flags & 0x02 != 0 {
        parts.push("SYN");
    }
    if flags & 0x04 != 0 {
        parts.push("RST");
    }
    if flags & 0x08 != 0 {
        parts.push("PSH");
    }
    if flags & 0x10 != 0 {
        parts.push("ACK");
    }
    if parts.is_empty() {
        format!("0x{:02x}", flags)
    } else {
        format!("{} · 0x{:02x}", parts.join(" "), flags)
    }
}

fn flow_details_text(f: &FlowView, snap: &Snapshot, state: &UiState) -> String {
    let dev = snap
        .devices
        .iter()
        .find(|d| d.ip == f.device_ip)
        .map(|d| state.profile.device_name(d))
        .unwrap_or_else(|| f.device_name.clone());
    let label = if f.peer_label.is_empty() {
        f.peer_ip.to_string()
    } else {
        format!("{} ({})", f.peer_label, f.peer_ip)
    };
    format!(
        "Flow #{} · {dev} ({}) -> {label}:{}\nProtocol: {} · Class: {} ({:.0}% confidence) · Direction: {}\nRate: {} Mbps · Traffic: {} · Packets: {} (fwd {}, rev {})\nFirst seen: {} · Last seen: {} · Duration: {:.0}s\nSNI: {} · HTTP Host: {} · DNS: {} · TLS: {} · TCP flags: {}\nOwn scan: {} · Scan-like: {}",
        f.id,
        f.device_ip,
        f.dst_port,
        f.proto,
        f.class_label,
        f.confidence * 100.0,
        f.direction,
        w::mbps(f.rate_mbps),
        w::human_bytes(f.bytes),
        f.packets,
        f.fwd_packets,
        f.rev_packets,
        w::utc_datetime(f.first_seen),
        w::utc_datetime(f.last_seen),
        (f.last_seen - f.first_seen).max(0.0),
        f.sni_host.as_deref().unwrap_or("—"),
        f.http_host.as_deref().unwrap_or("—"),
        f.dns_name.as_deref().unwrap_or("—"),
        f.tls_version.as_deref().unwrap_or("—"),
        tcp_flags_label(f.tcp_flags),
        f.own_scan,
        f.scan_like,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Backend;
    use crate::preview::PreviewBackend;

    #[test]
    fn scope_filters_match_expected_directions() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let now = snap.now;
        assert!(TrafficScope::All.matches(&snap.flows[0], now));
        assert!(!snap.flows.is_empty());
        assert!(snap
            .flows
            .iter()
            .any(|f| TrafficScope::Inbound.matches(f, now)));
        assert!(snap
            .flows
            .iter()
            .any(|f| TrafficScope::Outbound.matches(f, now)));
    }

    #[test]
    fn sorting_by_rate_desc_is_monotonic() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let state = UiState { traffic_sort: TrafficSort::Rate, traffic_sort_desc: true, ..Default::default() };
        let mut flows: Vec<&FlowView> = snap.flows.iter().collect();
        sort_flows(&mut flows, &snap, &state);
        for pair in flows.windows(2) {
            assert!(pair[0].rate_mbps >= pair[1].rate_mbps);
        }
    }

    #[test]
    fn tcp_flags_are_readable() {
        assert_eq!(tcp_flags_label(0x02), "SYN · 0x02");
        assert_eq!(tcp_flags_label(0x18), "PSH ACK · 0x18");
        assert_eq!(tcp_flags_label(0), "0x00");
    }

    #[test]
    fn flow_details_include_key_facts() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let state = UiState::default();
        let f = snap
            .flows
            .iter()
            .find(|f| !f.peer_label.is_empty())
            .expect("flow");
        let text = flow_details_text(f, &snap, &state);
        assert!(text.contains(&format!("Flow #{}", f.id)));
        assert!(text.contains(&f.class_label));
    }

    #[test]
    fn default_sort_is_rate_descending() {
        let state = UiState::default();
        assert_eq!(state.traffic_sort, TrafficSort::Rate);
        assert!(state.traffic_sort_desc);
    }

    #[test]
    fn rate_normalization_handles_edge_values() {
        assert_eq!(normalize_rate(0.0, 10.0), 0.0);
        assert_eq!(normalize_rate(5.0, 10.0), 0.5);
        assert_eq!(normalize_rate(15.0, 10.0), 1.0);
        assert_eq!(normalize_rate(f32::NAN, 10.0), 0.0);
        assert_eq!(normalize_rate(5.0, 0.0), 0.0);
    }

    #[test]
    fn direction_byte_split_is_positive_on_demo() {
        let snap = PreviewBackend::new().snapshot();
        let all: Vec<&FlowView> = snap.flows.iter().collect();
        let (down, up) = direction_byte_split(&all, &snap, true);
        assert!(down > 0 && up > 0);
    }

    #[test]
    fn traffic_filters_cover_protocol_tls_problems_and_port_query() {
        let healthy = FlowView {
            proto: "TCP".to_owned(),
            peer_port: 443,
            tls_version: Some("TLS 1.3".to_owned()),
            tls_cipher: Some("TLS_AES_256_GCM_SHA384".to_owned()),
            service_owner: Some("Cloudflare".to_owned()),
            ..FlowView::default()
        };
        let troubled = FlowView {
            proto: "TCP".to_owned(),
            peer_port: 23,
            retransmits: 4,
            tcp_flags: 0x04,
            ..FlowView::default()
        };
        assert!(!flow_has_problem(&healthy));
        assert!(flow_has_problem(&troubled));
        assert!(flow_matches_filters(&healthy, None, Some("TCP"), true, false, ":443"));
        assert!(flow_matches_filters(&healthy, None, Some("TCP"), true, false, "aes_256"));
        assert!(!flow_matches_filters(&healthy, None, Some("UDP"), false, false, ""));
        assert!(flow_matches_filters(&troubled, None, Some("TCP"), false, true, ""));
        assert!(!flow_matches_filters(&healthy, None, None, false, true, ""));
    }
}
