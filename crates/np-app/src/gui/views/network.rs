use crate::gui::views::search_box;
use crate::gui::{theme, widgets as w, Backend, UiState};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2,
};
use np_core::model::{Device, LanMatrixEntry, RiskLevel, Snapshot};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

const MIN_ZOOM: f32 = 0.65;
const MAX_ZOOM: f32 = 2.4;

fn clamp_zoom(z: f32) -> f32 {
    if z.is_finite() {
        z.clamp(MIN_ZOOM, MAX_ZOOM)
    } else {
        1.0
    }
}

fn has_network_filters(state: &UiState) -> bool {
    !state.network_search.trim().is_empty()
        || (state.network_zoom - 1.0).abs() > 0.01
        || state.network_pan.length() > 1.0
}

fn matches_network_search(d: &Device, state: &UiState, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    state.device_label(d).to_ascii_lowercase().contains(&q)
        || d.ip.to_string().contains(&q)
        || d.hostname.as_deref().is_some_and(|h| h.to_ascii_lowercase().contains(&q))
        || d.mac.as_deref().is_some_and(|m| m.to_ascii_lowercase().contains(&q))
        || d.vendor.as_deref().is_some_and(|v| v.to_ascii_lowercase().contains(&q))
        || d.device_type.to_ascii_lowercase().contains(&q)
}

fn apply_map_transform(pos: Pos2, center: Pos2, zoom: f32, pan: Vec2) -> Pos2 {
    center + (pos - center) * clamp_zoom(zoom) + pan
}

fn p2p_edges_for_nodes<'a>(
    lan_matrix: &'a [LanMatrixEntry],
    pos_by_ip: &HashMap<Ipv4Addr, Pos2>,
    gw_ip: Option<Ipv4Addr>,
) -> Vec<(Pos2, Pos2, &'a LanMatrixEntry)> {
    lan_matrix
        .iter()
        .filter(|e| Some(e.src_ip) != gw_ip && Some(e.dst_ip) != gw_ip && e.src_ip != e.dst_ip)
        .filter_map(|e| Some((*pos_by_ip.get(&e.src_ip)?, *pos_by_ip.get(&e.dst_ip)?, e)))
        .collect()
}

pub fn show(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    ml_rate: f32,
    time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 320.0 || area.height() < 220.0 {
        return;
    }
    let compact_view = area.width() < 760.0;
    let bar_h = 28.0;
    let search_w = (area.width() * 0.24).clamp(160.0, 240.0);
    let search_rect = Rect::from_min_size(area.min, Vec2::new(search_w, 26.0));
    let _ = search_box(
        ui,
        search_rect,
        &mut state.network_search,
        "host, IP, MAC, vendor, type…",
        &mut state.focus_network_search,
    );
    let mut cx = search_rect.right() + 8.0;
    let lan_lbl = format!("LAN P2P {}", snap.lan_matrix.len());
    let lan_w = w::measure(&painter, &lan_lbl, &theme::sans_md(10.5)) + 16.0;
    let lan_r = Rect::from_min_size(Pos2::new(cx, area.top() + 2.0), Vec2::new(lan_w, 22.0));
    if lan_r.right() <= area.right() {
        if w::filter_tab(ui, &painter, lan_r, &lan_lbl, state.network_show_lan_edges, theme::info(), "net_lan_p2p") {
            state.network_show_lan_edges = !state.network_show_lan_edges;
        }
        cx = lan_r.right() + 6.0;
    }
    for (lbl, id, delta) in [("−", "net_zm_out", -0.2_f32), ("+", "net_zm_in", 0.2_f32)] {
        let zr = Rect::from_min_size(Pos2::new(cx, area.top() + 2.0), Vec2::new(24.0, 22.0));
        if zr.right() <= area.right() {
            if w::filter_tab(ui, &painter, zr, lbl, false, theme::accent(), id) {
                state.network_zoom = clamp_zoom(state.network_zoom + delta);
            }
            cx = zr.right() + 4.0;
        }
    }
    let ztxt = format!("{:.0}%", clamp_zoom(state.network_zoom) * 100.0);
    let zw = w::measure(&painter, &ztxt, &theme::data(10.0)) + 6.0;
    if cx + zw <= area.right() {
        painter.text(Pos2::new(cx + 2.0, area.top() + 13.0), Align2::LEFT_CENTER, &ztxt, theme::data(10.0), theme::dim());
        cx += zw + 6.0;
    }
    if has_network_filters(state) {
        let cr = Rect::from_min_size(Pos2::new(cx, area.top() + 2.0), Vec2::new(82.0, 22.0));
        if cr.right() <= area.right() {
            if w::clear_filters_button(ui, &painter, cr, "net_clear_filters") {
                state.network_search.clear();
                state.network_zoom = 1.0;
                state.network_pan = Vec2::ZERO;
            }
            cx = cr.right() + 8.0;
        }
    }
    let probe_summary = format!(
        "GW {} · loss {:.0}% · IPv6 {} hosts",
        w::format_ms(snap.probes.gateway_rtt_ms),
        snap.probes.gateway_loss_pct,
        snap.ipv6.active_hosts
    );
    let pw = w::measure(&painter, &probe_summary, &theme::data(10.0));
    if area.right() - pw > cx + 8.0 {
        painter.text(Pos2::new(area.right(), area.top() + 13.0), Align2::RIGHT_CENTER, probe_summary, theme::data(10.0), theme::faint());
    }

    let body_top = area.top() + bar_h + 8.0;
    let body_h = (area.bottom() - body_top).max(160.0);
    let gap = if compact_view { 14.0 } else { 24.0 };
    let bottom_h = if compact_view {
        (body_h * 0.30).clamp(132.0, 162.0)
    } else {
        (body_h * 0.26).clamp(124.0, 158.0)
    };
    let top_h = (body_h - bottom_h - gap).max(160.0);
    let bottom_top = body_top + top_h + gap;
    let bottom_h = (area.bottom() - bottom_top).max(60.0);
    let left_w = (area.width() * if compact_view { 0.56 } else { 0.62 }).floor();
    let right_w = area.width() - left_w - gap;

    let map_rect = Rect::from_min_size(Pos2::new(area.left(), body_top), Vec2::new(left_w, top_h));
    let right_x = area.left() + left_w + gap;
    let scan_h = if compact_view {
        (top_h * 0.32).clamp(112.0, 124.0)
    } else {
        (top_h * 0.30).clamp(132.0, 148.0)
    };
    let scan_rect = Rect::from_min_size(Pos2::new(right_x, body_top), Vec2::new(right_w, scan_h));
    let ml_rect = Rect::from_min_size(
        Pos2::new(right_x, body_top + scan_h + gap),
        Vec2::new(right_w, (top_h - scan_h - gap).max(80.0)),
    );
    let bottom_rect = Rect::from_min_size(
        Pos2::new(area.left(), bottom_top),
        Vec2::new(area.width(), bottom_h),
    );

    draw_map(ui, &painter, map_rect, snap, state, time);
    draw_scan(ui, &painter, scan_rect, snap, state, backend, time);
    draw_ml(&painter, ml_rect, snap, ml_rate);
    draw_discovery(&painter, bottom_rect, snap, state);
}

#[cfg(test)]
fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgb(lerp(a.r(), b.r()), lerp(a.g(), b.g()), lerp(a.b(), b.b()))
}

fn edge_color(d: &Device) -> Color32 {
    if d.risk_level == RiskLevel::Critical {
        theme::critical()
    } else if d.up_mbps > d.down_mbps {
        if d.risk_level == RiskLevel::Suspicious {
            theme::critical()
        } else {
            theme::upload()
        }
    } else if d.risk_level == RiskLevel::Suspicious {
        theme::upload()
    } else {
        theme::download()
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_edge_flow(
    painter: &egui::Painter,
    from: Pos2,
    to: Pos2,
    start_pad: f32,
    end_pad: f32,
    d: &Device,
    max_rate: f32,
    dimmed: bool,
    paused: bool,
    time: f64,
    seed: usize,
) {
    let delta = to - from;
    let len = delta.length();
    if len <= start_pad + end_pad + 4.0 {
        return;
    }
    let dir = delta / len;
    let a = from + dir * start_pad;
    let b = to - dir * end_pad;
    let seg_len = (b - a).length();
    let rate = (d.down_mbps + d.up_mbps).max(0.0);
    let norm = (rate / max_rate).clamp(0.0, 1.0);
    let down_wins = d.down_mbps >= d.up_mbps;
    let col = edge_color(d);
    let alpha_scale = if dimmed { 0.22 } else { 1.0 };
    let width = 0.9 + norm * 2.3;
    let base_alpha = (64.0 + norm * 130.0).clamp(0.0, 255.0) * alpha_scale;
    painter.line_segment([a, b], Stroke::new(width, theme::alpha(col, base_alpha as u8)));

    if !d.online || rate <= 0.005 || seg_len < 16.0 {
        return;
    }
    let tick_len = (5.0 + norm * 4.0).min(seg_len * 0.25);
    let flow_dir = if down_wins { dir } else { -dir };
    if paused {
        let mid = a + (b - a) * 0.5;
        let p0 = mid - flow_dir * (tick_len * 0.5);
        let p1 = mid + flow_dir * (tick_len * 0.5);
        painter.line_segment(
            [p0, p1],
            Stroke::new(width + 0.7, theme::alpha(col, (200.0 * alpha_scale) as u8)),
        );
        return;
    }
    let ticks = 1 + (norm * 2.0) as usize;
    let speed = 0.24 + norm as f64 * 0.62;
    for k in 0..ticks {
        let mut t = ((time * speed + k as f64 * 0.37 + seed as f64 * 0.19) % 1.0) as f32;
        if !down_wins {
            t = 1.0 - t;
        }
        let center = a + (b - a) * t;
        let p0 = center - flow_dir * (tick_len * 0.5);
        let p1 = center + flow_dir * (tick_len * 0.5);
        painter.line_segment(
            [p0, p1],
            Stroke::new((width + 0.9).min(3.4), theme::alpha(col, (235.0 * alpha_scale) as u8)),
        );
        painter.circle_filled(p1, 1.3 + norm * 0.5, theme::alpha(col, (245.0 * alpha_scale) as u8));
    }
}

fn paint_rate_pair(
    painter: &egui::Painter,
    pos: Pos2,
    align_right: bool,
    down: f32,
    up: f32,
    size: f32,
    dimmed: bool,
) -> f32 {
    let font = theme::data(size);
    let d_txt = format!("↓ {}", w::mbps(down));
    let u_txt = format!("↑ {}", w::mbps(up));
    let dw = w::measure(painter, &d_txt, &font);
    let uw = w::measure(painter, &u_txt, &font);
    let gap = 7.0;
    let total = dw + gap + uw;
    let d_col = if dimmed { theme::alpha(theme::download(), 110) } else { theme::download() };
    let u_col = if dimmed { theme::alpha(theme::upload(), 110) } else { theme::upload() };
    let x0 = if align_right { pos.x - total } else { pos.x };
    painter.text(Pos2::new(x0, pos.y), Align2::LEFT_CENTER, d_txt, font.clone(), d_col);
    painter.text(Pos2::new(x0 + dw + gap, pos.y), Align2::LEFT_CENTER, u_txt, font, u_col);
    total
}

#[allow(clippy::too_many_arguments)]
fn draw_topology_node(
    painter: &egui::Painter,
    pos: Pos2,
    radius: f32,
    d: &Device,
    rcol: Color32,
    hovered: bool,
    selected: bool,
    paused: bool,
    time: f64,
    phase: f32,
) {
    // Steady, crisp outer caution ring around flagged devices (no blinking/pulsing).
    let _ = (paused, time, phase);
    if d.online && matches!(d.risk_level, RiskLevel::Suspicious | RiskLevel::Critical) {
        painter.circle_stroke(
            pos,
            radius + 4.5,
            Stroke::new(1.0, theme::alpha(rcol, 110)),
        );
        painter.circle_filled(
            pos,
            radius + 1.5,
            theme::alpha(rcol, 22),
        );
    }
    if selected {
        painter.circle_stroke(
            pos,
            radius + 5.5,
            Stroke::new(1.4, theme::alpha(theme::accent(), 210)),
        );
        painter.circle_stroke(
            pos,
            radius + 8.5,
            Stroke::new(1.0, theme::alpha(theme::accent(), 80)),
        );
    } else if hovered {
        painter.circle_stroke(pos, radius + 4.5, Stroke::new(1.0, theme::alpha(rcol, 175)));
    }
    if d.is_gateway {
        let sq = Rect::from_center_size(pos, Vec2::splat(radius * 1.75));
        painter.rect_filled(sq, CornerRadius::same(2), theme::alpha(rcol, 45));
        painter.rect_stroke(
            sq,
            CornerRadius::same(2),
            Stroke::new(1.8, rcol),
            StrokeKind::Inside,
        );
        painter.rect_filled(
            Rect::from_center_size(pos, Vec2::splat(radius * 0.55)),
            CornerRadius::same(1),
            rcol,
        );
        return;
    }
    painter.circle_filled(
        pos,
        radius,
        if d.online {
            theme::alpha(rcol, 34)
        } else {
            theme::alpha(theme::panel2(), 230)
        },
    );
    painter.circle_stroke(pos, radius, Stroke::new(1.7, rcol));
    if !d.online {
        return;
    }
    // Small device-type glyph inside the node.
    let g = theme::deep();
    let s = radius * 0.55;
    match d.device_type.to_ascii_lowercase().as_str() {
        "camera" => {
            painter.circle_stroke(pos, s * 0.75, Stroke::new(1.2, rcol));
            painter.circle_filled(pos, s * 0.28, rcol);
        }
        "tv/media" | "tv" => {
            let r = Rect::from_center_size(pos, Vec2::new(s * 1.7, s * 1.15));
            painter.rect_stroke(
                r,
                CornerRadius::same(1),
                Stroke::new(1.2, rcol),
                StrokeKind::Inside,
            );
            painter.line_segment(
                [
                    Pos2::new(pos.x, pos.y + s * 0.6),
                    Pos2::new(pos.x, pos.y + s * 1.0),
                ],
                Stroke::new(1.0, rcol),
            );
        }
        "phone" | "wearable" => {
            let r = Rect::from_center_size(pos, Vec2::new(s * 0.95, s * 1.55));
            painter.rect_stroke(
                r,
                CornerRadius::same(1),
                Stroke::new(1.1, rcol),
                StrokeKind::Inside,
            );
        }
        "printer" => {
            let r = Rect::from_center_size(pos, Vec2::new(s * 1.7, s * 0.85));
            painter.rect_stroke(
                r,
                CornerRadius::same(1),
                Stroke::new(1.1, rcol),
                StrokeKind::Inside,
            );
            painter.line_segment(
                [
                    Pos2::new(pos.x - s * 0.55, pos.y - s * 0.55),
                    Pos2::new(pos.x + s * 0.55, pos.y - s * 0.55),
                ],
                Stroke::new(1.1, rcol),
            );
        }
        "laptop/pc" | "laptop" | "pc" => {
            let r = Rect::from_center_size(pos, Vec2::new(s * 1.6, s * 1.0));
            painter.rect_stroke(
                r,
                CornerRadius::same(1),
                Stroke::new(1.1, rcol),
                StrokeKind::Inside,
            );
            painter.line_segment(
                [
                    Pos2::new(pos.x - s * 0.8, pos.y + s * 0.75),
                    Pos2::new(pos.x + s * 0.8, pos.y + s * 0.75),
                ],
                Stroke::new(1.0, rcol),
            );
        }
        "nas/server" | "router" => {
            let r = Rect::from_center_size(pos, Vec2::new(s * 1.5, s * 0.55));
            painter.rect_filled(r, CornerRadius::same(1), rcol);
            painter.rect_filled(
                Rect::from_center_size(
                    Pos2::new(pos.x, pos.y + s * 0.8),
                    Vec2::new(s * 1.5, s * 0.5),
                ),
                CornerRadius::same(1),
                theme::alpha(rcol, 150),
            );
        }
        _ => {
            let r = Rect::from_center_size(pos, Vec2::splat(s * 0.7));
            painter.rect_filled(r, CornerRadius::same(1), rcol);
            let _ = g;
        }
    }
}

/// Compact topology: a readable ledger used when the map column is too
/// narrow for outward node labels. Every device keeps its risk rule, name and
/// rate pair without collisions; tapping a row selects it, double-click opens.
#[allow(clippy::too_many_arguments)]
fn draw_compact_topology<'a>(
    ui: &mut Ui,
    painter: &egui::Painter,
    content: Rect,
    _snap: &'a Snapshot,
    state: &mut UiState,
    gw: Option<&'a Device>,
    local: Option<&'a Device>,
    others: &[&'a Device],
) -> (Option<&'a Device>, usize) {
    let footer_top = content.bottom() - 24.0;
    let avail_h = (footer_top - content.top() - 4.0).max(40.0);
    let mut rows: Vec<(&'a Device, &'static str)> = Vec::new();
    if let Some(g) = gw {
        rows.push((g, "gateway"));
    }
    if let Some(l) = local {
        rows.push((l, "this computer"));
    }
    for d in others {
        rows.push((d, ""));
    }
    if rows.is_empty() {
        return (None, 0);
    }
    let max_rows = ((avail_h / 19.0).floor() as usize).max(1);
    let shown = rows.len().min(max_rows);
    let hidden = rows.len().saturating_sub(shown);
    let row_h = (avail_h / shown as f32).clamp(19.0, 26.0);
    let mut hovered = None;
    let mut y = content.top();
    for (d, kind) in rows.into_iter().take(shown) {
        let row = Rect::from_min_size(
            Pos2::new(content.left(), y),
            Vec2::new(content.width(), (row_h - 2.0).max(16.0)),
        );
        let resp = ui.interact(
            row,
            ui.scope_id().with(("topo-ledger", d.ip)),
            Sense::click(),
        );
        let is_hover = resp.hovered();
        if is_hover {
            hovered = Some(d);
        }
        let selected = state.selected_device == Some(d.ip);
        let dimmed = state.selected_device.is_some() && !selected;
        if selected {
            painter.rect_filled(row, CornerRadius::same(2), theme::alpha(theme::accent(), 20));
            painter.rect_stroke(row, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::accent(), 140)), StrokeKind::Inside);
        } else if is_hover {
            painter.rect_filled(row, CornerRadius::same(2), theme::alpha(theme::panel2(), 200));
        }
        let rcol = if d.online {
            theme::risk_color(d.risk_level)
        } else {
            theme::faint()
        };
        let rule = Rect::from_min_size(
            Pos2::new(row.left(), row.top() + 3.0),
            Vec2::new(2.0, (row.height() - 6.0).max(8.0)),
        );
        painter.rect_filled(
            rule,
            CornerRadius::ZERO,
            if dimmed { theme::alpha(rcol, 90) } else { rcol },
        );
        let rw = paint_rate_pair(
            painter,
            Pos2::new(row.right() - 4.0, row.center().y),
            true,
            d.down_mbps,
            d.up_mbps,
            9.0,
            dimmed,
        );
        let name = if kind.is_empty() {
            state.device_label(d)
        } else {
            format!("{} · {}", kind, state.device_label(d))
        };
        let nfont = theme::sans_md(10.5);
        let ncol = if selected || is_hover {
            theme::accent()
        } else if dimmed {
            theme::alpha(theme::dim(), 120)
        } else {
            theme::text()
        };
        painter.text(
            Pos2::new(row.left() + 10.0, row.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(painter, &name, &nfont, (content.width() - rw - 26.0).max(40.0)),
            nfont,
            ncol,
        );
        if resp.double_clicked() {
            state.inspect(d.ip);
        } else if resp.clicked() {
            state.selected_device = if selected { None } else { Some(d.ip) };
        }
        if is_hover {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if d.online {
            resp.on_hover_text(format!(
                "{} · {} · {} · risk {:.0} {}\nClick to focus · double-click to open",
                state.device_label(d),
                d.ip,
                if d.device_type.is_empty() {
                    "unknown"
                } else {
                    &d.device_type
                },
                d.risk,
                d.risk_level.label()
            ));
        }
        y += row_h;
    }
    (hovered, hidden)
}

fn draw_map(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    time: f64,
) {
    let content = w::panel_with_header(
        painter,
        rect,
        "Network map",
        Some(&format!(
            "{} devices · {}",
            snap.devices.len(),
            if state.paused { "paused" } else { "live flux" }
        )),
        theme::accent(),
    );
    if content.width() < 140.0 || content.height() < 90.0 {
        return;
    }
    if snap.devices.is_empty() {
        let c = content.center();
        painter.text(
            Pos2::new(c.x, c.y - 10.0),
            Align2::CENTER_CENTER,
            "No devices discovered yet",
            theme::sans_sb(11.5),
            theme::dim(),
        );
        painter.text(
            Pos2::new(c.x, c.y + 10.0),
            Align2::CENTER_CENTER,
            "Press S or choose Scan network to map your network",
            theme::sans(9.5),
            theme::faint(),
        );
        return;
    }

    let gw = snap.devices.iter().find(|d| d.is_gateway);
    let local = snap.devices.iter().find(|d| d.is_local);
    let mut others: Vec<&Device> = snap
        .devices
        .iter()
        .filter(|d| !d.is_local && !d.is_gateway)
        .collect();
    others.sort_by(|a, b| {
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
    let max_rate = snap
        .devices
        .iter()
        .map(|d| d.down_mbps + d.up_mbps)
        .fold(0.0f32, f32::max)
        .max(0.5);

    let search_active = !state.network_search.trim().is_empty();
    let query_copy = state.network_search.clone();
    let compact = content.width() < 330.0;
    let bottom = content.bottom();
    let focus_ip = state.selected_device;
    let mut hovered_node: Option<&Device> = None;
    let more: usize;
    if compact {
        let filtered_others: Vec<&Device> = others
            .iter()
            .copied()
            .filter(|d| matches_network_search(d, state, &query_copy))
            .collect();
        let (hovered, hidden) =
            draw_compact_topology(ui, painter, content, snap, state, gw, local, &filtered_others);
        hovered_node = hovered;
        more = hidden;
    } else {
    let footer_h = 28.0;
    let map_bottom = bottom - footer_h;
    let canvas_rect = Rect::from_min_max(content.min, Pos2::new(content.right(), map_bottom));
    let canvas_resp = ui.interact(canvas_rect, ui.scope_id().with("topo_pan_canvas"), Sense::drag());
    if canvas_resp.dragged() {
        let d = canvas_resp.drag_delta();
        let lim_x = content.width() * 0.75;
        let lim_y = canvas_rect.height() * 0.75;
        state.network_pan = Vec2::new(
            (state.network_pan.x + d.x).clamp(-lim_x, lim_x),
            (state.network_pan.y + d.y).clamp(-lim_y, lim_y),
        );
    }
    if canvas_resp.hovered() {
        let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll_y.abs() > 0.5 {
            state.network_zoom = clamp_zoom(state.network_zoom * (1.0 + scroll_y * 0.002));
        }
    }
    let zoom = clamp_zoom(state.network_zoom);
    let pan = state.network_pan;
    let map_center = canvas_rect.center();
    let xf = |p: Pos2| apply_map_transform(p, map_center, zoom, pan);
    let map_painter = painter.with_clip_rect(canvas_rect);
    let painter = &map_painter;
    let cx = content.center().x;
    let top = content.top();
    let col_off = (content.width() * 0.195).clamp(86.0, 128.0);
    let gw_y = top + 46.0;
    let gw_pos = gw.map(|_| xf(Pos2::new(cx, gw_y)));
    let y_start = top + 76.0;
    let y_end = (map_bottom - 22.0).max(y_start + 12.0);
    let local_y = (gw_y + (map_bottom - gw_y) * 0.48).clamp(gw_y + 42.0, (map_bottom - 48.0).max(gw_y + 42.0));
    let local_pos = local.map(|_| xf(Pos2::new(cx, local_y)));
    let rows_cap = ((y_end - y_start + 38.0) / 38.0).floor().clamp(2.0, 7.0) as usize;
    let max_others = rows_cap * 2;
    let shown = others.len().min(max_others);
    let rows = shown.div_ceil(2).max(1);
    more = others.len().saturating_sub(shown);
    let spacing = if rows > 1 {
        (y_end - y_start) / (rows - 1) as f32
    } else {
        0.0
    };
    let hub = gw_pos.or(local_pos);

    let mut positions: Vec<(Pos2, &Device, bool, bool)> = Vec::new();
    let mut pos_by_ip: HashMap<Ipv4Addr, Pos2> = HashMap::new();
    if let (Some(g), Some(pos)) = (gw, gw_pos) {
        positions.push((pos, g, false, true));
        pos_by_ip.insert(g.ip, pos);
    }
    if let (Some(l), Some(pos)) = (local, local_pos) {
        if let Some(gpos) = gw_pos {
            let dimmed = (focus_ip.is_some() && focus_ip != Some(l.ip) && gw.is_none_or(|g| focus_ip != Some(g.ip)))
                || (search_active && !matches_network_search(l, state, &query_copy));
            draw_edge_flow(painter, gpos, pos, 11.0, 11.0, l, max_rate, dimmed, state.paused, time, 0);
        }
        positions.push((pos, l, false, false));
        pos_by_ip.insert(l.ip, pos);
    }
    for (i, d) in others.iter().take(shown).enumerate() {
        let left_side = i % 2 == 0;
        let row = i / 2;
        let x = if left_side {
            cx - col_off
        } else {
            cx + col_off
        };
        let y = y_start + row as f32 * spacing;
        let pos = xf(Pos2::new(x, y));
        if let Some(hub_pos) = hub {
            let rate = d.down_mbps + d.up_mbps;
            let norm = (rate / max_rate).clamp(0.0, 1.0);
            let node_r = 5.5 + norm * 4.5;
            let dimmed = (focus_ip.is_some() && focus_ip != Some(d.ip) && gw.is_none_or(|g| focus_ip != Some(g.ip)))
                || (search_active && !matches_network_search(d, state, &query_copy));
            draw_edge_flow(painter, hub_pos, pos, 11.0, node_r + 3.0, d, max_rate, dimmed, state.paused, time, i + 1);
        }
        positions.push((pos, d, true, false));
        pos_by_ip.insert(d.ip, pos);
    }
    if state.network_show_lan_edges && !snap.lan_matrix.is_empty() {
        let gw_ip = gw.map(|g| g.ip);
        let edges = p2p_edges_for_nodes(&snap.lan_matrix, &pos_by_ip, gw_ip);
        let max_bytes = edges.iter().map(|(_, _, e)| e.bytes).max().unwrap_or(1).max(1);
        for (a, b, entry) in edges {
            let norm = (entry.bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            let dim_edge = focus_ip.is_some() && focus_ip != Some(entry.src_ip) && focus_ip != Some(entry.dst_ip);
            let alpha = if dim_edge { 35 } else { (75.0 + norm * 125.0) as u8 };
            painter.line_segment([a, b], Stroke::new(1.0 + norm * 1.6, theme::alpha(theme::info(), alpha)));
        }
    }

    let label_max = if compact {
        ((content.width() * 0.5) - col_off - 6.0).clamp(62.0, 88.0)
    } else {
        ((content.width() * 0.5) - col_off - 14.0).clamp(80.0, 148.0)
    };
    for (idx, (pos, d, is_side, is_gw)) in positions.iter().enumerate() {
        let rcol = if d.online {
            theme::risk_color(d.risk_level)
        } else {
            theme::faint()
        };
        let rate = d.down_mbps + d.up_mbps;
        let norm = (rate / max_rate).clamp(0.0, 1.0);
        let radius = if *is_gw || d.is_local {
            8.0
        } else {
            5.5 + norm * 4.5
        };
        let left_side = *is_side && pos.x < cx;
        let hit_extra = if spacing >= 34.0 { 19.0 } else { 14.0 };
        let maybe_rect = if left_side {
            Rect::from_min_max(
                Pos2::new(pos.x - label_max - 20.0, pos.y - hit_extra),
                Pos2::new(pos.x + radius + 8.0, pos.y + hit_extra),
            )
        } else if *is_side {
            Rect::from_min_max(
                Pos2::new(pos.x - radius - 8.0, pos.y - hit_extra),
                Pos2::new(pos.x + label_max + 20.0, pos.y + hit_extra),
            )
        } else {
            Rect::from_min_max(
                Pos2::new(pos.x - 78.0, pos.y - radius - 8.0),
                Pos2::new(pos.x + 78.0, pos.y + 32.0),
            )
        };
        let resp = ui.interact(
            maybe_rect,
            ui.scope_id().with(("topo", d.ip)),
            Sense::click(),
        );
        let hovered = resp.hovered();
        if hovered {
            hovered_node = Some(d);
        }
        if resp.clicked() {
            state.selected_device = Some(d.ip);
        }
        let selected = focus_ip == Some(d.ip);
        let search_miss = search_active && !matches_network_search(d, state, &query_copy);
        let dimmed = (focus_ip.is_some() && !selected) || search_miss;
        let name = state.device_label(d);
        let label_col = if selected || hovered {
            theme::accent()
        } else if dimmed {
            theme::alpha(theme::dim(), 110)
        } else {
            theme::text()
        };
        draw_topology_node(
            painter,
            *pos,
            radius,
            d,
            if dimmed {
                theme::alpha(rcol, 110)
            } else {
                rcol
            },
            hovered,
            selected,
            state.paused,
            time,
            idx as f32 * 0.7,
        );

        if *is_side {
            let sub = format!("↓ {}  ↑ {}", w::mbps(d.down_mbps), w::mbps(d.up_mbps));
            if left_side {
                painter.text(
                    Pos2::new(
                        pos.x - radius - 8.0,
                        if spacing >= 34.0 {
                            pos.y - 6.0
                        } else {
                            pos.y - 1.0
                        },
                    ),
                    Align2::RIGHT_CENTER,
                    w::fit_text(painter, &name, &theme::sans_sb(11.5), label_max),
                    theme::sans_sb(11.5),
                    label_col,
                );
                if spacing >= 34.0 {
                    painter.text(
                        Pos2::new(pos.x - radius - 8.0, pos.y + 9.0),
                        Align2::RIGHT_CENTER,
                        w::fit_text(painter, &sub, &theme::data(9.5), label_max),
                        theme::data(9.5),
                        if dimmed {
                            theme::alpha(theme::faint(), 120)
                        } else {
                            theme::faint()
                        },
                    );
                }
            } else {
                painter.text(
                    Pos2::new(
                        pos.x + radius + 8.0,
                        if spacing >= 34.0 {
                            pos.y - 6.0
                        } else {
                            pos.y - 1.0
                        },
                    ),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, &name, &theme::sans_sb(11.5), label_max),
                    theme::sans_sb(11.5),
                    label_col,
                );
                if spacing >= 34.0 {
                    painter.text(
                        Pos2::new(pos.x + radius + 8.0, pos.y + 9.0),
                        Align2::LEFT_CENTER,
                        w::fit_text(painter, &sub, &theme::data(9.5), label_max),
                        theme::data(9.5),
                        if dimmed {
                            theme::alpha(theme::faint(), 120)
                        } else {
                            theme::faint()
                        },
                    );
                }
            }
        } else if *is_gw {
            // Place gateway title & rates cleanly ABOVE the hub node so
            // fanning topology edges below never collide with its label.
            let sub = format!(
                "gateway · ↓ {} ↑ {}",
                w::mbps(d.down_mbps),
                w::mbps(d.up_mbps)
            );
            painter.text(
                Pos2::new(pos.x, pos.y - radius - 20.0),
                Align2::CENTER_BOTTOM,
                w::fit_text(painter, &name, &theme::sans_sb(11.5), 160.0),
                theme::sans_sb(11.5),
                label_col,
            );
            painter.text(
                Pos2::new(pos.x, pos.y - radius - 6.0),
                Align2::CENTER_BOTTOM,
                w::fit_text(painter, &sub, &theme::data(9.0), 186.0),
                theme::data(9.0),
                theme::faint(),
            );
        } else {
            let sub = format!(
                "this computer · ↓ {} ↑ {}",
                w::mbps(d.down_mbps),
                w::mbps(d.up_mbps)
            );
            painter.text(
                Pos2::new(pos.x, pos.y + radius + 7.0),
                Align2::CENTER_TOP,
                w::fit_text(painter, &name, &theme::sans_sb(11.5), 144.0),
                theme::sans_sb(11.5),
                label_col,
            );
            painter.text(
                Pos2::new(pos.x, pos.y + radius + 21.0),
                Align2::CENTER_TOP,
                w::fit_text(painter, &sub, &theme::data(9.0), 176.0),
                theme::data(9.0),
                theme::faint(),
            );
        }
        if resp.double_clicked() {
            state.inspect(d.ip);
        } else if resp.clicked() {
            state.selected_device = if state.selected_device == Some(d.ip) {
                None
            } else {
                Some(d.ip)
            };
        }
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if d.online {
            resp.on_hover_text(format!(
                "{} · {} · {} · risk {:.0} {}\nClick to focus · double-click to open",
                state.device_label(d),
                d.ip,
                d.device_type,
                d.risk,
                d.risk_level.label()
            ));
        }
    }

    }

    // Footer: legend or the focused device summary.
    let fy = bottom - 11.0;
    let detail_device =
        hovered_node.or_else(|| focus_ip.and_then(|ip| snap.devices.iter().find(|d| d.ip == ip)));
    if let Some(d) = detail_device {
        let name = state.device_label(d);
        let txt = format!(
            "{} · {} · {} · {}",
            name,
            d.ip,
            if d.device_type.is_empty() {
                "unknown"
            } else {
                &d.device_type
            },
            d.risk_level.label()
        );
        let font = theme::sans_md(10.5);
        let show_hint = !compact;
        let hint_reserve = if show_hint {
            w::measure(painter, "double-click opens", &theme::sans(10.0)) + 16.0
        } else {
            0.0
        };
        let fitted = w::fit_text(painter, &txt, &font, (content.width() - hint_reserve).max(80.0));
        painter.text(
            Pos2::new(content.left(), fy),
            Align2::LEFT_CENTER,
            fitted,
            font,
            theme::text(),
        );
        let hint = "double-click opens";
        let hw = w::measure(painter, hint, &theme::sans(10.0));
        if show_hint && content.right() - hw > content.left() + 200.0 {
            painter.text(
                Pos2::new(content.right(), fy),
                Align2::RIGHT_CENTER,
                hint,
                theme::sans(10.0),
                theme::faint(),
            );
        }
    } else {
        let mut fx = content.left();
        for (label, lvl) in [
            ("Ok", RiskLevel::Ok),
            ("Watch", RiskLevel::Watch),
            ("Suspicious", RiskLevel::Suspicious),
            ("Critical", RiskLevel::Critical),
        ] {
            let col = theme::risk_color(lvl);
            let lw = w::measure(painter, label, &theme::sans(10.0));
            painter.text(
                Pos2::new(fx, fy),
                Align2::LEFT_CENTER,
                label,
                theme::sans(10.0),
                col,
            );
            fx += lw + 12.0;
        }
        let hint = "width = traffic · click to focus";
        let hw = w::measure(painter, hint, &theme::sans(10.0));
        if content.right() - hw > fx + 8.0 {
            painter.text(
                Pos2::new(content.right(), fy),
                Align2::RIGHT_CENTER,
                hint,
                theme::sans(10.0),
                theme::faint(),
            );
        } else if more > 0 {
            let txt = format!("+{} more", more);
            let tw = w::measure(painter, &txt, &theme::sans(10.0));
            if content.right() - tw > fx + 4.0 {
                painter.text(
                    Pos2::new(content.right(), fy),
                    Align2::RIGHT_CENTER,
                    txt,
                    theme::sans(10.0),
                    theme::faint(),
                );
            }
        }
    }
}

fn draw_scan(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    _time: f64,
) {
    let running = snap.scan.running;
    let status_right = if running {
        "Running".to_owned()
    } else if let Some(t) = snap.scan.finished_unix {
        format!("{} ago", w::age_from(t, snap.now))
    } else {
        "Not scanned".to_owned()
    };
    let content = w::panel_with_header(
        painter,
        rect,
        "Scan network",
        Some(&status_right),
        if running { theme::accent() } else { theme::upload() },
    );
    if content.width() < 100.0 || content.height() < 50.0 {
        return;
    }
    let compact = content.width() < 220.0;
    let left = content.left();
    let top = content.top();
    let btn_w = if compact { 86.0 } else { 94.0 };
    let cancel_w = if compact { 56.0 } else { 62.0 };
    let btn = Rect::from_min_size(Pos2::new(left, top), Vec2::new(btn_w, 30.0));
    let resp = ui.interact(
        btn,
        ui.scope_id().with("scan-now-btn"),
        if running {
            Sense::hover()
        } else {
            Sense::click()
        },
    );
    let hovered = resp.hovered() && !running;
    if running {
        painter.rect_filled(btn, CornerRadius::same(2), theme::panel2());
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::border()),
            StrokeKind::Inside,
        );
        painter.rect_filled(
            Rect::from_min_size(btn.min, Vec2::new(3.0, btn.height())),
            CornerRadius::ZERO,
            theme::accent(),
        );
        painter.text(
            btn.center(),
            Align2::CENTER_CENTER,
            "Scanning…",
            theme::sans_md(11.0),
            theme::dim(),
        );
        // Cancel control while a scan is running.
        let cancel = Rect::from_min_size(
            Pos2::new(btn.right() + 8.0, top),
            Vec2::new(cancel_w, 30.0),
        );
        let cresp = ui.interact(
            cancel,
            ui.scope_id().with("scan-cancel-btn"),
            Sense::click(),
        );
        let chov = cresp.hovered();
        painter.rect_filled(
            cancel,
            CornerRadius::same(2),
            if chov {
                theme::alpha(theme::critical(), 40)
            } else {
                theme::panel()
            },
        );
        painter.rect_stroke(
            cancel,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::alpha(theme::critical(), 170)),
            StrokeKind::Inside,
        );
        painter.text(
            cancel.center(),
            Align2::CENTER_CENTER,
            "Cancel",
            theme::sans_md(11.0),
            if chov { theme::text() } else { theme::critical() },
        );
        if cresp.clicked() {
            backend.cancel_scan();
            state.toast("Cancelling scan…");
        }
        if chov {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    } else {
        painter.rect_filled(
            btn,
            CornerRadius::same(2),
            if hovered {
                theme::accent()
            } else {
                theme::alpha(theme::accent(), 18)
            },
        );
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(
                1.0,
                theme::alpha(theme::accent(), if hovered { 255 } else { 155 }),
            ),
            StrokeKind::Inside,
        );
        painter.text(
            btn.center(),
            Align2::CENTER_CENTER,
            "Scan now",
            theme::sans_md(11.5),
            if hovered { theme::on_accent() } else { theme::accent() },
        );
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.clicked() {
            backend.request_scan();
            state.toast("Network scan started");
        }
    }

    let sx = if running {
        btn.right() + 8.0 + cancel_w + 8.0
    } else {
        btn.right() + if compact { 10.0 } else { 12.0 }
    };
    let max_w = (content.right() - sx).max(0.0);
    let (status, scol) = if running {
        (
            "Mapping subnets, ports and services…".to_owned(),
            theme::dim(),
        )
    } else if let Some(err) = &snap.scan.last_error {
        (err.clone(), theme::critical())
    } else if snap.scan.finished_unix.is_some() {
        (
            format!(
                "{} hosts · {:.1}s",
                snap.scan.hosts_found,
                snap.scan.duration_ms as f64 / 1000.0
            ),
            theme::text(),
        )
    } else {
        ("Not scanned yet".to_owned(), theme::dim())
    };
    if max_w > 48.0 {
        painter.text(
            Pos2::new(sx, btn.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(
                painter,
                &status,
                &theme::sans(if compact { 10.5 } else { 11.0 }),
                max_w,
            ),
            theme::sans(if compact { 10.5 } else { 11.0 }),
            scol,
        );
    }

    let mut y = top + 44.0;
    let max_bottom = content.bottom();
    if y + 14.0 <= max_bottom {
        w::caption(painter, Pos2::new(left, y), "Subnets", theme::faint());
        y += 19.0;
        if snap.scan.subnets.is_empty() {
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                w::fit_text(
                    painter,
                    "Detected from active interfaces on scan",
                    &theme::sans(11.0),
                    content.width(),
                ),
                theme::sans(11.0),
                theme::faint(),
            );
        } else {
            let mut x = left;
            let mut sy = y;
            let sub_font = theme::data(if compact { 10.5 } else { 11.0 });
            for s in &snap.scan.subnets {
                let tw = w::measure(painter, s, &sub_font).min(content.width());
                if x + tw > content.right() + 0.5 {
                    if compact && x > left {
                        x = left;
                        sy += 17.0;
                    } else {
                        break;
                    }
                }
                if sy + 14.0 > max_bottom {
                    break;
                }
                painter.text(
                    Pos2::new(x, sy),
                    Align2::LEFT_TOP,
                    w::fit_text(painter, s, &sub_font, content.width()),
                    sub_font.clone(),
                    theme::text(),
                );
                x += tw + 16.0;
            }
            y = sy + 22.0;
            if y + 14.0 <= max_bottom {
                let methods = if snap.scan.notes.is_empty() {
                    format!("{} hosts discovered", snap.scan.hosts_found)
                } else {
                    format!("{} scan notes · see Discovery below", snap.scan.notes.len())
                };
                painter.text(
                    Pos2::new(left, y),
                    Align2::LEFT_TOP,
                    w::fit_text(painter, &methods, &theme::sans(11.0), content.width()),
                    theme::sans(11.0),
                    theme::faint(),
                );
            }
        }
    }
}

fn draw_ml(painter: &egui::Painter, rect: Rect, snap: &Snapshot, ml_rate: f32) {
    let ml = &snap.ml;
    let content = w::panel_with_header(painter, rect, "ML engine", None, theme::dns());
    if content.width() < 100.0 || content.height() < 50.0 {
        return;
    }
    let compact = content.width() < 260.0;
    let left = content.left();
    let right = content.right();
    let top = content.top();

    let rate_txt = if ml_rate > 0.5 {
        w::compact_count(ml_rate.round() as u64)
    } else {
        "—".to_owned()
    };
    let rate_font = theme::display(if compact { 22.0 } else { 24.0 });
    let rate_w = w::measure(painter, &rate_txt, &rate_font);
    painter.text(
        Pos2::new(left, top),
        Align2::LEFT_TOP,
        &rate_txt,
        rate_font.clone(),
        theme::dns(),
    );
    if compact {
        painter.text(
            Pos2::new(left + rate_w + 6.0, top + 11.0),
            Align2::LEFT_TOP,
            "inferences/s",
            theme::sans(10.0),
            theme::faint(),
        );
        if ml.simd_enabled {
            let tag = "AVX2";
            let tw = w::measure(painter, tag, &theme::data(9.0));
            if left + rate_w + 6.0 + 70.0 < right - tw {
                painter.text(
                    Pos2::new(right, top + 12.0),
                    Align2::RIGHT_TOP,
                    tag,
                    theme::data(9.0),
                    theme::faint(),
                );
            }
        }
    } else {
        painter.text(
            Pos2::new(left + rate_w + 8.0, top + 13.0),
            Align2::LEFT_TOP,
            "inferences per second",
            theme::sans(11.0),
            theme::faint(),
        );
    }

    let mut y = top + if compact { 29.0 } else { 40.0 };
    let models = [
        ("Flow classifier", ml.flow_trees, ml.flow_train_acc, theme::accent()),
        (
            "Device fingerprint",
            ml.device_trees,
            ml.device_train_acc,
            theme::upload(),
        ),
    ];
    if compact {
        let row_h = 17.0;
        for (name, trees, acc, _col) in models {
            if y + row_h > content.bottom() {
                break;
            }
            let meta = format!("{} trees · {:.0}%", trees, (acc * 100.0).clamp(0.0, 100.0));
            let meta_font = theme::sans(9.5);
            let mw = w::measure(painter, &meta, &meta_font);
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                w::fit_text(
                    painter,
                    name,
                    &theme::sans_md(10.5),
                    (content.width() - mw - 8.0).max(40.0),
                ),
                theme::sans_md(10.5),
                theme::text(),
            );
            painter.text(
                Pos2::new(right, y),
                Align2::RIGHT_TOP,
                meta,
                meta_font,
                theme::faint(),
            );
            y += row_h;
        }
    } else {
        let row_h = 21.0;
        for (name, trees, acc, _col) in models {
            if y + row_h > content.bottom() {
                break;
            }
            let meta = format!(
                "{} · {} trees · {:.0}% fit",
                name,
                trees,
                (acc * 100.0).clamp(0.0, 100.0)
            );
            painter.text(
                Pos2::new(left, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, &meta, &theme::sans(11.5), content.width() - 4.0),
                theme::sans(11.5),
                theme::text(),
            );
            y += row_h;
        }
    }
    if y + 14.0 <= content.bottom() {
        let stats = if compact {
            format!(
                "{} flow · {} dev · {} weak",
                w::compact_count(ml.flow_infers),
                w::compact_count(ml.device_infers),
                w::compact_count(ml.weak_labels),
            )
        } else {
            format!(
                "{} flow · {} device · {} weak · {}",
                w::compact_count(ml.flow_infers),
                w::compact_count(ml.device_infers),
                w::compact_count(ml.weak_labels),
                if ml.simd_enabled { "AVX2" } else { "scalar" },
            )
        };
        let stats_font = theme::sans(if compact { 10.0 } else { 10.5 });
        painter.text(
            Pos2::new(left, y),
            Align2::LEFT_TOP,
            w::fit_text(painter, &stats, &stats_font, content.width()),
            stats_font,
            theme::faint(),
        );
        if compact {
            y += 14.0;
        }
    }

    let mut classes: Vec<&np_core::model::ClassTotal> =
        snap.class_totals.iter().filter(|c| c.bytes > 0).collect();
    classes.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.label.cmp(&b.label)));
    if compact {
        let row_h = 16.0;
        let caption_y = y + 2.0;
        let list_top = y + 16.0;
        if !classes.is_empty() && list_top + row_h <= content.bottom() {
            w::caption(
                painter,
                Pos2::new(left, caption_y),
                "Top classes by traffic",
                theme::faint(),
            );
            let max_rows = (((content.bottom() - list_top) / row_h).floor() as usize)
                .clamp(1, 8)
                .min(classes.len());
            if max_rows < classes.len() {
                let hidden_txt = format!("+{} more", classes.len() - max_rows);
                painter.text(
                    Pos2::new(right, caption_y),
                    Align2::RIGHT_TOP,
                    hidden_txt,
                    theme::sans(9.5),
                    theme::faint(),
                );
            }
            let max_bytes = classes.first().map(|c| c.bytes).unwrap_or(1).max(1);
            for (idx, c) in classes.iter().take(max_rows).enumerate() {
                let cy = list_top + idx as f32 * row_h;
                let value = format!(
                    "{} · {} Mbps",
                    w::human_bytes(c.bytes),
                    w::mbps(c.rate_mbps)
                );
                let vfont = theme::data(9.0);
                let vw = w::measure(painter, &value, &vfont);
                let col = theme::class_color(&c.label);
                painter.text(
                    Pos2::new(left, cy),
                    Align2::LEFT_TOP,
                    w::fit_text(
                        painter,
                        &c.label,
                        &theme::sans(10.5),
                        (content.width() - vw - 8.0).max(30.0),
                    ),
                    theme::sans(10.5),
                    theme::dim(),
                );
                painter.text(
                    Pos2::new(right, cy),
                    Align2::RIGHT_TOP,
                    value,
                    vfont,
                    theme::faint(),
                );
                let track = Rect::from_min_size(
                    Pos2::new(left, cy + 12.0),
                    Vec2::new(content.width(), 2.0),
                );
                painter.rect_filled(track, CornerRadius::ZERO, theme::alpha(theme::grid(), 230));
                let frac = (c.bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
                if frac > 0.0 {
                    let fill = Rect::from_min_size(
                        track.min,
                        Vec2::new((track.width() * frac).max(2.0), track.height()),
                    );
                    painter.rect_filled(fill, CornerRadius::ZERO, col);
                }
            }
        }
        return;
    }

    let row_h = 19.0;
    let list_top = y + 36.0;
    if !classes.is_empty() && list_top + row_h <= content.bottom() {
        w::caption(
            painter,
            Pos2::new(left, y + 22.0),
            "Top classes by traffic",
            theme::faint(),
        );
        let max_rows = (((content.bottom() - list_top) / row_h).floor() as usize)
            .clamp(1, 8)
            .min(classes.len());
        let max_bytes = classes.first().map(|c| c.bytes).unwrap_or(1).max(1);
        let bar_x0 = left + 82.0;
        let bar_x1 = (right - 134.0).max(bar_x0 + 30.0);
        for (idx, c) in classes.iter().take(max_rows).enumerate() {
            let cy = list_top + idx as f32 * row_h;
            let col = theme::class_color(&c.label);
            painter.text(
                Pos2::new(left, cy),
                Align2::LEFT_TOP,
                w::fit_text(painter, &c.label, &theme::sans(11.0), bar_x0 - left - 8.0),
                theme::sans(11.0),
                theme::dim(),
            );
            let track = Rect::from_min_size(
                Pos2::new(bar_x0, cy + 5.0),
                Vec2::new((bar_x1 - bar_x0).max(12.0), 5.0),
            );
            painter.rect_filled(track, CornerRadius::ZERO, theme::alpha(theme::grid(), 230));
            let frac = (c.bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            if frac > 0.0 {
                let fill = Rect::from_min_size(
                    track.min,
                    Vec2::new((track.width() * frac).max(2.0), track.height()),
                );
                painter.rect_filled(fill, CornerRadius::ZERO, col);
            }
            painter.text(
                Pos2::new(right, cy),
                Align2::RIGHT_TOP,
                format!(
                    "{} · {} Mbps",
                    w::human_bytes(c.bytes),
                    w::mbps(c.rate_mbps)
                ),
                theme::data(10.0),
                theme::dim(),
            );
        }
    }
}

fn draw_discovery(painter: &egui::Painter, rect: Rect, snap: &Snapshot, state: &UiState) {
    let content = w::panel_with_header(
        painter,
        rect,
        "Discovery & destinations",
        Some(&format!(
            "{} {} · {} {}",
            snap.scan.hosts_found,
            if snap.scan.hosts_found == 1 { "host" } else { "hosts" },
            snap.scan.subnets.len(),
            if snap.scan.subnets.len() == 1 { "subnet" } else { "subnets" },
        )),
        theme::file(),
    );
    if content.width() < 160.0 || content.height() < 40.0 {
        return;
    }
    let compact = content.width() < 720.0;
    let gap = if compact { 14.0 } else { 18.0 };
    let avail = (content.width() - gap * 3.0).max(60.0);
    let (col_ws, cols) = if compact {
        let weights = [0.22f32, 0.31, 0.27, 0.20];
        let mut x = content.left();
        let mut ws = [0.0f32; 4];
        let mut xs = [0.0f32; 4];
        for i in 0..4 {
            ws[i] = avail * weights[i];
            xs[i] = x;
            x += ws[i] + gap;
        }
        (ws, xs)
    } else {
        let w = (avail / 4.0).max(80.0);
        (
            [w; 4],
            [
                content.left(),
                content.left() + w + gap,
                content.left() + (w + gap) * 2.0,
                content.left() + (w + gap) * 3.0,
            ],
        )
    };
    let top = content.top();
    let bottom = content.bottom();
    let row_step = if compact { 16.5 } else { 20.0 };
    let first_y = top + if compact { 19.0 } else { 22.0 };

    // Col 1: subnets
    w::caption(
        painter,
        Pos2::new(cols[0], top),
        "Local subnets",
        theme::faint(),
    );
    let mut y = first_y;
    if snap.scan.subnets.is_empty() {
        painter.text(
            Pos2::new(cols[0], y),
            Align2::LEFT_TOP,
            w::fit_text(painter, "None scanned yet", &theme::sans(11.0), col_ws[0]),
            theme::sans(11.0),
            theme::faint(),
        );
    } else {
        for s in snap.scan.subnets.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            painter.text(
                Pos2::new(cols[0], y),
                Align2::LEFT_TOP,
                w::fit_text(painter, s, &theme::data(10.5), col_ws[0]),
                theme::data(10.5),
                theme::text(),
            );
            y += row_step;
        }
    }

    // Col 2: top destinations by traffic.
    w::caption(
        painter,
        Pos2::new(cols[1], top),
        "Top destinations",
        theme::faint(),
    );
    let mut peers: BTreeMap<(String, String), (u64, String)> = BTreeMap::new();
    for f in &snap.flows {
        if f.own_scan || f.scan_like {
            continue;
        }
        let label = if f.peer_label.is_empty() {
            f.peer_ip.to_string()
        } else {
            format!("{} · {}", f.peer_label, f.peer_ip)
        };
        let e = peers
            .entry((label.clone(), f.peer_ip.to_string()))
            .or_insert((0, f.class_label.clone()));
        e.0 += f.bytes;
    }
    let mut peers: Vec<(String, u64, String)> = peers
        .into_iter()
        .map(|((label, _ip), (bytes, class))| (label, bytes, class))
        .collect();
    peers.sort_by_key(|b| std::cmp::Reverse(b.1));
    y = first_y;
    if peers.is_empty() {
        painter.text(
            Pos2::new(cols[1], y),
            Align2::LEFT_TOP,
            w::fit_text(painter, "No flows yet", &theme::sans(11.0), col_ws[1]),
            theme::sans(11.0),
            theme::faint(),
        );
    } else {
        let max_peers = if compact { 4 } else { 5 };
        for (label, bytes, _class) in peers.iter().take(max_peers) {
            if y + 16.0 > bottom {
                break;
            }
            let display = if compact {
                label.split(" · ").next().unwrap_or(label)
            } else {
                label.as_str()
            };
            let bytes_txt = w::human_bytes(*bytes);
            let bw = w::measure(painter, &bytes_txt, &theme::sans(10.0));
            painter.text(
                Pos2::new(cols[1], y),
                Align2::LEFT_TOP,
                w::fit_text(
                    painter,
                    display,
                    &theme::sans(11.0),
                    (col_ws[1] - bw - 8.0).max(30.0),
                ),
                theme::sans(11.0),
                theme::dim(),
            );
            painter.text(
                Pos2::new(cols[1] + col_ws[1], y),
                Align2::RIGHT_TOP,
                bytes_txt,
                theme::data(10.0),
                theme::faint(),
            );
            y += row_step;
        }
    }

    // Col 3: notes / errors.
    w::caption(painter, Pos2::new(cols[2], top), "Scan notes", theme::faint());
    y = first_y;
    if snap.scan.notes.is_empty() && snap.scan.last_error.is_none() {
        painter.text(
            Pos2::new(cols[2], y),
            Align2::LEFT_TOP,
            w::fit_text(
                painter,
                "Run a scan to refresh discovery and services",
                &theme::sans(11.0),
                col_ws[2],
            ),
            theme::sans(11.0),
            theme::faint(),
        );
    } else {
        if let Some(err) = &snap.scan.last_error {
            painter.text(
                Pos2::new(cols[2], y),
                Align2::LEFT_TOP,
                w::fit_text(painter, err, &theme::sans(11.0), col_ws[2]),
                theme::sans(11.0),
                theme::critical(),
            );
            y += 20.0;
        }
        let mut hidden_notes = 0usize;
        for (idx, note) in snap.scan.notes.iter().enumerate() {
            if idx >= 4 || y + 12.0 > bottom {
                hidden_notes = snap.scan.notes.len().saturating_sub(idx);
                break;
            }
            let note_lines = w::wrap_two_lines(painter, note, &theme::sans(11.0), col_ws[2]);
            let max_lines = if y + 27.0 <= bottom { 2 } else { 1 };
            let mut drawn = 0usize;
            for line in note_lines.iter().take(max_lines) {
                if y + 12.0 > bottom {
                    break;
                }
                painter.text(
                    Pos2::new(cols[2], y),
                    Align2::LEFT_TOP,
                    line,
                    theme::sans(11.0),
                    theme::dim(),
                );
                y += 13.0;
                drawn += 1;
            }
            if drawn == 0 {
                hidden_notes = snap.scan.notes.len().saturating_sub(idx);
                break;
            }
            let _ = drawn;
            y += 3.0;
        }
        if hidden_notes > 0 && y + 12.0 <= bottom {
            painter.text(
                Pos2::new(cols[2], y),
                Align2::LEFT_TOP,
                w::fit_text(
                    painter,
                    &format!("+{hidden_notes} more notes"),
                    &theme::sans(10.5),
                    col_ws[2],
                ),
                theme::sans(10.5),
                theme::faint(),
            );
        }
    }

    // Col 4: discovery methods.
    w::caption(
        painter,
        Pos2::new(cols[3], top),
        "Discovered via",
        theme::faint(),
    );
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for d in &snap.devices {
        if d.discovered_by.is_empty() {
            *counts.entry("traffic".to_owned()).or_insert(0) += 1;
        } else {
            for m in &d.discovered_by {
                *counts.entry(m.clone()).or_insert(0) += 1;
            }
        }
    }
    let mut items: Vec<(String, u32)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    y = first_y;
    if !items.is_empty() {
        let max_items = if !snap.interfaces.is_empty() {
            1
        } else if compact {
            2
        } else {
            3
        };
        for (method, count) in items.iter().take(max_items) {
            if y + 15.0 > bottom {
                break;
            }
            let label = format!("{} × {}", method, count);
            painter.text(
                Pos2::new(cols[3], y),
                Align2::LEFT_TOP,
                w::fit_text(painter, &label, &theme::sans(10.5), col_ws[3]),
                theme::sans(10.5),
                theme::dim(),
            );
            y += row_step.min(16.0);
        }
    }
    let iface_hdr_h = if compact { 14.0 } else { 16.0 };
    if !snap.interfaces.is_empty() && y + 2.0 + iface_hdr_h + 14.0 <= bottom {
        y += 2.0;
        w::caption(painter, Pos2::new(cols[3], y), "Interfaces", theme::faint());
        y += iface_hdr_h;
        for iface in snap.interfaces.iter().take(3) {
            if y + 15.0 > bottom {
                break;
            }
            let drops = iface.rx_dropped + iface.tx_dropped;
            let errs = iface.rx_errors + iface.tx_errors;
            let state_lbl = if iface.is_up { "up" } else { "down" };
            let row = if !iface.is_up {
                format!("{} down", iface.name)
            } else if drops > 0 || errs > 0 {
                format!(
                    "{} {state_lbl} · ↓{} ↑{} Mbps · {drops} drop · {errs} err",
                    iface.name,
                    w::mbps(iface.rx_mbps),
                    w::mbps(iface.tx_mbps)
                )
            } else {
                format!(
                    "{} {state_lbl} · ↓{} ↑{} Mbps",
                    iface.name,
                    w::mbps(iface.rx_mbps),
                    w::mbps(iface.tx_mbps)
                )
            };
            let col = if !iface.is_up {
                theme::faint()
            } else if drops > 0 {
                theme::warn()
            } else {
                theme::ok()
            };
            painter.text(
                Pos2::new(cols[3], y),
                Align2::LEFT_TOP,
                w::fit_text(painter, &row, &theme::data(10.0), col_ws[3]),
                theme::data(10.0),
                col,
            );
            y += row_step;
        }
    }
    let _ = state;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Backend;
    use crate::preview::PreviewBackend;

    #[test]
    fn topology_helpers_stay_in_gamut() {
        let a = Color32::from_rgb(10, 20, 30);
        let b = Color32::from_rgb(110, 220, 230);
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
        assert_eq!(mix(a, b, 2.0), b);
    }

    #[test]
    fn demo_snapshot_has_at_least_one_node_per_role() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        assert!(snap.devices.iter().any(|d| d.is_gateway));
        assert!(snap.devices.iter().any(|d| d.is_local));
        assert!(
            snap.devices
                .iter()
                .filter(|d| !d.is_gateway && !d.is_local)
                .count()
                >= 4
        );
    }

    #[test]
    fn network_search_zoom_and_p2p_edges_behave_cleanly() {
        let snap = PreviewBackend::new().snapshot();
        let mut state = UiState::default();
        assert!(!has_network_filters(&state));
        assert_eq!(clamp_zoom(0.1), MIN_ZOOM);
        assert_eq!(clamp_zoom(9.0), MAX_ZOOM);
        assert_eq!(clamp_zoom(f32::NAN), 1.0);
        state.network_zoom = 1.4;
        assert!(has_network_filters(&state));
        let first = &snap.devices[0];
        assert!(matches_network_search(first, &state, &first.ip.to_string()));
        assert!(!matches_network_search(first, &state, "zzz-never-matches"));
        let mut map = HashMap::new();
        for (i, d) in snap.devices.iter().enumerate() {
            map.insert(d.ip, Pos2::new(i as f32 * 20.0, 50.0));
        }
        let gw = snap.devices.iter().find(|d| d.is_gateway).map(|d| d.ip);
        let edges = p2p_edges_for_nodes(&snap.lan_matrix, &map, gw);
        assert!(edges.iter().all(|(_, _, e)| Some(e.src_ip) != gw && Some(e.dst_ip) != gw));
    }
}
