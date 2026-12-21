use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, Backend, UiState};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2,
};
use np_core::model::{Device, RiskLevel, Snapshot};
use std::collections::BTreeMap;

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
    let gap = 24.0;
    let bottom_h = (area.height() * 0.25).clamp(126.0, 160.0);
    let top_h = (area.height() - bottom_h - gap).max(180.0);
    let bottom_top = area.top() + top_h + gap;
    let bottom_h = (area.bottom() - bottom_top).max(60.0);
    let left_w = (area.width() * 0.62).floor();
    let right_w = area.width() - left_w - gap;

    let map_rect = Rect::from_min_size(area.min, Vec2::new(left_w, top_h));
    let right_x = area.left() + left_w + gap;
    let scan_h = (top_h * 0.30).clamp(132.0, 148.0);
    let scan_rect = Rect::from_min_size(Pos2::new(right_x, area.top()), Vec2::new(right_w, scan_h));
    let ml_rect = Rect::from_min_size(
        Pos2::new(right_x, area.top() + scan_h + gap),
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

#[allow(clippy::too_many_arguments)] // 9 positional draw params kept flat for hot-loop clarity
fn draw_topology_node(
    painter: &egui::Painter,
    pos: Pos2,
    radius: f32,
    d: &Device,
    rcol: Color32,
    hovered: bool,
    selected: bool,
    time: f64,
    phase: f32,
) {
    // Risk halo pulses around flagged devices.
    if d.online && matches!(d.risk_level, RiskLevel::Suspicious | RiskLevel::Critical) {
        let pulse = 0.5 + 0.5 * ((time * 2.4 + phase as f64) as f32).sin();
        painter.circle_stroke(
            pos,
            radius + 4.0 + pulse * 2.5,
            Stroke::new(1.0, theme::alpha(rcol, (45.0 + pulse * 55.0) as u8)),
        );
        painter.circle_filled(
            pos,
            radius + 1.5,
            theme::alpha(rcol, (12.0 + pulse * 12.0) as u8),
        );
    }
    if selected {
        painter.circle_stroke(
            pos,
            radius + 5.5,
            Stroke::new(1.3, theme::alpha(theme::CYAN, 190)),
        );
        painter.circle_stroke(
            pos,
            radius + 8.5,
            Stroke::new(1.0, theme::alpha(theme::CYAN, 70)),
        );
    } else if hovered {
        painter.circle_stroke(pos, radius + 4.5, Stroke::new(1.0, theme::alpha(rcol, 170)));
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
            theme::alpha(theme::PANEL2, 230)
        },
    );
    painter.circle_stroke(pos, radius, Stroke::new(1.7, rcol));
    if !d.online {
        return;
    }
    // Small device-type glyph inside the node.
    let g = theme::DEEP;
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
            "{} devices · traffic-weighted",
            snap.devices.len()
        )),
        theme::CYAN,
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
            theme::DIM,
        );
        painter.text(
            Pos2::new(c.x, c.y + 10.0),
            Align2::CENTER_CENTER,
            "Press S or choose Scan network to map your network",
            theme::sans(9.5),
            theme::FAINT,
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

    let cx = content.center().x;
    let top = content.top();
    let bottom = content.bottom();
    let footer_h = 24.0;
    let map_bottom = bottom - footer_h;
    let h = (map_bottom - top).max(80.0);
    let col_off = (content.width() * 0.275).clamp(104.0, 210.0);
    let gw_pos = gw.map(|_| Pos2::new(cx, top + 20.0));
    let local_pos = local.map(|_| Pos2::new(cx, top + h * 0.48));
    let rows_cap = ((h - 84.0) / 39.0).floor().clamp(2.0, 7.0) as usize;
    let max_others = rows_cap * 2;
    let shown = others.len().min(max_others);
    let rows = shown.div_ceil(2).max(1);
    let y_start = top + 62.0;
    let y_end = (map_bottom - 24.0).max(y_start + 10.0);
    let spacing = if rows > 1 {
        (y_end - y_start) / (rows - 1) as f32
    } else {
        0.0
    };
    let hub = gw_pos.or(local_pos);
    let focus_ip = state.selected_device;

    let mut positions: Vec<(Pos2, &Device, bool, bool)> = Vec::new();
    if let (Some(g), Some(pos)) = (gw, gw_pos) {
        positions.push((pos, g, false, true));
    }
    if let (Some(l), Some(pos)) = (local, local_pos) {
        if let Some(gpos) = gw_pos {
            // Gateway ↔ this computer link, weighted by this host's current rate.
            let rate = (l.down_mbps + l.up_mbps).max(0.0);
            let norm = (rate / max_rate).clamp(0.0, 1.0);
            let col = if l.down_mbps >= l.up_mbps {
                theme::CYAN
            } else {
                theme::MAGENTA
            };
            let dimmed = focus_ip.is_some() && focus_ip != Some(l.ip);
            let base_alpha = if dimmed { 0.25 } else { 1.0 };
            painter.line_segment(
                [gpos, pos],
                Stroke::new(
                    1.0 + norm * 1.8,
                    theme::alpha(col, (65.0 + norm * 90.0) as u8 * base_alpha as u8 ),
                ),
            );
            let t = ((time * (0.35 + norm as f64 * 0.9)) % 1.0) as f32;
            let p = Pos2::new(gpos.x + (pos.x - gpos.x) * t, gpos.y + (pos.y - gpos.y) * t);
            painter.circle_filled(p, 1.6, theme::alpha(col, (200.0 * base_alpha) as u8));
        }
        positions.push((pos, l, false, false));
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
        let pos = Pos2::new(x, y);
        let is_hovered = false;
        let _ = is_hovered;
        if let Some(hub_pos) = hub {
            let rate = d.down_mbps + d.up_mbps;
            let norm = (rate / max_rate).clamp(0.0, 1.0);
            let down_wins = d.down_mbps >= d.up_mbps;
            let col = if down_wins {
                theme::CYAN
            } else {
                theme::MAGENTA
            };
            let dimmed = focus_ip.is_some() && focus_ip != Some(d.ip);
            let alpha_scale = if dimmed { 0.22 } else { 1.0 };
            let width = 0.7 + norm * 2.6;
            let base_alpha = (55.0 + norm * 135.0).clamp(0.0, 255.0) * alpha_scale;
            painter.line_segment(
                [hub_pos, pos],
                Stroke::new(width, theme::alpha(col, base_alpha as u8)),
            );
            // Animated packet pulse(s) travelling in the dominant direction.
            if d.online {
                let dots = 1 + (norm * 2.2) as usize;
                let speed = 0.22 + norm as f64 * 0.65;
                for k in 0..dots {
                    let mut t = ((time * speed + k as f64 * 0.37 + i as f64 * 0.19) % 1.0) as f32;
                    if down_wins {
                        // hub -> device (download)
                    } else {
                        t = 1.0 - t;
                    }
                    let p = Pos2::new(
                        hub_pos.x + (pos.x - hub_pos.x) * t,
                        hub_pos.y + (pos.y - hub_pos.y) * t,
                    );
                    painter.circle_filled(
                        p,
                        1.4 + norm * 0.8,
                        theme::alpha(col, (225.0 * alpha_scale) as u8),
                    );
                }
            }
        }
        positions.push((pos, d, true, false));
    }

    let more = others.len().saturating_sub(shown);
    let label_max = ((content.width() * 0.5) - col_off - 22.0).clamp(52.0, 118.0);
    let mut hovered_node: Option<&Device> = None;

    for (idx, (pos, d, is_side, is_gw)) in positions.iter().enumerate() {
        let rcol = if d.online {
            theme::risk_color(d.risk_level)
        } else {
            theme::FAINT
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
        let selected = focus_ip == Some(d.ip);
        let dimmed = focus_ip.is_some() && !selected;
        let name = state.device_label(d);
        let label_col = if selected || hovered {
            theme::CYAN
        } else if dimmed {
            theme::alpha(theme::DIM, 110)
        } else {
            theme::TEXT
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
                            theme::alpha(theme::FAINT, 120)
                        } else {
                            theme::FAINT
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
                            theme::alpha(theme::FAINT, 120)
                        } else {
                            theme::FAINT
                        },
                    );
                }
            }
        } else {
            let sub = if *is_gw {
                format!(
                    "gateway · ↓ {} ↑ {}",
                    w::mbps(d.down_mbps),
                    w::mbps(d.up_mbps)
                )
            } else {
                format!(
                    "this computer · ↓ {} ↑ {}",
                    w::mbps(d.down_mbps),
                    w::mbps(d.up_mbps)
                )
            };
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
                w::fit_text(painter, &sub, &theme::sans(9.5), 170.0),
                theme::sans(9.5),
                theme::FAINT,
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
        let fitted = w::fit_text(painter, &txt, &font, content.width() - 150.0);
        painter.text(
            Pos2::new(content.left(), fy),
            Align2::LEFT_CENTER,
            fitted,
            font,
            theme::TEXT,
        );
        let hint = "double-click opens";
        let hw = w::measure(painter, hint, &theme::sans(10.0));
        if content.right() - hw > content.left() + 200.0 {
            painter.text(
                Pos2::new(content.right(), fy),
                Align2::RIGHT_CENTER,
                hint,
                theme::sans(10.0),
                theme::FAINT,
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
            status_dot(painter, Pos2::new(fx + 4.0, fy), col, false);
            let lw = w::measure(painter, label, &theme::sans(10.0));
            painter.text(
                Pos2::new(fx + 12.0, fy),
                Align2::LEFT_CENTER,
                label,
                theme::sans(10.0),
                theme::FAINT,
            );
            fx += 12.0 + lw + 12.0;
        }
        let hint = "width = traffic · click to focus";
        let hw = w::measure(painter, hint, &theme::sans(10.0));
        if content.right() - hw > fx + 8.0 {
            painter.text(
                Pos2::new(content.right(), fy),
                Align2::RIGHT_CENTER,
                hint,
                theme::sans(10.0),
                theme::FAINT,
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
                    theme::FAINT,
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
    time: f64,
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
        if running { theme::CYAN } else { theme::MAGENTA },
    );
    if content.width() < 100.0 || content.height() < 50.0 {
        return;
    }
    let left = content.left();
    let top = content.top();
    let btn = Rect::from_min_size(Pos2::new(left, top), Vec2::new(94.0, 30.0));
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
        painter.rect_filled(btn, CornerRadius::same(2), theme::PANEL2);
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::BORDER),
            StrokeKind::Inside,
        );
        let spin_c = Pos2::new(btn.left() + 16.0, btn.center().y);
        let a0 = (time * 4.5) as f32;
        for k in 0..8 {
            let ang = a0 + k as f32 * std::f32::consts::TAU / 8.0;
            let p = spin_c + Vec2::new(ang.cos(), ang.sin()) * 4.0;
            let a = (50 + k * 24) as u8;
            painter.circle_filled(p, 1.1, theme::alpha(theme::CYAN, a));
        }
        painter.text(
            Pos2::new(btn.center().x + 8.0, btn.center().y),
            Align2::CENTER_CENTER,
            "Scanning…",
            theme::sans_md(11.5),
            theme::DIM,
        );
        // Cancel control while a scan is running.
        let cancel = Rect::from_min_size(Pos2::new(btn.right() + 8.0, top), Vec2::new(62.0, 30.0));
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
                theme::alpha(theme::RED, 40)
            } else {
                theme::PANEL
            },
        );
        painter.rect_stroke(
            cancel,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::alpha(theme::RED, 170)),
            StrokeKind::Inside,
        );
        painter.text(
            cancel.center(),
            Align2::CENTER_CENTER,
            "Cancel",
            theme::sans_md(11.0),
            if chov { theme::TEXT } else { theme::RED },
        );
        if cresp.clicked() {
            backend.request_scan_cancel();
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
                theme::CYAN
            } else {
                theme::alpha(theme::CYAN, 14)
            },
        );
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(
                1.0,
                theme::alpha(theme::CYAN, if hovered { 255 } else { 150 }),
            ),
            StrokeKind::Inside,
        );
        painter.text(
            btn.center(),
            Align2::CENTER_CENTER,
            "Scan now",
            theme::sans_md(11.5),
            if hovered { theme::PANEL } else { theme::CYAN },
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
        btn.right() + 80.0
    } else {
        btn.right() + 12.0
    };
    let max_w = (content.right() - sx).max(0.0);
    let (status, scol) = if running {
        (
            "Mapping subnets, ports and services…".to_owned(),
            theme::DIM,
        )
    } else if let Some(err) = &snap.scan.last_error {
        (err.clone(), theme::RED)
    } else if snap.scan.finished_unix.is_some() {
        (
            format!(
                "{} hosts · {:.1}s",
                snap.scan.hosts_found,
                snap.scan.duration_ms as f64 / 1000.0
            ),
            theme::TEXT,
        )
    } else {
        ("Not scanned yet".to_owned(), theme::DIM)
    };
    if max_w > 60.0 {
        painter.text(
            Pos2::new(sx, btn.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(painter, &status, &theme::sans(11.0), max_w),
            theme::sans(11.0),
            scol,
        );
    }

    let mut y = top + 44.0;
    let max_bottom = content.bottom();
    if y + 14.0 <= max_bottom {
        w::caption(painter, Pos2::new(left, y), "Subnets", theme::FAINT);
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
                theme::FAINT,
            );
        } else {
            let mut x = left;
            let sub_font = theme::sans_md(11.5);
            for s in &snap.scan.subnets {
                let tw = w::measure(painter, s, &sub_font);
                if x + tw + 20.0 > content.right() {
                    break;
                }
                status_dot(painter, Pos2::new(x + 4.0, y + 7.0), theme::MAGENTA, false);
                painter.text(
                    Pos2::new(x + 14.0, y),
                    Align2::LEFT_TOP,
                    s,
                    sub_font.clone(),
                    theme::TEXT,
                );
                x += 13.0 + tw + 16.0;
            }
            y += 22.0;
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
                    theme::FAINT,
                );
            }
        }
    }
}

fn draw_ml(painter: &egui::Painter, rect: Rect, snap: &Snapshot, ml_rate: f32) {
    let ml = &snap.ml;
    let content = w::panel_with_header(painter, rect, "ML engine", None, theme::VIOLET);
    if content.width() < 100.0 || content.height() < 50.0 {
        return;
    }
    let left = content.left();
    let right = content.right();
    let top = content.top();

    let rate_txt = if ml_rate > 0.5 {
        w::compact_count(ml_rate.round() as u64)
    } else {
        "—".to_owned()
    };
    painter.text(
        Pos2::new(left, top),
        Align2::LEFT_TOP,
        &rate_txt,
        theme::display(24.0),
        theme::VIOLET,
    );
    let rw = w::measure(painter, &rate_txt, &theme::display(24.0));
    painter.text(
        Pos2::new(left + rw + 8.0, top + 13.0),
        Align2::LEFT_TOP,
        "inferences per second",
        theme::sans(11.0),
        theme::FAINT,
    );

    let mut y = top + 40.0;
    let row_h = 21.0;
    let models = [
        (
            "Flow classifier",
            ml.flow_trees,
            ml.flow_train_acc,
            theme::CYAN,
        ),
        (
            "Device fingerprint",
            ml.device_trees,
            ml.device_train_acc,
            theme::MAGENTA,
        ),
    ];
    for (name, trees, acc, col) in models {
        if y + row_h > content.bottom() {
            break;
        }
        status_dot(painter, Pos2::new(left + 4.0, y + 7.0), col, false);
        let meta = format!(
            "{} · {} trees · {:.0}% fit",
            name,
            trees,
            (acc * 100.0).clamp(0.0, 100.0)
        );
        painter.text(
            Pos2::new(left + 14.0, y),
            Align2::LEFT_TOP,
            w::fit_text(painter, &meta, &theme::sans(11.5), content.width() - 16.0),
            theme::sans(11.5),
            theme::TEXT,
        );
        y += row_h;
    }
    if y + 14.0 <= content.bottom() {
        let stats = format!(
            "{} flow · {} device · {} weak · {}",
            w::compact_count(ml.flow_infers),
            w::compact_count(ml.device_infers),
            w::compact_count(ml.weak_labels),
            if ml.simd_enabled { "AVX2" } else { "scalar" },
        );
        painter.text(
            Pos2::new(left, y),
            Align2::LEFT_TOP,
            w::fit_text(painter, &stats, &theme::sans(10.5), content.width()),
            theme::sans(10.5),
            theme::FAINT,
        );
    }

    let mut classes: Vec<&np_core::model::ClassTotal> =
        snap.class_totals.iter().filter(|c| c.bytes > 0).collect();
    classes.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.label.cmp(&b.label)));
    let row_h = 19.0;
    let list_top = y + 36.0;
    if !classes.is_empty() && list_top + row_h <= content.bottom() {
        w::caption(
            painter,
            Pos2::new(left, y + 22.0),
            "Top classes by traffic",
            theme::FAINT,
        );
        let max_rows = (((content.bottom() - list_top) / row_h).floor() as usize)
            .clamp(1, 8)
            .min(classes.len());
        let max_bytes = classes.first().map(|c| c.bytes).unwrap_or(1).max(1);
        let bar_x0 = left + 82.0;
        let bar_x1 = (right - 128.0).max(bar_x0 + 30.0);
        for (idx, c) in classes.iter().take(max_rows).enumerate() {
            let cy = list_top + idx as f32 * row_h;
            let col = theme::class_color(&c.label);
            painter.text(
                Pos2::new(left, cy),
                Align2::LEFT_TOP,
                w::fit_text(painter, &c.label, &theme::sans(11.0), bar_x0 - left - 8.0),
                theme::sans(11.0),
                theme::DIM,
            );
            let track = Rect::from_min_size(
                Pos2::new(bar_x0, cy + 5.0),
                Vec2::new((bar_x1 - bar_x0).max(12.0), 5.0),
            );
            painter.rect_filled(track, CornerRadius::ZERO, theme::alpha(theme::GRID, 230));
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
                theme::sans(10.5),
                theme::DIM,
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
            "{} hosts · {} subnets",
            snap.scan.hosts_found,
            snap.scan.subnets.len()
        )),
        theme::SKY,
    );
    if content.width() < 160.0 || content.height() < 40.0 {
        return;
    }
    let gap = 18.0;
    let col_w = ((content.width() - gap * 3.0) / 4.0).max(80.0);
    let cols = [
        content.left(),
        content.left() + col_w + gap,
        content.left() + (col_w + gap) * 2.0,
        content.left() + (col_w + gap) * 3.0,
    ];
    let top = content.top();
    let bottom = content.bottom();

    // Col 1: subnets
    w::caption(
        painter,
        Pos2::new(cols[0], top),
        "Local subnets",
        theme::FAINT,
    );
    let mut y = top + 22.0;
    if snap.scan.subnets.is_empty() {
        painter.text(
            Pos2::new(cols[0], y),
            Align2::LEFT_TOP,
            w::fit_text(painter, "None scanned yet", &theme::sans(11.0), col_w),
            theme::sans(11.0),
            theme::FAINT,
        );
    } else {
        for s in snap.scan.subnets.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[0] + 4.0, y + 7.0),
                theme::MAGENTA,
                false,
            );
            painter.text(
                Pos2::new(cols[0] + 15.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, s, &theme::sans_md(11.0), col_w - 16.0),
                theme::sans_md(11.0),
                theme::TEXT,
            );
            y += 20.0;
        }
    }

    // Col 2: top destinations by traffic.
    w::caption(
        painter,
        Pos2::new(cols[1], top),
        "Top destinations",
        theme::FAINT,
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
    y = top + 22.0;
    if peers.is_empty() {
        painter.text(
            Pos2::new(cols[1], y),
            Align2::LEFT_TOP,
            w::fit_text(painter, "No flows yet", &theme::sans(11.0), col_w),
            theme::sans(11.0),
            theme::FAINT,
        );
    } else {
        for (label, bytes, class) in peers.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[1] + 4.0, y + 7.0),
                theme::class_color(class),
                false,
            );
            let bytes_txt = w::human_bytes(*bytes);
            let bw = w::measure(painter, &bytes_txt, &theme::sans(10.0));
            painter.text(
                Pos2::new(cols[1] + 15.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, label, &theme::sans(11.0), col_w - 20.0 - bw),
                theme::sans(11.0),
                theme::DIM,
            );
            painter.text(
                Pos2::new(cols[1] + col_w, y),
                Align2::RIGHT_TOP,
                bytes_txt,
                theme::sans(10.0),
                theme::FAINT,
            );
            y += 20.0;
        }
    }

    // Col 3: notes / errors.
    w::caption(painter, Pos2::new(cols[2], top), "Scan notes", theme::FAINT);
    y = top + 22.0;
    if snap.scan.notes.is_empty() && snap.scan.last_error.is_none() {
        painter.text(
            Pos2::new(cols[2], y),
            Align2::LEFT_TOP,
            w::fit_text(
                painter,
                "Run a scan to refresh discovery and services",
                &theme::sans(11.0),
                col_w,
            ),
            theme::sans(11.0),
            theme::FAINT,
        );
    } else {
        if let Some(err) = &snap.scan.last_error {
            painter.text(
                Pos2::new(cols[2], y),
                Align2::LEFT_TOP,
                w::fit_text(painter, err, &theme::sans(11.0), col_w),
                theme::sans(11.0),
                theme::RED,
            );
            y += 20.0;
        }
        let mut hidden_notes = 0usize;
        for (idx, note) in snap.scan.notes.iter().enumerate() {
            if idx >= 4 || y + 12.0 > bottom {
                hidden_notes = snap.scan.notes.len().saturating_sub(idx);
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[2] + 4.0, y + 6.0),
                theme::SKY,
                false,
            );
            let note_lines = w::wrap_two_lines(painter, note, &theme::sans(11.0), col_w - 18.0);
            let max_lines = if y + 27.0 <= bottom { 2 } else { 1 };
            let mut drawn = 0usize;
            for line in note_lines.iter().take(max_lines) {
                if y + 12.0 > bottom {
                    break;
                }
                painter.text(
                    Pos2::new(cols[2] + 15.0, y),
                    Align2::LEFT_TOP,
                    line,
                    theme::sans(11.0),
                    theme::DIM,
                );
                y += 13.0;
                drawn += 1;
            }
            if drawn == 0 {
                hidden_notes = snap.scan.notes.len().saturating_sub(idx);
                break;
            }
            if drawn < note_lines.len() || note_lines.len() > 1 && drawn == 1 {
                // Note continued past available rows; count remaining notes as hidden.
            }
            y += 3.0;
        }
        if hidden_notes > 0 && y + 12.0 <= bottom {
            painter.text(
                Pos2::new(cols[2] + 15.0, y),
                Align2::LEFT_TOP,
                format!("+{hidden_notes} more in Discovery"),
                theme::sans(11.0),
                theme::FAINT,
            );
        }
    }

    // Col 4: discovery methods.
    w::caption(
        painter,
        Pos2::new(cols[3], top),
        "Discovered via",
        theme::FAINT,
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
    y = top + 22.0;
    if !items.is_empty() {
        for (method, count) in items.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[3] + 4.0, y + 7.0),
                theme::LIME,
                false,
            );
            let label = format!("{} × {}", method, count);
            painter.text(
                Pos2::new(cols[3] + 15.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, &label, &theme::sans(11.0), col_w - 16.0),
                theme::sans(11.0),
                theme::DIM,
            );
            y += 20.0;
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
}
