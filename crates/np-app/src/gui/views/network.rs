use crate::gui::views::status_dot;
use crate::gui::{theme, widgets as w, Backend, UiState};
use eframe::egui::{self, Align2, Pos2, Rect, Sense, Stroke, Ui, Vec2};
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

    draw_map(ui, &painter, map_rect, snap, state);
    draw_scan(ui, &painter, scan_rect, snap, backend, time);
    draw_ml(&painter, ml_rect, snap, ml_rate);
    draw_discovery(&painter, bottom_rect, snap);
}

fn device_name(d: &Device) -> String {
    if d.display_name.is_empty() {
        d.ip.to_string()
    } else {
        d.display_name.clone()
    }
}

fn draw_map(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let content = w::panel_with_header(
        painter,
        rect,
        "Network map",
        Some(&format!("{} devices", snap.devices.len())),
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
            .then_with(|| a.ip.cmp(&b.ip))
    });

    let cx = content.center().x;
    let top = content.top();
    let bottom = content.bottom();
    let h = content.height();
    let col_off = (content.width() * 0.29).clamp(108.0, 220.0);

    let gw_pos = gw.map(|_| Pos2::new(cx, top + 22.0));
    let local_pos = local.map(|_| Pos2::new(cx, top + h * 0.50));
    let rows_cap = ((h - 74.0) / 33.0).floor().clamp(2.0, 6.0) as usize;
    let max_others = rows_cap * 2;
    let shown = others.len().min(max_others);
    let rows = shown.div_ceil(2).max(1);
    let y_start = top + 48.0;
    let y_end = (bottom - 26.0).max(y_start + 10.0);
    let spacing = if rows > 1 {
        (y_end - y_start) / (rows - 1) as f32
    } else {
        0.0
    };

    // Connection lines from gateway (or local) to every plotted node.
    let hub = gw_pos.or(local_pos);
    let mut positions: Vec<(Pos2, &Device, bool, bool)> = Vec::new();
    if let (Some(g), Some(pos)) = (gw, gw_pos) {
        positions.push((pos, g, false, true));
    }
    if let (Some(l), Some(pos)) = (local, local_pos) {
        if gw_pos.is_some() {
            painter.line_segment(
                [gw_pos.unwrap(), pos],
                Stroke::new(1.2, theme::alpha(theme::CYAN, 110)),
            );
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
        if let Some(hub_pos) = hub {
            let line_col = if d.risk_level == RiskLevel::Ok {
                theme::alpha(theme::BORDER, 150)
            } else {
                theme::alpha(theme::risk_color(d.risk_level), 90)
            };
            painter.line_segment([hub_pos, pos], Stroke::new(1.0, line_col));
        }
        positions.push((pos, d, true, false));
    }

    let more = others.len().saturating_sub(shown);
    let label_max = ((content.width() * 0.5) - col_off - 16.0).clamp(56.0, 116.0);

    for (pos, d, is_side, is_gw) in positions.iter() {
        let rcol = if d.online {
            theme::risk_color(d.risk_level)
        } else {
            theme::FAINT
        };
        // Hit area covering node and label (side is determined from geometry).
        let left_side = *is_side && pos.x < cx;
        let maybe_rect = if left_side {
            Rect::from_min_max(
                Pos2::new(pos.x - label_max - 18.0, pos.y - 15.0),
                Pos2::new(pos.x + 14.0, pos.y + 15.0),
            )
        } else if *is_side {
            Rect::from_min_max(
                Pos2::new(pos.x - 14.0, pos.y - 15.0),
                Pos2::new(pos.x + label_max + 18.0, pos.y + 15.0),
            )
        } else {
            Rect::from_min_max(
                Pos2::new(pos.x - 70.0, pos.y - 16.0),
                Pos2::new(pos.x + 70.0, pos.y + 28.0),
            )
        };
        let resp = ui.interact(
            maybe_rect,
            ui.scope_id().with(("topo", d.ip)),
            Sense::click(),
        );
        let hovered = resp.hovered();
        let selected = state.selected_device == Some(d.ip);
        if selected {
            painter.circle_stroke(*pos, 11.5, Stroke::new(1.2, theme::alpha(theme::CYAN, 170)));
        } else if hovered {
            painter.circle_stroke(*pos, 11.0, Stroke::new(1.0, theme::alpha(rcol, 140)));
        }

        // Shapes
        if *is_gw {
            let r = 7.0;
            let sq = Rect::from_center_size(*pos, Vec2::new(r * 2.0, r * 2.0));
            painter.rect_filled(sq, egui::CornerRadius::same(2), theme::alpha(rcol, 55));
            painter.rect_stroke(
                sq,
                egui::CornerRadius::same(2),
                Stroke::new(1.8, rcol),
                egui::StrokeKind::Inside,
            );
            painter.rect_filled(
                Rect::from_center_size(*pos, Vec2::new(4.0, 4.0)),
                egui::CornerRadius::same(1),
                rcol,
            );
        } else if d.is_local {
            painter.circle_filled(*pos, 7.0, theme::alpha(theme::CYAN, 45));
            painter.circle_stroke(*pos, 7.0, Stroke::new(1.8, theme::CYAN));
            painter.circle_filled(*pos, 2.5, theme::CYAN);
        } else {
            painter.circle_filled(*pos, 6.5, theme::alpha(rcol, 36));
            painter.circle_stroke(*pos, 6.5, Stroke::new(1.6, rcol));
            if d.online {
                painter.circle_filled(*pos, 2.0, rcol);
            }
        }

        // Labels
        let name = device_name(d);
        let label_col = if hovered || selected {
            theme::CYAN
        } else {
            theme::TEXT
        };
        if *is_side {
            if left_side {
                painter.text(
                    Pos2::new(pos.x - 13.0, pos.y - 1.0),
                    Align2::RIGHT_CENTER,
                    w::fit_text(painter, &name, &theme::sans_sb(11.5), label_max),
                    theme::sans_sb(11.5),
                    label_col,
                );
            } else {
                painter.text(
                    Pos2::new(pos.x + 13.0, pos.y - 1.0),
                    Align2::LEFT_CENTER,
                    w::fit_text(painter, &name, &theme::sans_sb(11.5), label_max),
                    theme::sans_sb(11.5),
                    label_col,
                );
            }
        } else {
            let sub = if *is_gw { "gateway" } else { "this computer" };
            painter.text(
                Pos2::new(pos.x, pos.y + 12.0),
                Align2::CENTER_TOP,
                w::fit_text(painter, &name, &theme::sans_sb(11.5), 130.0),
                theme::sans_sb(11.5),
                label_col,
            );
            painter.text(
                Pos2::new(pos.x, pos.y + 25.0),
                Align2::CENTER_TOP,
                sub,
                theme::sans(10.0),
                theme::FAINT,
            );
        }
        if resp.clicked() {
            state.inspect(d.ip);
        }
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }

    // Footer legend
    let fy = bottom - 12.0;
    let mut fx = content.left();
    for (label, lvl) in [
        ("Ok", RiskLevel::Ok),
        ("Watch", RiskLevel::Watch),
        ("Suspicious", RiskLevel::Suspicious),
        ("Critical", RiskLevel::Critical),
    ] {
        let col = theme::risk_color(lvl);
        status_dot(painter, Pos2::new(fx + 4.0, fy), col, false);
        let lw = w::measure(painter, label, &theme::sans(10.5));
        painter.text(
            Pos2::new(fx + 12.0, fy),
            Align2::LEFT_CENTER,
            label,
            theme::sans(10.5),
            theme::FAINT,
        );
        fx += 12.0 + lw + 16.0;
    }
    if more > 0 {
        let txt = format!("+{} more in Devices", more);
        let tw = w::measure(painter, &txt, &theme::sans(10.5));
        if content.right() - tw > fx + 6.0 {
            painter.text(
                Pos2::new(content.right() - tw, fy),
                Align2::LEFT_CENTER,
                txt,
                theme::sans(10.5),
                theme::FAINT,
            );
        }
    }
}

fn draw_scan(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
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
    let label = if running { "Scanning…" } else { "Scan now" };
    if running {
        painter.rect_filled(btn, egui::CornerRadius::same(2), theme::PANEL2);
        painter.rect_stroke(
            btn,
            egui::CornerRadius::same(2),
            Stroke::new(1.0, theme::BORDER),
            egui::StrokeKind::Inside,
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
            label,
            theme::sans_md(11.5),
            theme::DIM,
        );
    } else {
        painter.rect_filled(
            btn,
            egui::CornerRadius::same(2),
            if hovered {
                theme::CYAN
            } else {
                theme::alpha(theme::CYAN, 14)
            },
        );
        painter.rect_stroke(
            btn,
            egui::CornerRadius::same(2),
            Stroke::new(
                1.0,
                theme::alpha(theme::CYAN, if hovered { 255 } else { 150 }),
            ),
            egui::StrokeKind::Inside,
        );
        painter.text(
            Pos2::new(btn.center().x, btn.center().y),
            Align2::CENTER_CENTER,
            label,
            theme::sans_md(11.5),
            if hovered { theme::PANEL } else { theme::CYAN },
        );
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }
    if resp.clicked() && !running {
        backend.request_scan();
    }

    // Status line next to the button.
    let sx = (btn.right() + 12.0).min(content.right() - 20.0);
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

    // Subnet line below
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

    // Live inference rate
    let rate_txt = if ml_rate > 0.5 {
        format!("{}", w::compact_count(ml_rate.round() as u64))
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
    let _ = rw;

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

    // Top traffic classes recognised by the flow model.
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
            painter.rect_filled(
                track,
                egui::CornerRadius::ZERO,
                theme::alpha(theme::GRID, 230),
            );
            let frac = (c.bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            if frac > 0.0 {
                let fill = Rect::from_min_size(
                    track.min,
                    Vec2::new((track.width() * frac).max(2.0), track.height()),
                );
                painter.rect_filled(fill, egui::CornerRadius::ZERO, col);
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

fn draw_discovery(painter: &egui::Painter, rect: Rect, snap: &Snapshot) {
    let content = w::panel_with_header(
        painter,
        rect,
        "Discovery",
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
    let col_w = ((content.width() - gap * 2.0) / 3.0).max(80.0);
    let cols = [
        content.left(),
        content.left() + col_w + gap,
        content.left() + (col_w + gap) * 2.0,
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
            w::fit_text(painter, "None scanned yet", &theme::sans(11.5), col_w),
            theme::sans(11.5),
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
                w::fit_text(painter, s, &theme::sans_md(11.5), col_w - 16.0),
                theme::sans_md(11.5),
                theme::TEXT,
            );
            y += 22.0;
        }
    }

    // Col 2: notes
    w::caption(painter, Pos2::new(cols[1], top), "Scan notes", theme::FAINT);
    y = top + 22.0;
    if snap.scan.notes.is_empty() && snap.scan.last_error.is_none() {
        painter.text(
            Pos2::new(cols[1], y),
            Align2::LEFT_TOP,
            w::fit_text(
                painter,
                "Run a scan to refresh discovery and services",
                &theme::sans(11.5),
                col_w,
            ),
            theme::sans(11.5),
            theme::FAINT,
        );
    } else {
        if let Some(err) = &snap.scan.last_error {
            let galley = w::layout_wrapped(
                painter,
                err,
                theme::sans(11.5),
                theme::RED,
                (col_w - 8.0).max(20.0),
            );
            let h = galley.size().y.min(30.0);
            let err_rect = Rect::from_min_size(Pos2::new(cols[1], y), Vec2::new(col_w - 6.0, h));
            painter
                .with_clip_rect(err_rect)
                .galley(Pos2::new(cols[1], y), galley, theme::RED);
            y += h + 5.0;
        }
        for note in snap.scan.notes.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[1] + 4.0, y + 7.0),
                theme::SKY,
                false,
            );
            painter.text(
                Pos2::new(cols[1] + 15.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, note, &theme::sans(11.5), col_w - 16.0),
                theme::sans(11.5),
                theme::DIM,
            );
            y += 22.0;
        }
    }

    // Col 3: discovery methods
    w::caption(
        painter,
        Pos2::new(cols[2], top),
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
    if items.is_empty() {
        painter.text(
            Pos2::new(cols[2], y),
            Align2::LEFT_TOP,
            w::fit_text(painter, "No devices observed", &theme::sans(11.5), col_w),
            theme::sans(11.5),
            theme::FAINT,
        );
    } else {
        for (method, count) in items.iter().take(5) {
            if y + 16.0 > bottom {
                break;
            }
            status_dot(
                painter,
                Pos2::new(cols[2] + 4.0, y + 7.0),
                theme::LIME,
                false,
            );
            let label = format!("{} × {}", method, count);
            painter.text(
                Pos2::new(cols[2] + 15.0, y),
                Align2::LEFT_TOP,
                w::fit_text(painter, &label, &theme::sans(11.5), col_w - 16.0),
                theme::sans(11.5),
                theme::DIM,
            );
            y += 22.0;
        }
    }
}
