use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    Vec2,
};
use np_core::model::Snapshot;
use std::time::Duration;

use super::{brand, dashboards_model, theme, widgets as w, Backend, TimeWindow, UiState, View};

pub(crate) fn paint_background(painter: &egui::Painter, rect: Rect) {
    painter.rect_filled(rect, CornerRadius::ZERO, theme::bg());
}

// ---------------------------------------------------------------------------
// Sidebar rail
// ---------------------------------------------------------------------------

pub(crate) fn draw_sidebar(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::deep());
    painter.line_segment(
        [rect.right_top(), rect.right_bottom()],
        Stroke::new(1.0, theme::border()),
    );

    let left = rect.left();
    let right = rect.right();

    // ---- Brand ----
    let activity = ((snap.totals.down_mbps + snap.totals.up_mbps) / 25.0).clamp(0.0, 1.0);
    let motion = brand::MarkMotion {
        time,
        live: !state.paused,
        activity,
        alert: snap.totals.findings_high + snap.totals.risk_critical > 0,
    };
    brand::draw_logo_mark(
        &painter,
        Pos2::new(left + 31.0, rect.top() + 36.0),
        30.0,
        motion,
    );
    let wordmark = w::fit_text(
        &painter,
        "networkpanda",
        &theme::display(16.5),
        right - (left + 52.0) - 12.0,
    );
    painter.text(
        Pos2::new(left + 52.0, rect.top() + 30.0),
        Align2::LEFT_CENTER,
        wordmark,
        theme::display(16.5),
        theme::text(),
    );
    painter.text(
        Pos2::new(left + 52.5, rect.top() + 46.0),
        Align2::LEFT_CENTER,
        concat!("v", env!("CARGO_PKG_VERSION")),
        theme::sans(9.5),
        theme::faint(),
    );
    painter.line_segment(
        [
            Pos2::new(left + 16.0, rect.top() + 66.0),
            Pos2::new(right - 16.0, rect.top() + 66.0),
        ],
        Stroke::new(1.0, theme::border()),
    );

    // ---- View modes ----
    let dash_count = dashboards_model::all_dashboards(&state.profile).len();
    let nav = [
        (View::Overview, None, false),
        (View::Devices, Some(snap.totals.devices.to_string()), false),
        (
            View::Traffic,
            Some(snap.totals.flows_active.to_string()),
            false,
        ),
        (
            View::Threats,
            Some(snap.totals.findings_total.to_string()),
            snap.totals.findings_high + snap.totals.risk_critical > 0,
        ),
        (View::Network, None, false),
        (View::Timeline, None, false),
        (
            View::Patterns,
            Some(snap.patterns.len().to_string()),
            snap.patterns.iter().any(|p| p.severity.rank() >= 3),
        ),
        (View::Dashboards, Some(dash_count.to_string()), false),
    ];
    let row_h = 31.0;
    let mut y = rect.top() + 76.0;
    for (view, badge, urgent) in nav {
        let row = Rect::from_min_size(
            Pos2::new(left + 10.0, y),
            Vec2::new(rect.width() - 20.0, row_h),
        );
        let resp = ui.interact(
            row,
            ui.scope_id().with(("nav", view.index())),
            Sense::click(),
        );
        let active = state.view == view;
        let hovered = resp.hovered();
        if active {
            painter.rect_filled(row, CornerRadius::same(3), theme::alpha(theme::accent(), if theme::is_light() { 26 } else { 24 }));
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(row.left() + 1.0, row.top() + 7.0),
                    Vec2::new(2.5, row.height() - 14.0),
                ),
                CornerRadius::same(1),
                theme::accent(),
            );
        } else if hovered {
            painter.rect_filled(row, CornerRadius::same(3), theme::alpha(theme::panel2(), 220));
        }
        let key_col = if active { theme::accent() } else { theme::faint() };
        painter.text(
            Pos2::new(row.left() + 14.0, row.center().y),
            Align2::LEFT_CENTER,
            (view.index() + 1).to_string(),
            theme::data(10.0),
            key_col,
        );
        let label_col = if active {
            theme::accent()
        } else if hovered {
            theme::text()
        } else {
            theme::dim()
        };
        painter.text(
            Pos2::new(row.left() + 33.0, row.center().y),
            Align2::LEFT_CENTER,
            view.name(),
            if active {
                theme::sans_sb(12.5)
            } else {
                theme::sans_md(12.5)
            },
            label_col,
        );
        if let Some(b) = badge {
            let bcol = if urgent {
                theme::critical()
            } else if active {
                theme::accent()
            } else {
                theme::faint()
            };
            painter.text(
                Pos2::new(row.right() - 12.0, row.center().y),
                Align2::RIGHT_CENTER,
                b,
                theme::data(10.5),
                bcol,
            );
        }
        if resp.clicked() {
            state.view = view;
        }
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        y += row_h + 3.0;
    }

    // ---- Calm Autonomous Status Block + quiet secondary rescan actuator ----
    let btn_h = 30.0;
    let btn = Rect::from_min_size(
        Pos2::new(left + 12.0, rect.bottom() - 14.0 - btn_h),
        Vec2::new(rect.width() - 24.0, btn_h),
    );
    let block_top = (btn.top() - 96.0).max(y + 12.0);
    painter.line_segment(
        [
            Pos2::new(left + 14.0, block_top),
            Pos2::new(right - 14.0, block_top),
        ],
        Stroke::new(1.0, theme::border()),
    );

    let demo = snap.simulated || snap.capture.mode == "demo";
    let (cap_label, cap_col) = if state.paused {
        ("View paused".to_owned(), theme::warn())
    } else if demo {
        (
            if state.startup_notice.is_some() {
                "Demo · live unavailable".to_owned()
            } else {
                "Demo network".to_owned()
            },
            theme::download(),
        )
    } else if snap.capture.mode == "replay" {
        ("Replaying capture".to_owned(), theme::download())
    } else if snap.autonomous.capture_backend == "probe-only" {
        ("Autonomous probe-only".to_owned(), theme::warn())
    } else if snap.capture.error.is_some() {
        ("Capture unavailable".to_owned(), theme::critical())
    } else if snap.capture.running {
        (
            format!("Autonomous · {}", snap.autonomous.capture_backend),
            theme::ok(),
        )
    } else {
        ("Capture stopped".to_owned(), theme::warn())
    };

    let row1_y = block_top + 16.0;
    painter.text(
        Pos2::new(left + 14.0, row1_y),
        Align2::LEFT_CENTER,
        format!("{} UTC", w::utc_hms(snap.now)),
        theme::data(9.5),
        theme::dim(),
    );
    let pkts = format!("{} pkts", w::compact_count(snap.capture.packets));
    let pkts_font = theme::data(9.5);
    let pw = w::measure(&painter, &pkts, &pkts_font);
    if left + 14.0 + 78.0 < right - 14.0 - pw {
        painter.text(
            Pos2::new(right - 14.0, row1_y),
            Align2::RIGHT_CENTER,
            pkts,
            pkts_font,
            theme::faint(),
        );
    }

    let row2_y = block_top + 36.0;
    painter.rect_filled(
        Rect::from_min_size(Pos2::new(left + 14.0, row2_y - 5.0), Vec2::new(2.5, 10.0)),
        CornerRadius::same(1),
        cap_col,
    );
    painter.text(
        Pos2::new(left + 23.0, row2_y),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, &cap_label, &theme::sans_sb(11.0), rect.width() - 38.0),
        theme::sans_sb(11.0),
        theme::text(),
    );

    let probe_line = if state.paused {
        "snapshot frozen · Space resumes".to_owned()
    } else if let Some(gw_ms) = snap.probes.gateway_rtt_ms {
        let dns_ms = snap.probes.dns_resolvers.first().and_then(|r| r.rtt_ms);
        let iface = snap.capture.iface.as_deref().unwrap_or("lan");
        if let Some(dm) = dns_ms {
            format!("{iface} · GW {gw_ms:.1}ms · DNS {dm:.1}ms")
        } else {
            format!("{iface} · GW {gw_ms:.1}ms")
        }
    } else {
        snap.capture
            .iface
            .as_deref()
            .map(|i| format!("{i} · {}", snap.capture.link))
            .unwrap_or_else(|| snap.capture.link.clone())
    };
    painter.text(
        Pos2::new(left + 23.0, row2_y + 16.0),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, &probe_line, &theme::data(9.5), rect.width() - 38.0),
        theme::data(9.5),
        theme::faint(),
    );

    let auto_line = if snap.scan.running {
        let elapsed = (snap.now - snap.scan.started_unix).max(0.0);
        (format!("Scanning LAN · {elapsed:.0}s"), theme::accent())
    } else if let Some(err) = snap.scan.last_error.as_deref() {
        (err.to_owned(), theme::warn())
    } else if let Some(next_s) = snap.autonomous.next_scan_in_secs {
        let next_txt = if next_s >= 60 {
            format!("{}m", next_s.div_ceil(60))
        } else {
            format!("{next_s}s")
        };
        (
            format!("{} watchers · next scan {next_txt}", snap.autonomous.watchers_active),
            theme::faint(),
        )
    } else {
        (
            format!("{} watchers active", snap.autonomous.watchers_active),
            theme::faint(),
        )
    };
    painter.text(
        Pos2::new(left + 23.0, row2_y + 32.0),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, &auto_line.0, &theme::sans(10.0), rect.width() - 38.0),
        theme::sans(10.0),
        auto_line.1,
    );

    // Quiet secondary rescan / cancel control — etched instrument button.
    let running = snap.scan.running;
    let btn_resp = ui.interact(btn, ui.scope_id().with("scan-btn"), Sense::click());
    let btn_hover = btn_resp.hovered();
    if running {
        painter.rect_filled(btn, CornerRadius::same(2), theme::alpha(theme::accent(), 18));
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::alpha(theme::accent(), 180)),
            StrokeKind::Inside,
        );
        // Steady horizontal scan sweep bar along bottom edge (no dot spinner).
        let phase = ((time * 0.85).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
        let seg_w = btn.width() * 0.34;
        let sx = btn.left() + 2.0 + phase * (btn.width() - seg_w - 4.0).max(0.0);
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(sx, btn.bottom() - 2.5), Vec2::new(seg_w, 2.0)),
            CornerRadius::ZERO,
            theme::accent(),
        );
        painter.text(
            btn.center(),
            Align2::CENTER_CENTER,
            if btn_hover { "Cancel scan" } else { "Scanning LAN…" },
            theme::sans_md(11.5),
            theme::accent(),
        );
        if btn_resp.clicked() {
            backend.cancel_scan();
        }
    } else {
        painter.rect_filled(
            btn,
            CornerRadius::same(2),
            if btn_hover { theme::raised() } else { theme::panel() },
        );
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(
                1.0,
                if btn_hover {
                    theme::alpha(theme::accent(), 180)
                } else {
                    theme::border()
                },
            ),
            StrokeKind::Inside,
        );
        painter.text(
            Pos2::new(btn.left() + 12.0, btn.center().y),
            Align2::LEFT_CENTER,
            "Rescan LAN",
            theme::sans_md(11.5),
            if btn_hover { theme::text() } else { theme::dim() },
        );
        let keycap = Rect::from_center_size(
            Pos2::new(btn.right() - 18.0, btn.center().y),
            Vec2::new(18.0, 18.0),
        );
        painter.rect_filled(keycap, CornerRadius::same(2), theme::panel2());
        painter.rect_stroke(
            keycap,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::border()),
            StrokeKind::Inside,
        );
        painter.text(
            keycap.center(),
            Align2::CENTER_CENTER,
            "S",
            theme::data(9.5),
            theme::faint(),
        );
        if btn_resp.clicked() {
            backend.request_scan();
        }
    }
    if btn_hover {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let _ = btn_resp.on_hover_text(if running {
        "Click to cancel the active LAN scan"
    } else {
        "Trigger an immediate LAN discovery & port scan (S). Autonomous rescans run automatically."
    });
}

// ---------------------------------------------------------------------------
// View heading
// ---------------------------------------------------------------------------

pub(crate) fn draw_view_header(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::bg());
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::border()),
    );
    let cy = rect.center().y;
    let right = rect.right() - 24.0;
    let btn_h = 28.0;
    let help_rect = Rect::from_min_size(
        Pos2::new(right - 30.0, cy - btn_h / 2.0),
        Vec2::new(30.0, btn_h),
    );
    let theme_lbl = match theme::mode() {
        theme::ThemeMode::Obsidian => "Obsidian",
        theme::ThemeMode::Alabaster => "Alabaster",
        theme::ThemeMode::HighContrast => "Contrast",
    };
    let theme_w = 78.0;
    let theme_rect = Rect::from_min_size(
        Pos2::new(help_rect.left() - 6.0 - theme_w, cy - btn_h / 2.0),
        Vec2::new(theme_w, btn_h),
    );
    let show_theme = rect.width() > 560.0;
    let report_right = if show_theme {
        theme_rect.left() - 6.0
    } else {
        help_rect.left() - 6.0
    };
    let report_rect = Rect::from_min_size(
        Pos2::new(report_right - 66.0, cy - btn_h / 2.0),
        Vec2::new(66.0, btn_h),
    );
    let pause_w = 68.0;
    let pause_rect = Rect::from_min_size(
        Pos2::new(report_rect.left() - 6.0 - pause_w, cy - btn_h / 2.0),
        Vec2::new(pause_w, btn_h),
    );

    // Global time-window selector (1m | 5m | 10m | All).
    let tw_seg_w = 32.0;
    let tw_total_w = tw_seg_w * TimeWindow::ALL.len() as f32;
    let tw_rect = Rect::from_min_size(
        Pos2::new(pause_rect.left() - 8.0 - tw_total_w, cy - btn_h / 2.0),
        Vec2::new(tw_total_w, btn_h),
    );
    let show_tw = rect.width() > 670.0;
    if show_tw {
        for (idx, &win) in TimeWindow::ALL.iter().enumerate() {
            let seg = Rect::from_min_size(
                Pos2::new(tw_rect.left() + idx as f32 * tw_seg_w, tw_rect.top()),
                Vec2::new(tw_seg_w, btn_h),
            );
            let active = state.time_window == win;
            if w::filter_tab(ui, &painter, seg, win.label(), active, theme::accent(), &format!("hdr-tw-{idx}")) {
                state.set_time_window(win);
            }
        }
    }
    let search_right = if show_tw {
        tw_rect.left() - 8.0
    } else {
        pause_rect.left() - 8.0
    };

    // Global omni-search trigger.
    let search_w = if rect.width() > 1080.0 { 204.0 } else { 156.0 };
    let search_rect = Rect::from_min_size(
        Pos2::new(search_right - search_w, cy - btn_h / 2.0),
        Vec2::new(search_w, btn_h),
    );
    let show_search = search_rect.left() > rect.left() + 220.0;
    if show_search {
        let resp = ui.interact(
            search_rect,
            ui.scope_id().with("palette-chip"),
            Sense::click(),
        );
        let hov = resp.hovered();
        painter.rect_filled(
            search_rect,
            CornerRadius::same(3),
            if hov { theme::raised() } else { theme::panel() },
        );
        painter.rect_stroke(
            search_rect,
            CornerRadius::same(3),
            Stroke::new(
                1.0,
                if hov {
                    theme::alpha(theme::accent(), 165)
                } else {
                    theme::border()
                },
            ),
            StrokeKind::Inside,
        );
        let gx = search_rect.left() + 14.0;
        let gy = cy - 1.0;
        let glyph_col = if hov { theme::accent() } else { theme::faint() };
        painter.circle_stroke(Pos2::new(gx - 1.0, gy - 0.5), 3.4, Stroke::new(1.2, glyph_col));
        painter.line_segment(
            [
                Pos2::new(gx + 1.6, gy + 2.0),
                Pos2::new(gx + 4.4, gy + 4.8),
            ],
            Stroke::new(1.2, glyph_col),
        );
        painter.text(
            Pos2::new(search_rect.left() + 26.0, cy),
            Align2::LEFT_CENTER,
            "Search…",
            theme::sans(11.5),
            if hov { theme::text() } else { theme::faint() },
        );
        let key_font = theme::data(9.5);
        let kw = w::measure(&painter, "Ctrl K", &key_font);
        let key_rect = Rect::from_min_size(
            Pos2::new(search_rect.right() - kw - 18.0, cy - 8.5),
            Vec2::new(kw + 12.0, 17.0),
        );
        painter.rect_filled(key_rect, CornerRadius::same(2), theme::panel2());
        painter.rect_stroke(
            key_rect,
            CornerRadius::same(2),
            Stroke::new(1.0, theme::border()),
            StrokeKind::Inside,
        );
        painter.text(
            key_rect.center(),
            Align2::CENTER_CENTER,
            "Ctrl K",
            key_font,
            theme::faint(),
        );
        if resp.clicked() {
            state.palette_open = true;
            state.palette_query.clear();
            state.palette_index = 0;
            state.palette_focus = true;
            state.help_open = false;
            ui.ctx()
                .memory_mut(|m| m.request_focus(egui::Id::unique("np-palette-input")));
        }
        if hov {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
    }

    if header_button(
        ui,
        &painter,
        pause_rect,
        if state.paused { "Resume" } else { "Pause" },
        "pause-btn",
        state.paused,
        theme::warn(),
    ) {
        state.paused = !state.paused;
        let msg = if state.paused {
            "Live view paused"
        } else {
            "Live view resumed"
        };
        state.toast(msg);
    }
    if header_button(
        ui,
        &painter,
        report_rect,
        "Report",
        "report-btn",
        false,
        theme::accent(),
    ) {
        state.export_report(snap);
    }
    if show_theme
        && header_button(
            ui,
            &painter,
            theme_rect,
            theme_lbl,
            "theme-btn",
            false,
            theme::accent(),
        )
    {
        let next = state.profile.toggle_theme();
        let mode = theme::ThemeMode::from_name(next);
        theme::set_mode(mode);
        theme::apply_style(ui.ctx());
        state.toast(format!("Theme · {}", mode.label()));
    }
    if header_button(
        ui,
        &painter,
        help_rect,
        "?",
        "help-btn",
        state.help_open,
        theme::accent(),
    ) {
        state.help_open = true;
    }

    let title = state.view.name();
    let title_font = theme::display(24.0);
    painter.text(
        Pos2::new(rect.left() + 24.0, cy),
        Align2::LEFT_CENTER,
        title,
        title_font.clone(),
        theme::text(),
    );
    let tw = w::measure(&painter, title, &title_font);
    let title_end = rect.left() + 24.0 + tw;
    let controls_left = if show_search {
        search_rect.left()
    } else if show_tw {
        tw_rect.left()
    } else {
        pause_rect.left()
    };
    let status_right = controls_left - 16.0;
    let scope = network_scope(snap);
    let scope_font = theme::data(10.5);
    let status_font = theme::sans(10.5);

    let (full_status, compact_status, status_col, status_font_use): (
        String,
        String,
        Color32,
        eframe::egui::FontId,
    ) = if snap.scan.running {
        let elapsed = (snap.now - snap.scan.started_unix).max(0.0);
        (
            format!("Scanning {scope} · {elapsed:.0}s"),
            format!("Scanning · {elapsed:.0}s"),
            theme::accent(),
            theme::sans_md(10.5),
        )
    } else if let Some(err) = snap.scan.last_error.as_deref() {
        (
            err.to_owned(),
            "Last scan failed".to_owned(),
            theme::warn(),
            theme::sans_md(10.5),
        )
    } else if snap.scan.state == "done" {
        (
            format!(
                "Last scan · {} hosts · {:.1}s",
                snap.scan.hosts_found,
                snap.scan.duration_ms as f64 / 1000.0
            ),
            format!(
                "{} hosts · {:.1}s",
                snap.scan.hosts_found,
                snap.scan.duration_ms as f64 / 1000.0
            ),
            theme::faint(),
            status_font.clone(),
        )
    } else {
        (String::new(), String::new(), theme::faint(), status_font.clone())
    };

    let space = (status_right - title_end - 12.0).max(0.0);
    let full_w = if full_status.is_empty() {
        0.0
    } else {
        w::measure(&painter, &full_status, &status_font_use)
    };
    let compact_w = if compact_status.is_empty() {
        0.0
    } else {
        w::measure(&painter, &compact_status, &status_font_use)
    };
    let scope_min = 136.0;
    if !full_status.is_empty() && full_w + scope_min + 28.0 <= space {
        let sx = title_end + 16.0;
        painter.line_segment(
            [Pos2::new(sx - 10.0, cy - 10.0), Pos2::new(sx - 10.0, cy + 10.0)],
            Stroke::new(1.0, theme::border()),
        );
        let scope_max = (space - full_w - 28.0).clamp(40.0, 360.0);
        painter.text(
            Pos2::new(sx, cy),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &scope, &scope_font, scope_max),
            scope_font,
            theme::faint(),
        );
        painter.text(
            Pos2::new(status_right, cy),
            Align2::RIGHT_CENTER,
            &full_status,
            status_font_use,
            status_col,
        );
    } else if !compact_status.is_empty() && compact_w <= space {
        painter.text(
            Pos2::new(status_right, cy),
            Align2::RIGHT_CENTER,
            &compact_status,
            status_font_use,
            status_col,
        );
    } else if !full_status.is_empty() && space > 50.0 {
        let fitted = w::fit_text(&painter, &full_status, &status_font_use, space.min(180.0));
        painter.text(
            Pos2::new(status_right, cy),
            Align2::RIGHT_CENTER,
            fitted,
            status_font_use,
            status_col,
        );
    }
}

fn header_button(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    id: &str,
    active: bool,
    accent: Color32,
) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let hovered = resp.hovered();
    let fill = if active {
        theme::alpha(accent, 26)
    } else if hovered {
        theme::raised()
    } else {
        theme::panel()
    };
    let border = if active || hovered {
        theme::alpha(accent, 180)
    } else {
        theme::border()
    };
    painter.rect_filled(rect, CornerRadius::same(3), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(3),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let color = if active || hovered {
        accent
    } else {
        theme::dim()
    };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::sans_md(11.5),
        color,
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn network_scope(snap: &Snapshot) -> String {
    if let Some(s) = snap.scan.subnets.first() {
        if snap.scan.subnets.len() > 1 {
            return format!("{s} +{}", snap.scan.subnets.len() - 1);
        }
        return s.clone();
    }
    if let Some(iface) = snap.capture.iface.as_deref() {
        return iface.to_owned();
    }
    if snap.simulated || snap.capture.mode == "demo" {
        return "simulated LAN".to_owned();
    }
    "local network".to_owned()
}

// ---------------------------------------------------------------------------
// Error banner
// ---------------------------------------------------------------------------

pub(crate) fn draw_error_banner(ui: &mut Ui, rect: Rect, err: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::error_bg());
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::critical(), 140)),
    );
    let cy = rect.center().y;
    let x = rect.left() + 24.0;
    let tag_font = theme::sans_bd(10.5);
    let tag_font_measure = tag_font.clone();
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        "CAPTURE",
        tag_font,
        theme::critical(),
    );
    let tag_w = w::measure(&painter, "CAPTURE", &tag_font_measure);
    let x = x + tag_w + 12.0;
    let close_rect =
        Rect::from_center_size(Pos2::new(rect.right() - 20.0, cy), Vec2::new(24.0, 24.0));
    let hint = "Run ./run.sh --demo if capture is unavailable.";
    let hint_font = theme::sans(11.0);
    let hint_w = w::measure(&painter, hint, &hint_font);
    let show_hint = rect.width() > 760.0;
    let hint_x = rect.right() - 42.0 - hint_w;
    let err_max = if show_hint {
        (hint_x - 16.0 - x).max(60.0)
    } else {
        (close_rect.left() - 10.0 - x).max(60.0)
    };
    let err_fitted = w::fit_text(&painter, err, &theme::sans_md(11.5), err_max);
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        err_fitted,
        theme::sans_md(11.5),
        theme::text(),
    );
    if show_hint && hint_x > x + 80.0 {
        painter.text(
            Pos2::new(hint_x, cy),
            Align2::LEFT_CENTER,
            hint,
            hint_font,
            theme::dim(),
        );
    }
    let resp = ui.interact(close_rect, ui.scope_id().with("err-close"), Sense::click());
    let color = if resp.hovered() { theme::text() } else { theme::dim() };
    painter.text(
        close_rect.center(),
        Align2::CENTER_CENTER,
        "×",
        theme::sans_md(16.0),
        color,
    );
    let clicked = resp.clicked();
    let _ = resp.on_hover_text("Dismiss");
    if clicked {
        state.error_dismissed = true;
    }
}

pub(crate) fn draw_notice_banner(ui: &mut Ui, rect: Rect, notice: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::notice_bg());
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::warn(), 140)),
    );
    let cy = rect.center().y;
    let x = rect.left() + 24.0;
    let tag = if notice.to_ascii_lowercase().contains("demo") {
        "DEMO"
    } else {
        "NOTICE"
    };
    let tag_font = theme::sans_bd(10.5);
    let tag_w = w::measure(&painter, tag, &tag_font);
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        tag,
        tag_font,
        theme::warn(),
    );
    let close_rect =
        Rect::from_center_size(Pos2::new(rect.right() - 20.0, cy), Vec2::new(24.0, 24.0));
    let text_x = x + tag_w + 12.0;
    let text_max = (close_rect.left() - 12.0 - text_x).max(60.0);
    painter.text(
        Pos2::new(text_x, cy),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, notice, &theme::sans_md(11.5), text_max),
        theme::sans_md(11.5),
        theme::text(),
    );
    let resp = ui.interact(
        close_rect,
        ui.scope_id().with("notice-close"),
        Sense::click(),
    );
    let color = if resp.hovered() { theme::text() } else { theme::dim() };
    painter.text(
        close_rect.center(),
        Align2::CENTER_CENTER,
        "×",
        theme::sans_md(16.0),
        color,
    );
    if resp.clicked() {
        state.notice_dismissed = true;
    }
}

pub(crate) fn draw_fallback_banner(ui: &mut Ui, rect: Rect, reason: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::notice_bg());
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::info(), 140)),
    );
    let cy = rect.center().y;
    let x = rect.left() + 24.0;
    let tag = "AUTONOMOUS";
    let tag_font = theme::sans_bd(10.0);
    let tag_w = w::measure(&painter, tag, &tag_font);
    painter.text(Pos2::new(x, cy), Align2::LEFT_CENTER, tag, tag_font, theme::info());
    let close_rect =
        Rect::from_center_size(Pos2::new(rect.right() - 20.0, cy), Vec2::new(24.0, 24.0));
    let text_x = x + tag_w + 12.0;
    let text_max = (close_rect.left() - 12.0 - text_x).max(60.0);
    painter.text(
        Pos2::new(text_x, cy),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, reason, &theme::sans_md(11.5), text_max),
        theme::sans_md(11.5),
        theme::text(),
    );
    let resp = ui.interact(close_rect, ui.scope_id().with("fallback-close"), Sense::click());
    let color = if resp.hovered() { theme::text() } else { theme::dim() };
    painter.text(close_rect.center(), Align2::CENTER_CENTER, "×", theme::sans_md(16.0), color);
    if resp.clicked() {
        state.fallback_dismissed = true;
    }
}

pub(crate) fn draw_toast(ui: &mut Ui, state: &mut UiState) {
    let Some((msg, at)) = state.toast.clone() else {
        return;
    };
    if at.elapsed() > Duration::from_secs(5) {
        state.toast = None;
        return;
    }
    let full = ui.max_rect();
    let font = theme::sans_md(11.5);
    let max_w = (full.width() * 0.55).clamp(220.0, 620.0);
    let painter = ui.painter().with_clip_rect(full);
    let fitted = w::fit_text(&painter, &msg, &font, max_w - 34.0);
    let tw = w::measure(&painter, &fitted, &font);
    let w_box = (tw + 32.0).min(max_w);
    let rect = Rect::from_min_size(
        Pos2::new(full.right() - w_box - 18.0, full.bottom() - 46.0),
        Vec2::new(w_box, 32.0),
    );
    painter.rect_filled(rect, CornerRadius::same(3), theme::panel());
    painter.rect_stroke(
        rect,
        CornerRadius::same(3),
        Stroke::new(1.0, theme::alpha(theme::accent(), 170)),
        StrokeKind::Inside,
    );
    painter.text(
        Pos2::new(rect.left() + 14.0, rect.center().y),
        Align2::LEFT_CENTER,
        fitted,
        font,
        theme::text(),
    );
    ui.ctx().request_repaint_after(Duration::from_millis(250));
}
