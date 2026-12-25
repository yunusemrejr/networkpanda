//! Command palette: one keyboard-first jump target across devices, flows,
//! findings, autonomous patterns and console actions.

use crate::gui::{dashboards_model, theme, widgets as w, TimeWindow, UiState, View};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Sense, Stroke, Ui, Vec2};
use np_core::model::Snapshot;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq)]
pub enum PaletteAction {
    OpenView(View),
    OpenDashboard(String),
    SetTimeWindow(TimeWindow),
    InspectDevice(Ipv4Addr),
    OpenFlow(u64),
    OpenFinding(String),
    OpenPattern(String),
    OpenEvent(String),
    Scan,
    CancelScan,
    TogglePause,
    CycleTheme,
    ExportReport,
    CopyReport,
    ShowHelp,
    RenameDevice(Ipv4Addr),
    ToggleMute(String),
}

#[derive(Clone, Debug)]
pub struct PaletteHit {
    pub kind: &'static str,
    pub title: String,
    pub subtitle: String,
    pub action: PaletteAction,
}

fn action_hits(snap: &Snapshot, state: &UiState) -> Vec<PaletteHit> {
    let mut hits = Vec::new();
    if snap.scan.running {
        hits.push(PaletteHit {
            kind: "ACTION",
            title: "Cancel network scan".to_owned(),
            subtitle: "Stop probing local subnets now".to_owned(),
            action: PaletteAction::CancelScan,
        });
    } else {
        hits.push(PaletteHit {
            kind: "ACTION",
            title: "Scan network".to_owned(),
            subtitle: "Probe local subnets for devices and open ports (S)".to_owned(),
            action: PaletteAction::Scan,
        });
    }
    hits.push(PaletteHit {
        kind: "ACTION",
        title: if state.paused {
            "Resume live view".to_owned()
        } else {
            "Pause live view".to_owned()
        },
        subtitle: "Freeze the snapshot while you investigate (Space)".to_owned(),
        action: PaletteAction::TogglePause,
    });
    hits.push(PaletteHit {
        kind: "ACTION",
        title: format!("Switch theme (current: {})", theme::mode().label()),
        subtitle: "Cycle Obsidian / Alabaster / High contrast (T)".to_owned(),
        action: PaletteAction::CycleTheme,
    });
    hits.push(PaletteHit {
        kind: "ACTION",
        title: "Export HTML incident report".to_owned(),
        subtitle: "Write a self-contained offline report with SVG charts".to_owned(),
        action: PaletteAction::ExportReport,
    });
    hits.push(PaletteHit {
        kind: "ACTION",
        title: "Copy incident brief".to_owned(),
        subtitle: "Copy a Markdown summary to the clipboard".to_owned(),
        action: PaletteAction::CopyReport,
    });
    for view in [
        View::Overview,
        View::Devices,
        View::Traffic,
        View::Threats,
        View::Network,
        View::Timeline,
        View::Patterns,
        View::Dashboards,
    ] {
        hits.push(PaletteHit {
            kind: "VIEW",
            title: format!("Open {}", view.name()),
            subtitle: format!("Switch to view {}", view.index() + 1),
            action: PaletteAction::OpenView(view),
        });
    }
    for &win in TimeWindow::ALL {
        hits.push(PaletteHit {
            kind: "WINDOW",
            title: format!("Set time window to {}", win.label()),
            subtitle: "Slice all telemetry charts to this rolling window".to_owned(),
            action: PaletteAction::SetTimeWindow(win),
        });
    }
    hits.push(PaletteHit {
        kind: "HELP",
        title: "Keyboard shortcuts & navigation".to_owned(),
        subtitle: "Show all keys and investigation gestures (?)".to_owned(),
        action: PaletteAction::ShowHelp,
    });
    if let Some(ip) = state.selected_device {
        if let Some(d) = snap.devices.iter().find(|d| d.ip == ip) {
            hits.push(PaletteHit {
                kind: "DEVICE",
                title: format!("Rename {}", state.device_label(d)),
                subtitle: format!("Set a local alias for {ip}"),
                action: PaletteAction::RenameDevice(ip),
            });
        }
    }
    if let Some(fid) = &state.selected_finding {
        if let Some(f) = snap.findings.iter().find(|f| &f.id == fid) {
            let muted = state.finding_muted(&f.id);
            hits.push(PaletteHit {
                kind: "ACTION",
                title: format!("{} finding: {}", if muted { "Unmute" } else { "Mute" }, f.title),
                subtitle: format!("{} · {}", f.severity.label(), f.category),
                action: PaletteAction::ToggleMute(f.id.clone()),
            });
        }
    }
    hits
}

/// Build the ranked result list for the current query.
pub fn build_hits(snap: &Snapshot, state: &UiState) -> Vec<PaletteHit> {
    let query = state.palette_query.trim().to_ascii_lowercase();
    let matches = |kind: &str, title: &str, subtitle: &str| -> bool {
        if query.is_empty() {
            return true;
        }
        format!("{kind} {title} {subtitle}")
            .to_ascii_lowercase()
            .contains(&query)
    };
    let empty_q = query.is_empty();
    let mut out: Vec<PaletteHit> = action_hits(snap, state)
        .into_iter()
        .filter(|h| matches(h.kind, &h.title, &h.subtitle))
        .take(if empty_q { 12 } else { 40 })
        .collect();

    // Devices: highest risk first, then current traffic.
    let mut devices: Vec<&np_core::model::Device> = snap.devices.iter().collect();
    devices.sort_by(|a, b| {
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
    for d in devices.into_iter().take(if empty_q { 6 } else { 20 }) {
        let name = state.device_label(d);
        let title = format!("{name} · {}", d.ip);
        let subtitle = format!(
            "{} · risk {:.0} {} · ↓ {} ↑ {} Mbps",
            if d.device_type.is_empty() {
                "unknown"
            } else {
                &d.device_type
            },
            d.risk,
            d.risk_level.label(),
            w::mbps(d.down_mbps),
            w::mbps(d.up_mbps)
        );
        if matches("DEVICE", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "DEVICE",
                title,
                subtitle,
                action: PaletteAction::InspectDevice(d.ip),
            });
        }
    }

    // Flows: busiest first.
    let mut flows: Vec<&np_core::model::FlowView> = snap.flows.iter().collect();
    flows.sort_by(|a, b| {
        b.rate_mbps
            .partial_cmp(&a.rate_mbps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.bytes.cmp(&a.bytes))
    });
    for f in flows.into_iter().take(if empty_q { 6 } else { 24 }) {
        let dev = if f.device_name.is_empty() {
            f.device_ip.to_string()
        } else {
            f.device_name.clone()
        };
        let peer = if f.peer_label.is_empty() {
            format!("{}:{}", f.peer_ip, f.peer_port)
        } else {
            format!("{} · {}:{}", f.peer_label, f.peer_ip, f.peer_port)
        };
        let title = format!("{dev} → {peer}");
        let subtitle = format!(
            "{} · {} · {} Mbps · {} · {}",
            f.class_label,
            f.proto,
            w::mbps(f.rate_mbps),
            w::human_bytes(f.bytes),
            f.direction
        );
        if matches("FLOW", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "FLOW",
                title,
                subtitle,
                action: PaletteAction::OpenFlow(f.id),
            });
        }
    }

    // Findings: active first by severity.
    let mut findings: Vec<&np_core::model::Finding> = snap.findings.iter().collect();
    findings.sort_by(|a, b| {
        b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
            b.last_seen
                .partial_cmp(&a.last_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    for f in findings.into_iter().take(if empty_q { 6 } else { 20 }) {
        let dev = f
            .device_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "network-wide".to_owned());
        let title = f.title.clone();
        let muted = state.finding_muted(&f.id);
        let subtitle = format!(
            "{} · {} · {}{}",
            f.severity.label(),
            dev,
            f.category,
            if muted { " · muted" } else { "" }
        );
        if matches("FINDING", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "FINDING",
                title,
                subtitle,
                action: PaletteAction::OpenFinding(f.id.clone()),
            });
        }
    }

    // Autonomous patterns: highest severity and rate first.
    let mut patterns: Vec<&np_core::model::NetworkPattern> = snap.patterns.iter().collect();
    patterns.sort_by(|a, b| {
        b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
            b.rate_mbps
                .partial_cmp(&a.rate_mbps)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    for p in patterns.into_iter().take(if empty_q { 5 } else { 16 }) {
        let title = format!("{} → {}", p.device_name, p.service_owner);
        let subtitle = format!(
            "{} · {} · {} Mbps · {}",
            p.rhythm,
            p.service_role,
            w::mbps(p.rate_mbps),
            w::human_bytes(p.bytes)
        );
        if matches("PATTERN", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "PATTERN",
                title,
                subtitle,
                action: PaletteAction::OpenPattern(p.id.clone()),
            });
        }
    }

    // Dashboards (built-in presets + user-created custom boards).
    for d in dashboards_model::all_dashboards(&state.profile).into_iter().take(if empty_q { 8 } else { 24 }) {
        let subtitle = format!(
            "{} · {} widgets · {}",
            if d.builtin { "built-in" } else { "custom" },
            d.widgets.len(),
            d.subtitle
        );
        if matches("DASHBOARD", &d.title, &subtitle) {
            out.push(PaletteHit {
                kind: "DASHBOARD",
                title: d.title,
                subtitle,
                action: PaletteAction::OpenDashboard(d.id),
            });
        }
    }

    // Network interfaces.
    for iface in &snap.interfaces {
        let title = format!("Interface {} ({})", iface.name, iface.operstate);
        let subtitle = format!(
            "↓ {} ↑ {} Mbps · {} · {} drops · {} errors",
            w::mbps(iface.rx_mbps),
            w::mbps(iface.tx_mbps),
            iface.link_type,
            iface.rx_dropped + iface.tx_dropped,
            iface.rx_errors + iface.tx_errors
        );
        if matches("IFACE", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "IFACE",
                title,
                subtitle,
                action: PaletteAction::OpenDashboard("interfaces-engine".to_owned()),
            });
        }
    }

    // Recent timeline events.
    for ev in snap.events.iter().take(if empty_q { 4 } else { 16 }) {
        let title = ev.text.clone();
        let subtitle = format!("{} · {} UTC", ev.kind, w::utc_hms(ev.t));
        if matches("EVENT", &title, &subtitle) {
            out.push(PaletteHit {
                kind: "EVENT",
                title,
                subtitle,
                action: PaletteAction::OpenEvent(crate::gui::views::timeline::event_key(ev)),
            });
        }
    }

    out.truncate(56);
    out
}

fn kind_color(kind: &str) -> Color32 {
    match kind {
        "ACTION" => theme::accent(),
        "VIEW" => theme::info(),
        "DASHBOARD" => theme::accent(),
        "WINDOW" => theme::info(),
        "IFACE" => theme::file(),
        "DEVICE" => theme::ok(),
        "FLOW" => theme::file(),
        "FINDING" => theme::high(),
        "PATTERN" => theme::upload(),
        "EVENT" => theme::warn(),
        "HELP" => theme::dns(),
        _ => theme::dim(),
    }
}

pub fn show(ui: &mut Ui, snap: &Snapshot, state: &mut UiState) -> Option<PaletteAction> {
    let ctx = ui.ctx().clone();
    let mut chosen: Option<PaletteAction> = None;
    let focus = state.palette_focus;
    state.palette_focus = false;
    egui::Area::new(egui::Id::unique("np-palette"))
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 82.0))
        .show(&ctx, |ui| {
            egui::Frame::NONE
                .fill(theme::panel())
                .stroke(Stroke::new(1.0, theme::alpha(theme::accent(), 150)))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(620.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("JUMP TO")
                                .font(theme::sans_bd(10.5))
                                .color(theme::accent()),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new("Ctrl K toggle · Esc close")
                                    .font(theme::sans(10.5))
                                    .color(theme::faint()),
                            );
                        });
                    });
                    ui.add_space(6.0);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut state.palette_query)
                            .id(egui::Id::unique("np-palette-input"))
                            .hint_text("Search devices, flows, findings, patterns, dashboards, interfaces, events…")
                            .desired_width(620.0)
                            .font(theme::sans(13.0))
                            .margin(egui::Margin::symmetric(0, 6)),
                    );
                    if focus {
                        resp.request_focus();
                    }
                    ui.add_space(8.0);
                    let line = ui.max_rect();
                    let painter = ui.painter();
                    painter.line_segment(
                        [
                            Pos2::new(line.left(), ui.cursor().top()),
                            Pos2::new(line.right(), ui.cursor().top()),
                        ],
                        Stroke::new(1.0, theme::border()),
                    );
                    ui.add_space(6.0);
                    let hits = build_hits(snap, state);
                    let hit_count = hits.len();
                    if hits.is_empty() {
                        ui.add_space(22.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("No matches")
                                    .font(theme::sans_sb(13.0))
                                    .color(theme::text()),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "Try a device name, IP, port, pattern, class or action such as scan or theme.",
                                )
                                .font(theme::sans(11.0))
                                .color(theme::faint()),
                            );
                        });
                        ui.add_space(22.0);
                    } else {
                        state.palette_index = state.palette_index.min(hits.len() - 1);
                        egui::ScrollArea::vertical()
                            .id_salt("np-palette-scroll")
                            .max_height(380.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                for (idx, hit) in hits.iter().enumerate() {
                                    let selected = idx == state.palette_index;
                                    let (rect, resp) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), 42.0),
                                        Sense::click(),
                                    );
                                    let p = ui.painter();
                                    if selected {
                                        p.rect_filled(
                                            rect,
                                            CornerRadius::same(2),
                                            theme::alpha(theme::accent(), 22),
                                        );
                                        p.rect_stroke(
                                            rect,
                                            CornerRadius::same(2),
                                            Stroke::new(1.0, theme::alpha(theme::accent(), 110)),
                                            egui::StrokeKind::Inside,
                                        );
                                    } else if resp.hovered() {
                                        p.rect_filled(
                                            rect,
                                            CornerRadius::same(2),
                                            theme::alpha(theme::raised(), 170),
                                        );
                                    }
                                    let col = kind_color(hit.kind);
                                    p.text(
                                        Pos2::new(rect.left() + 12.0, rect.center().y),
                                        Align2::LEFT_CENTER,
                                        hit.kind,
                                        theme::sans_md(9.5),
                                        col,
                                    );
                                    let title_x = rect.left() + 78.0;
                                    let max_w = rect.right() - title_x - 10.0;
                                    p.text(
                                        Pos2::new(title_x, rect.top() + 13.0),
                                        Align2::LEFT_CENTER,
                                        w::fit_text(p, &hit.title, &theme::sans_sb(12.0), max_w),
                                        theme::sans_sb(12.0),
                                        theme::text(),
                                    );
                                    p.text(
                                        Pos2::new(title_x, rect.top() + 29.0),
                                        Align2::LEFT_CENTER,
                                        w::fit_text(
                                            p,
                                            &hit.subtitle,
                                            &theme::sans(10.5),
                                            max_w,
                                        ),
                                        theme::sans(10.5),
                                        theme::faint(),
                                    );
                                    if resp.hovered() {
                                        state.palette_index = idx;
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if resp.clicked() {
                                        chosen = Some(hit.action.clone());
                                    }
                                }
                            });
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("↑↓ Navigate  ·  Enter Open  ·  Esc Close")
                                .font(theme::sans(10.5))
                                .color(theme::faint()),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(format!("{hit_count} results"))
                                    .font(theme::sans(10.5))
                                    .color(theme::faint()),
                            );
                        });
                    });
                });
        });
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Backend;
    use crate::preview::PreviewBackend;

    #[test]
    fn palette_finds_devices_flows_findings_patterns_and_actions() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let mut state = UiState { palette_query: "ipc-001".to_owned(), ..Default::default() };
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.kind == "DEVICE"));
        assert!(hits.iter().any(|h| h.kind == "FINDING"));
        state.palette_query = "report".to_owned();
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.action == PaletteAction::ExportReport));
        state.palette_query = "theme".to_owned();
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.action == PaletteAction::CycleTheme));
        state.palette_query = "netflix".to_owned();
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.kind == "FLOW"));
        assert!(hits.iter().any(|h| h.kind == "PATTERN"));
    }

    #[test]
    fn palette_query_is_case_insensitive_and_bounded() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let mut state = UiState { palette_query: "SCAN".to_owned(), ..Default::default() };
        assert!(build_hits(&snap, &state)
            .iter()
            .any(|h| h.action == PaletteAction::Scan));
        state.palette_query.clear();
        let empty_hits = build_hits(&snap, &state);
        assert!(empty_hits.len() <= 56);
        for kind in ["DEVICE", "FLOW", "FINDING", "PATTERN", "DASHBOARD", "IFACE", "EVENT"] {
            assert!(
                empty_hits.iter().any(|h| h.kind == kind),
                "empty palette query should still expose {kind} hits"
            );
        }

        state.palette_query = "transport".to_owned();
        assert!(build_hits(&snap, &state)
            .iter()
            .any(|h| matches!(&h.action, PaletteAction::OpenDashboard(id) if id == "transport-health")));

        state.palette_query = "wlan0".to_owned();
        assert!(build_hits(&snap, &state).iter().any(|h| h.kind == "IFACE"));

        state.palette_query = "10m".to_owned();
        assert!(build_hits(&snap, &state)
            .iter()
            .any(|h| h.action == PaletteAction::SetTimeWindow(TimeWindow::TenMin)));
    }
}
