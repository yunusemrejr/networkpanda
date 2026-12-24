//! Command palette: one keyboard-first jump target across devices, flows,
//! findings and console actions.

use crate::gui::theme;
use crate::gui::{widgets as w, UiState, View};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use np_core::model::Snapshot;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq)]
pub enum PaletteAction {
    OpenView(View),
    InspectDevice(Ipv4Addr),
    OpenFlow(u64),
    OpenFinding(String),
    Scan,
    CancelScan,
    TogglePause,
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
        title: "Export HTML incident report".to_owned(),
        subtitle: "Write a self-contained offline report to Downloads".to_owned(),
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
    ] {
        hits.push(PaletteHit {
            kind: "VIEW",
            title: format!("Open {}", view.name()),
            subtitle: format!("Switch to view {}", view.index() + 1),
            action: PaletteAction::OpenView(view),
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
    let mut out: Vec<PaletteHit> = action_hits(snap, state)
        .into_iter()
        .filter(|h| matches(h.kind, &h.title, &h.subtitle))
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
    for d in devices.into_iter().take(20) {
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
    for f in flows.into_iter().take(24) {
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
        let title = format!("{dev} -> {peer}");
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
    for f in findings.into_iter().take(20) {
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
    out.truncate(48);
    out
}

fn kind_color(kind: &str) -> Color32 {
    match kind {
        "ACTION" => theme::ACCENT,
        "VIEW" => theme::INFO,
        "DEVICE" => theme::OK,
        "FLOW" => theme::FILE,
        "FINDING" => theme::HIGH,
        "HELP" => theme::DNS,
        _ => theme::DIM,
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
                .fill(theme::PANEL)
                .stroke(Stroke::new(1.0, theme::alpha(theme::ACCENT, 150)))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(620.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("JUMP TO")
                                .font(theme::sans_bd(10.5))
                                .color(theme::ACCENT),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new("Ctrl K toggle · Esc close")
                                    .font(theme::sans(10.5))
                                    .color(theme::FAINT),
                            );
                        });
                    });
                    ui.add_space(6.0);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut state.palette_query)
                            .id(egui::Id::unique("np-palette-input"))
                            .hint_text("Search devices, flows, findings, actions…")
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
                        Stroke::new(1.0, theme::BORDER),
                    );
                    ui.add_space(6.0);
                    let hits = build_hits(snap, state);
                    if hits.is_empty() {
                        ui.add_space(22.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("No matches")
                                    .font(theme::sans_sb(13.0))
                                    .color(theme::TEXT),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "Try a device name, IP, port, class or action such as scan or report.",
                                )
                                .font(theme::sans(11.0))
                                .color(theme::FAINT),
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
                                            theme::alpha(theme::ACCENT, 22),
                                        );
                                        p.rect_stroke(
                                            rect,
                                            CornerRadius::same(2),
                                            Stroke::new(1.0, theme::alpha(theme::ACCENT, 90)),
                                            egui::StrokeKind::Inside,
                                        );
                                        p.rect_filled(
                                            Rect::from_min_size(rect.min, Vec2::new(2.0, rect.height())),
                                            CornerRadius::ZERO,
                                            theme::ACCENT,
                                        );
                                    } else if resp.hovered() {
                                        p.rect_filled(
                                            rect,
                                            CornerRadius::same(2),
                                            theme::alpha(theme::RAISED, 170),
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
                                    let title_x = rect.left() + 76.0;
                                    let max_w = rect.right() - title_x - 10.0;
                                    p.text(
                                        Pos2::new(title_x, rect.top() + 13.0),
                                        Align2::LEFT_CENTER,
                                        w::fit_text(p, &hit.title, &theme::sans_sb(12.0), max_w),
                                        theme::sans_sb(12.0),
                                        theme::TEXT,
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
                                        theme::FAINT,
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
                                .color(theme::FAINT),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(format!("{} results", build_hits(snap, state).len()))
                                    .font(theme::sans(10.5))
                                    .color(theme::FAINT),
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
    fn palette_finds_devices_flows_findings_and_actions() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let mut state = UiState { palette_query: "ipc-001".to_owned(), ..Default::default() };
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.kind == "DEVICE"));
        assert!(hits.iter().any(|h| h.kind == "FINDING"));
        state.palette_query = "report".to_owned();
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.action == PaletteAction::ExportReport));
        state.palette_query = "netflix".to_owned();
        let hits = build_hits(&snap, &state);
        assert!(hits.iter().any(|h| h.kind == "FLOW"));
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
        assert!(build_hits(&snap, &state).len() <= 48);
    }
}
