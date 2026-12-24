//! Application shell: backend abstraction, window loop, application bar,
//! view heading, error banner and view dispatch.

pub mod brand;
pub mod palette;
pub mod theme;
pub mod views;
pub mod widgets;

use crate::gui::widgets as w;
use crate::profile::Profile;
use crate::report;
use eframe::egui;
use egui::{
    Align2, Color32, CornerRadius, CursorIcon, Key, Modifiers, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, Vec2, ViewportCommand,
};
use np_core::model::{Device, RiskLevel, Severity, Snapshot};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The only seam the GUI needs to the engine.
pub trait Backend: Send + 'static {
    fn snapshot(&self) -> Snapshot;
    fn request_scan(&self);
    fn request_scan_cancel(&self) {}
    /// True while a discovery scan is actually in flight (live truth, not the
    /// possibly frozen snapshot) so the UI keeps repainting during a pause.
    fn scan_busy_signal(&self) -> bool {
        false
    }
    /// Seconds between automatic discovery rescans while live; `None` disables
    /// auto-rescan. Backends that own a live LAN session opt in explicitly.
    fn auto_rescan_secs(&self) -> Option<u64> {
        None
    }
    /// True when the backend's ML engine is healthy; surfaced as a startup
    /// notice instead of failing mid-session.
    fn ml_healthy(&self) -> bool {
        true
    }
    /// Automatic rescan start: never records manual activity.
    fn auto_start_scan(&self) {
        self.request_scan();
    }
    fn start_scan_inner(&self, manual: bool) {
        let _ = manual;
        self.request_scan();
    }
    /// Cancel with manual activity recorded so the auto window restarts.
    fn cancel_scan(&self) {
        self.request_scan_cancel();
    }
    fn manual_scan_requested(&self) -> bool {
        false
    }
    fn clear_manual_scan(&self) {}
}

#[derive(Clone, Debug, Default)]
pub struct GuiOptions {
    /// 0 overview, 1 devices, 2 traffic, 3 threats, 4 network, 5 timeline.
    pub start_view: Option<usize>,
    /// Save one PNG then exit 0.
    pub screenshot: Option<PathBuf>,
    /// Wait so animations and charts fill in before the screenshot.
    pub screenshot_delay_ms: u64,
    pub initial_device: Option<Ipv4Addr>,
    pub initial_query: Option<String>,
    /// Shown in a dismissible banner, e.g. after live capture fell back to demo.
    pub startup_notice: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TrafficSort {
    #[default]
    Rate,
    Traffic,
    Packets,
    Age,
    Device,
    Class,
}

impl TrafficSort {
    pub fn label(self) -> &'static str {
        match self {
            TrafficSort::Rate => "Rate",
            TrafficSort::Traffic => "Traffic",
            TrafficSort::Packets => "Packets",
            TrafficSort::Age => "Age",
            TrafficSort::Device => "Device",
            TrafficSort::Class => "Class",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TrafficScope {
    #[default]
    All,
    Active,
    Outbound,
    Inbound,
    Lan,
}

impl TrafficScope {
    pub fn label(self) -> &'static str {
        match self {
            TrafficScope::All => "All traffic",
            TrafficScope::Active => "Active now",
            TrafficScope::Outbound => "Outbound",
            TrafficScope::Inbound => "Inbound",
            TrafficScope::Lan => "LAN",
        }
    }
    pub fn matches(self, f: &np_core::model::FlowView, now: f64) -> bool {
        match self {
            TrafficScope::All => true,
            TrafficScope::Active => f.last_seen >= now - 60.0,
            TrafficScope::Outbound => f.direction == "outbound" || f.direction == "local",
            TrafficScope::Inbound => f.direction == "inbound",
            TrafficScope::Lan => f.direction == "lan",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DeviceSort {
    #[default]
    Risk,
    Traffic,
    Name,
    Ip,
}

impl DeviceSort {
    pub fn label(self) -> &'static str {
        match self {
            DeviceSort::Risk => "Risk",
            DeviceSort::Traffic => "Traffic",
            DeviceSort::Name => "Name",
            DeviceSort::Ip => "IP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[derive(Default)]
pub enum View {
    #[default]
    Overview,
    Devices,
    Traffic,
    Threats,
    Network,
    Timeline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TimelineLens {
    #[default]
    All,
    Threats,
    Devices,
    Scans,
    Resolved,
}

impl View {
    pub fn from_index(i: usize) -> Self {
        match i {
            1 => View::Devices,
            2 => View::Traffic,
            3 => View::Threats,
            4 => View::Network,
            5 => View::Timeline,
            _ => View::Overview,
        }
    }
    pub fn index(self) -> usize {
        match self {
            View::Overview => 0,
            View::Devices => 1,
            View::Traffic => 2,
            View::Threats => 3,
            View::Network => 4,
            View::Timeline => 5,
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "overview" | "0" => Some(View::Overview),
            "devices" | "1" => Some(View::Devices),
            "traffic" | "2" => Some(View::Traffic),
            "threats" | "3" => Some(View::Threats),
            "network" | "4" => Some(View::Network),
            "timeline" | "5" => Some(View::Timeline),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            View::Overview => "Overview",
            View::Devices => "Devices",
            View::Traffic => "Traffic",
            View::Threats => "Threats",
            View::Network => "Network",
            View::Timeline => "Timeline",
        }
    }
}

#[derive(Default)]
pub struct UiState {
    pub view: View,
    pub selected_device: Option<Ipv4Addr>,
    pub device_search: String,
    pub device_filter: Option<RiskLevel>,
    pub device_sort: DeviceSort,
    pub traffic_search: String,
    pub traffic_class: Option<String>,
    pub traffic_sort: TrafficSort,
    pub traffic_sort_desc: bool,
    pub traffic_scope: TrafficScope,
    pub selected_flow: Option<u64>,
    pub focus_device_search: bool,
    pub focus_traffic_search: bool,
    pub error_dismissed: bool,
    pub notice_dismissed: bool,
    pub startup_notice: Option<String>,
    pub selected_finding: Option<String>,
    pub selected_event: Option<String>,
    pub timeline_lens: TimelineLens,
    pub threat_search: String,
    pub threat_severity: Option<Severity>,
    pub show_muted_findings: bool,
    pub focus_threat_search: bool,
    pub profile: Profile,
    pub rename_device: Option<(Ipv4Addr, String)>,
    pub rename_focus: bool,
    pub palette_open: bool,
    pub palette_query: String,
    pub palette_index: usize,
    pub palette_focus: bool,
    pub help_open: bool,
    pub paused: bool,
    pub toast: Option<(String, Instant)>,
}


impl UiState {
    /// Select from a map node / recommendation / finding / table: jump to Devices.
    pub fn inspect(&mut self, ip: Ipv4Addr) {
        self.selected_device = Some(ip);
        self.view = View::Devices;
        self.device_search.clear();
        self.device_filter = None;
    }

    pub fn inspect_flow(&mut self, id: u64) {
        self.selected_flow = Some(id);
        self.view = View::Traffic;
        self.traffic_search.clear();
        self.traffic_class = None;
        self.traffic_scope = TrafficScope::All;
    }

    pub fn open_finding(&mut self, id: String, muted: bool) {
        self.selected_finding = Some(id);
        self.view = View::Threats;
        self.threat_search.clear();
        self.threat_severity = None;
        self.show_muted_findings = muted;
    }

    pub fn device_label(&self, d: &Device) -> String {
        self.profile.device_name(d)
    }

    pub fn finding_muted(&self, id: &str) -> bool {
        self.profile.is_finding_muted(id)
    }

    pub fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    pub fn copy_text(&mut self, ctx: &egui::Context, label: &str, text: String) {
        ctx.copy_text(text);
        self.toast(format!("{label} copied to clipboard"));
    }

    pub fn copy_report(&mut self, ctx: &egui::Context, snap: &Snapshot) {
        let md = report::report_markdown(snap, &self.profile);
        self.copy_text(ctx, "Incident brief", md);
    }

    pub fn export_report(&mut self, snap: &Snapshot) {
        match report::export_html(snap, &self.profile) {
            Ok(path) => self.toast(format!("Report saved · {}", path.display())),
            Err(e) => self.toast(format!("Report export failed · {e}")),
        }
    }

    pub fn start_rename(&mut self, ip: Ipv4Addr, current: String) {
        self.rename_device = Some((ip, current));
        self.rename_focus = true;
    }

    pub fn clear_filters(&mut self) {
        self.device_search.clear();
        self.traffic_search.clear();
        self.threat_search.clear();
        self.device_filter = None;
        self.traffic_class = None;
        self.traffic_scope = TrafficScope::All;
        self.timeline_lens = TimelineLens::All;
        self.threat_severity = None;
        self.show_muted_findings = false;
    }
}

struct ShotState {
    path: PathBuf,
    delay_ms: u64,
    requested: bool,
    requested_at: Option<Instant>,
    saved: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    closed: bool,
}

struct App {
    backend: Box<dyn Backend>,
    snap: Snapshot,
    state: UiState,
    auto_next: Option<Instant>,
    last_fetch: Instant,
    shot: Option<ShotState>,
    ml_rate: f32,
    last_ml_infers: u64,
    last_ml_time: Instant,
}

impl App {
    fn new(
        backend: Box<dyn Backend>,
        options: GuiOptions,
        saved: Arc<AtomicBool>,
        failed: Arc<AtomicBool>,
    ) -> Self {
        let snap = backend.snapshot();
        let profile = Profile::load();
        let mut state = UiState {
            view: View::from_index(options.start_view.unwrap_or(0)),
            startup_notice: options.startup_notice.clone(),
            profile,
            ..Default::default()
        };
        if let Some(err) = state.profile.load_error.clone() {
            state.toast(err);
        }
        if let Some(q) = options.initial_query.clone() {
            state.device_search = q.clone();
            state.traffic_search = q;
        }
        state.selected_device = options
            .initial_device
            .filter(|ip| snap.devices.iter().any(|d| d.ip == *ip))
            .or_else(|| {
                snap.devices
                    .iter()
                    .max_by(|a, b| {
                        a.risk
                            .partial_cmp(&b.risk)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| {
                                (a.down_mbps + a.up_mbps)
                                    .partial_cmp(&(b.down_mbps + b.up_mbps))
                                    .unwrap_or(std::cmp::Ordering::Equal)
                            })
                    })
                    .map(|d| d.ip)
            });
        let shot = options.screenshot.map(|path| ShotState {
            path,
            delay_ms: options.screenshot_delay_ms,
            requested: false,
            requested_at: None,
            saved,
            failed,
            closed: false,
        });
        let auto_interval = backend.auto_rescan_secs();
        Self {
            backend,
            snap,
            state,
            auto_next: auto_interval.map(|s| Instant::now() + Duration::from_secs(s)),
            last_fetch: Instant::now(),
            shot,
            ml_rate: 0.0,
            last_ml_infers: 0,
            last_ml_time: Instant::now(),
        }
    }

    fn validate_selection(&mut self) {
        if let Some(ip) = self.state.selected_device {
            if !self.snap.devices.iter().any(|d| d.ip == ip) {
                self.state.selected_device = None;
            }
        }
        if let Some(class) = &self.state.traffic_class {
            if !self.snap.class_totals.iter().any(|c| c.label == *class) {
                self.state.traffic_class = None;
            }
        }
        if let Some(id) = &self.state.selected_finding {
            if !self.snap.findings.iter().any(|f| &f.id == id) {
                let resolved = self.snap.resolved_findings.iter().any(|f| &f.id == id);
                if !resolved {
                    self.state.selected_finding = None;
                }
            }
        }
        if let Some(id) = self.state.selected_flow {
            if !self.snap.flows.iter().any(|f| f.id == id) {
                self.state.selected_flow = None;
            }
        }
    }

    fn handle_keys(&mut self, ctx: &egui::Context) {
        // Command palette toggle works even while a text field has focus.
        if ctx.input(|i| i.modifiers.command && i.key_pressed(Key::K)) {
            self.state.palette_open = !self.state.palette_open;
            if self.state.palette_open {
                self.state.palette_query.clear();
                self.state.palette_index = 0;
                self.state.palette_focus = true;
                self.state.help_open = false;
                ctx.memory_mut(|m| m.request_focus(egui::Id::unique("np-palette-input")));
            } else {
                ctx.memory_mut(|m| m.stop_text_input());
            }
            return;
        }

        // Rename dialog owns Enter/Escape while open.
        if self.state.rename_device.is_some() {
            let esc = ctx.input(|i| i.key_pressed(Key::Escape));
            let enter = ctx.input(|i| i.key_pressed(Key::Enter));
            if esc {
                self.state.rename_device = None;
                ctx.memory_mut(|m| m.stop_text_input());
                return;
            }
            if enter {
                if let Some((ip, name)) = self.state.rename_device.take() {
                    if self.state.profile.set_device_name(ip, &name) {
                        self.state.toast(format!("Saved name for {ip}"));
                    }
                }
                ctx.memory_mut(|m| m.stop_text_input());
                return;
            }
            return;
        }

        if self.state.palette_open {
            let esc = ctx.input(|i| i.key_pressed(Key::Escape));
            if esc {
                self.state.palette_open = false;
                ctx.memory_mut(|m| m.stop_text_input());
                return;
            }
            let down = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
            let up = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp));
            let enter = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
            let hits = palette::build_hits(&self.snap, &self.state);
            let count = hits.len();
            if count == 0 {
                self.state.palette_index = 0;
            } else {
                if down {
                    self.state.palette_index = (self.state.palette_index + 1) % count;
                }
                if up {
                    self.state.palette_index = (self.state.palette_index + count - 1) % count;
                }
                self.state.palette_index = self.state.palette_index.min(count - 1);
                if enter {
                    let action = hits[self.state.palette_index].action.clone();
                    self.execute_action(action, ctx);
                }
            }
            return;
        }

        if self.state.help_open {
            let esc = ctx.input(|i| i.key_pressed(Key::Escape));
            let q = ctx.input(|i| i.modifiers.shift && i.key_pressed(Key::Slash));
            if esc || q || ctx.input(|i| i.key_pressed(Key::Enter)) {
                self.state.help_open = false;
            }
            return;
        }

        let typing = ctx.memory(|m| m.focused().is_some());
        let esc = ctx.input(|i| i.key_pressed(Key::Escape));
        if esc {
            let has_filters = !self.state.device_search.is_empty()
                || !self.state.traffic_search.is_empty()
                || !self.state.threat_search.is_empty()
                || self.state.device_filter.is_some()
                || self.state.traffic_class.is_some()
                || self.state.traffic_scope != TrafficScope::All
                || self.state.threat_severity.is_some()
                || self.state.show_muted_findings
                || self.state.timeline_lens != TimelineLens::All;
            if self.state.selected_flow.is_some() {
                self.state.selected_flow = None;
            } else if has_filters {
                self.state.clear_filters();
            } else {
                self.state.selected_device = None;
                self.state.selected_finding = None;
                self.state.selected_event = None;
            }
            ctx.memory_mut(|m| m.stop_text_input());
            return;
        }
        if typing {
            return;
        }
        if ctx.input(|i| i.modifiers.shift && i.key_pressed(Key::Slash)) {
            self.state.help_open = true;
            return;
        }
        let keys = ctx.input(|i| {
            [
                i.key_pressed(Key::Num1),
                i.key_pressed(Key::Num2),
                i.key_pressed(Key::Num3),
                i.key_pressed(Key::Num4),
                i.key_pressed(Key::Num5),
                i.key_pressed(Key::Num6),
            ]
        });
        for (idx, pressed) in keys.iter().enumerate() {
            if *pressed {
                self.state.view = View::from_index(idx);
            }
        }
        if ctx.input(|i| i.key_pressed(Key::Space)) {
            self.state.paused = !self.state.paused;
            let msg = if self.state.paused {
                "Live view paused"
            } else {
                "Live view resumed"
            };
            self.state.toast(msg);
        }
        if ctx.input(|i| i.key_pressed(Key::S)) && !self.snap.scan.running {
            self.backend.request_scan();
            self.state.toast("Network scan started");
            self.last_fetch = Instant::now() - Duration::from_secs(1);
        }
        if ctx.input(|i| i.key_pressed(Key::Slash)) {
            match self.state.view {
                View::Traffic => self.state.focus_traffic_search = true,
                View::Devices => self.state.focus_device_search = true,
                View::Threats => self.state.focus_threat_search = true,
                _ => {
                    self.state.view = View::Devices;
                    self.state.focus_device_search = true;
                }
            }
        }
    }

    fn execute_action(&mut self, action: palette::PaletteAction, ctx: &egui::Context) {
        use palette::PaletteAction::*;
        self.state.palette_open = false;
        match action {
            OpenView(view) => self.state.view = view,
            InspectDevice(ip) => self.state.inspect(ip),
            OpenFlow(id) => self.state.inspect_flow(id),
            OpenFinding(id) => {
                let muted = self.state.finding_muted(&id);
                self.state.open_finding(id, muted);
            }
            Scan => {
                if self.snap.scan.running {
                    self.state.toast("Scan already running");
                } else {
                    self.backend.request_scan();
                    self.state.toast("Network scan started");
                }
            }
            CancelScan => {
                if self.backend.scan_busy_signal() {
                    self.backend.cancel_scan();
                    self.state.toast("Cancelling scan…");
                }
            }
            TogglePause => {
                self.state.paused = !self.state.paused;
                let msg = if self.state.paused {
                    "Live view paused"
                } else {
                    "Live view resumed"
                };
                self.state.toast(msg);
            }
            ExportReport => self.state.export_report(&self.snap),
            CopyReport => self.state.copy_report(ctx, &self.snap),
            ShowHelp => self.state.help_open = true,
            RenameDevice(ip) => {
                let current = self
                    .snap
                    .devices
                    .iter()
                    .find(|d| d.ip == ip)
                    .map(|d| self.state.device_label(d))
                    .unwrap_or_else(|| ip.to_string());
                self.state.start_rename(ip, current);
            }
            ToggleMute(id) => {
                let muted = self.state.profile.toggle_finding_muted(&id);
                self.state.toast(if muted {
                    "Finding muted · shown under Muted"
                } else {
                    "Finding restored to active list"
                });
            }
        }
    }

    fn update_shot(&mut self, ctx: &egui::Context) {
        let Some(shot) = self.shot.as_mut() else {
            return;
        };
        if shot.closed {
            return;
        }
        if shot.failed.load(Ordering::SeqCst) {
            eprintln!("networkpanda: screenshot failed");
            std::process::exit(1);
        }
        if shot.saved.load(Ordering::SeqCst) {
            shot.closed = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if shot.requested {
            // Safety: if the screenshot callback never arrives, close and exit.
            if let Some(at) = shot.requested_at {
                if at.elapsed() > Duration::from_secs(12) {
                    eprintln!("networkpanda: screenshot callback timed out");
                    std::process::exit(2);
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        let elapsed_ms = ctx.input(|i| i.time) * 1000.0;
        // ctx time starts near 0; use wall elapsed since app start instead.
        let _ = elapsed_ms;
        if self.last_fetch.elapsed() == Duration::ZERO {
            // no-op
        }
        if shot.requested_at.is_none() {
            shot.requested_at = Some(Instant::now());
        }
        let waited = shot
            .requested_at
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        if waited >= shot.delay_ms {
            shot.requested = true;
            let path = shot.path.clone();
            let saved = shot.saved.clone();
            let failed = shot.failed.clone();
            let ctx2 = ctx.clone();
            ctx.request_screenshot(move |image| {
                match save_png(&path, &image) {
                    Ok(()) => {
                        saved.store(true, Ordering::SeqCst);
                    }
                    Err(e) => {
                        eprintln!("networkpanda: could not save screenshot: {e}");
                        failed.store(true, Ordering::SeqCst);
                    }
                }
                ctx2.request_repaint();
            });
            ctx.request_repaint();
        } else {
            // Still waiting for the settle delay: keep the loop alive even when
            // the view is paused or idle, or the screenshot request never fires.
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn render(&mut self, ui: &mut egui::Ui) -> Option<palette::PaletteAction> {
        let ctx = ui.ctx().clone();
        let time = ctx.input(|i| i.time);
        let App {
            snap,
            state,
            ml_rate,
            ..
        } = self;
        let backend = self.backend.as_ref();
        let full = ui.max_rect();
        if full.width() < 200.0 || full.height() < 120.0 {
            return None;
        }
        paint_background(ui.painter(), full);

        // ---- Sidebar rail: mode, brand, scan, capture state ----
        let side_w = SIDE_W.min((full.width() * 0.24).clamp(196.0, 232.0));
        let side_rect =
            Rect::from_min_max(full.min, Pos2::new(full.left() + side_w, full.bottom()));
        draw_sidebar(ui, side_rect, snap, state, backend, time);
        let main_left = side_rect.right();

        // ---- View heading ----
        let head_h = 64.0;
        let head_rect = Rect::from_min_size(
            Pos2::new(main_left, full.top()),
            Vec2::new(full.right() - main_left, head_h),
        );
        draw_view_header(ui, head_rect, snap, state);
        let mut y = head_rect.bottom();

        // ---- Capture error banner ----
        if let Some(err) = snap.capture.error.clone() {
            if !state.error_dismissed {
                let banner = Rect::from_min_size(
                    Pos2::new(main_left, y),
                    Vec2::new(full.right() - main_left, 34.0),
                );
                draw_error_banner(ui, banner, &err, state);
                y += 34.0;
            }
        }

        // ---- Startup notice (e.g. live capture fell back to demo) ----
        if let Some(notice) = state.startup_notice.clone() {
            if !state.notice_dismissed {
                let banner = Rect::from_min_size(
                    Pos2::new(main_left, y),
                    Vec2::new(full.right() - main_left, 34.0),
                );
                draw_notice_banner(ui, banner, &notice, state);
                y += 34.0;
            }
        }

        let content_rect = Rect::from_min_max(Pos2::new(main_left, y), full.max);
        if content_rect.height() > 20.0 && content_rect.width() > 20.0 {
            draw_view(ui, content_rect, snap, state, backend, *ml_rate, time);
        }
        draw_toast(ui, state);
        if state.help_open {
            draw_help(ui, state);
        }
        if state.rename_device.is_some() {
            draw_rename(ui, state);
        }
        if state.palette_open {
            palette::show(ui, snap, state)
        } else {
            None
        }
    }

    fn pump_auto_rescan(&mut self, ctx: &egui::Context) {
        self.settle_manual_scan();
        // Manual activity is still pending: never start an automatic scan
        // while it is in flight, even if the deadline passed while busy.
        if self.backend.manual_scan_requested() {
            ctx.request_repaint_after(Duration::from_millis(250));
            return;
        }
        let Some(deadline) = self.auto_next else { return };
        let now = Instant::now();
        if now < deadline {
            return;
        }
        let secs = self.backend.auto_rescan_secs();
        if self.backend.scan_busy_signal() {
            // A scan is still in flight at the deadline: retry shortly instead
            // of stacking a concurrent scan on the LAN.
            self.auto_next = Some(now + Duration::from_secs(30));
            ctx.request_repaint_after(Duration::from_secs(30));
            return;
        }
        self.backend.auto_start_scan();
        self.auto_next = secs.map(|s| now + Duration::from_secs(s));
    }

    /// A manual scan (or cancel) just finished: restart the auto-rescan window
    /// so it cannot fire again right after user-initiated work.
    fn settle_manual_scan(&mut self) -> bool {
        if !self.backend.manual_scan_requested() || self.backend.scan_busy_signal() {
            return false;
        }
        self.backend.clear_manual_scan();
        match self.backend.auto_rescan_secs() {
            Some(secs) => self.auto_next = Some(Instant::now() + Duration::from_secs(secs)),
            None => self.auto_next = None,
        }
        true
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Fetch throttled to ~20 Hz max; repaints run at 4 Hz unpaused so the
        // fetch cadence follows the repaint loop; animations run at frame rate
        // from cached snapshot.
        // While paused the snapshot is frozen for inspection.
        if !self.state.paused && self.last_fetch.elapsed() >= Duration::from_millis(45) {
            let snap = self.backend.snapshot();
            let infers = snap.ml.flow_infers;
            let now = Instant::now();
            let dt = now.duration_since(self.last_ml_time).as_secs_f32();
            if dt >= 0.25 {
                if let Some(rate) = next_ml_rate(self.ml_rate, dt, self.last_ml_infers, infers) {
                    self.ml_rate = rate;
                }
                self.last_ml_infers = infers;
                self.last_ml_time = now;
            }
            self.snap = snap;
            self.last_fetch = now;
        } else if self.state.paused {
            /* While paused the snapshot is frozen for inspection, but scan
             * liveness must still reach the UI so controls and headers do not
             * show a stale scanning state. */
            self.snap.scan.running = self.backend.scan_busy_signal();
        }
        self.validate_selection();
        self.handle_keys(&ctx);
        if let Some(action) = self.render(ui) {
            self.execute_action(action, &ctx);
        }
        if let Some(Err(e)) = self.state.profile.save_if_dirty() {
            self.state.toast(format!("Could not save profile · {e}"));
        }
        self.update_shot(&ctx);
        self.pump_auto_rescan(&ctx);
        let busy = self.backend.scan_busy_signal();
        if busy {
            ctx.request_repaint_after(Duration::from_millis(50));
        } else if self.state.toast.is_some() || !self.state.paused {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else if let Some(deadline) = self.auto_next {
            // Paused with nothing animated: wake once at the next auto-rescan
            // deadline so scheduled discovery still happens while frozen.
            ctx.request_repaint_after(deadline.saturating_duration_since(Instant::now()));
        }
        /* Paused with nothing animated: no repaint loop; egui redraws on input. */
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = theme::BG;
        [
            c.r() as f32 / 255.0,
            c.g() as f32 / 255.0,
            c.b() as f32 / 255.0,
            1.0,
        ]
    }
}

fn next_ml_rate(current: f32, dt: f32, prev_infers: u64, infers: u64) -> Option<f32> {
    if dt < 0.2 {
        return None;
    }
    if prev_infers == 0 || infers < prev_infers {
        return if prev_infers > 0 && infers < prev_infers {
            Some(0.0)
        } else {
            None
        };
    }
    let delta = (infers - prev_infers) as f32 / dt;
    Some(if current <= 0.0 {
        delta
    } else {
        current * 0.7 + delta * 0.3
    })
}

fn draw_view(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    ml_rate: f32,
    time: f64,
) {
    match state.view {
        View::Overview => views::overview::show(ui, rect, snap, state, time),
        View::Devices => views::devices::show(ui, rect, snap, state, time),
        View::Traffic => views::traffic::show(ui, rect, snap, state, time),
        View::Threats => views::threats::show(ui, rect, snap, state, time),
        View::Network => views::network::show(ui, rect, snap, state, backend, ml_rate, time),
        View::Timeline => views::timeline::show(ui, rect, snap, state, time),
    }
}

// ---------------------------------------------------------------------------
// Screenshot writing
// ---------------------------------------------------------------------------

fn save_png(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let [w, h] = image.resolution();
    if w == 0 || h == 0 {
        return Err("empty image".to_owned());
    }
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let writer = std::io::BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, w as u32, h as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut header = encoder.write_header().map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(w * h * 4);
    for px in image.pixels() {
        let [r, g, b, a] = px.to_srgba_unmultiplied();
        bytes.extend_from_slice(&[r, g, b, a]);
    }
    header.write_image_data(&bytes).map_err(|e| e.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// run_gui
// ---------------------------------------------------------------------------

pub fn run_gui(backend: Box<dyn Backend>, options: GuiOptions) -> eframe::Result<()> {
    let size = std::env::var("NP_WINDOW_SIZE")
        .ok()
        .and_then(|s| {
            let (w, h) = s.split_once('x').or_else(|| s.split_once('X'))?;
            let w: f32 = w.trim().parse().ok()?;
            let h: f32 = h.trim().parse().ok()?;
            if w >= 800.0 && h >= 600.0 && w <= 8000.0 && h <= 8000.0 {
                Some([w, h])
            } else {
                None
            }
        })
        .unwrap_or([1440.0, 900.0]);

    let saved = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));

    if let Some(path) = options.screenshot.clone() {
        let saved_c = saved.clone();
        let delay = options.screenshot_delay_ms;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(delay.saturating_add(20_000)));
            if saved_c.load(Ordering::SeqCst) {
                // Saved but the event loop did not exit; do not hang forever.
                std::process::exit(0);
            } else {
                eprintln!("networkpanda: screenshot timed out (no frame captured)");
                std::process::exit(2);
            }
        });
        let _ = path;
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("NETWORKPANDA — network intelligence")
        .with_app_id("networkpanda")
        .with_inner_size(size)
        .with_min_inner_size([800.0, 600.0]);
    if let Some(icon) = brand::window_icon() {
        viewport = viewport.with_icon(icon);
    }
    if options.screenshot.is_some() {
        // Deterministic 1:1 capture regardless of desktop scale.
        viewport = viewport.with_position([40.0, 40.0]);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        centered: false,
        ..Default::default()
    };

    eframe::run_native(
        "networkpanda",
        native_options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(App::new(backend, options, saved, failed)))
        }),
    )
}

// ---------------------------------------------------------------------------
// Background
// ---------------------------------------------------------------------------

const SIDE_W: f32 = 228.0;

fn paint_background(painter: &egui::Painter, rect: Rect) {
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG);
}

// ---------------------------------------------------------------------------
// Sidebar rail
// ---------------------------------------------------------------------------

fn draw_sidebar(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::DEEP);
    painter.line_segment(
        [rect.right_top(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );

    let left = rect.left();
    let right = rect.right();

    // ---- Brand ----
    brand::draw_logo_mark(
        &painter,
        Pos2::new(left + 31.0, rect.top() + 36.0),
        28.0,
    );
    let wordmark = w::fit_text(
        &painter,
        "networkpanda",
        &theme::display(16.5),
        right - (left + 51.0) - 12.0,
    );
    painter.text(
        Pos2::new(left + 51.0, rect.top() + 30.0),
        Align2::LEFT_CENTER,
        wordmark,
        theme::display(16.5),
        theme::TEXT,
    );
    painter.text(
        Pos2::new(left + 51.5, rect.top() + 46.0),
        Align2::LEFT_CENTER,
        "PACKET BENCH · v0.1.0",
        theme::sans_md(8.8),
        theme::FAINT,
    );
    painter.line_segment(
        [
            Pos2::new(left + 16.0, rect.top() + 72.0),
            Pos2::new(right - 16.0, rect.top() + 72.0),
        ],
        Stroke::new(1.0, theme::BORDER),
    );

    // ---- View modes ----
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
    ];
    let row_h = 36.0;
    let mut y = rect.top() + 86.0;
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
            painter.rect_filled(row, CornerRadius::same(4), theme::alpha(theme::ACCENT, 28));
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(row.left() + 1.0, row.top() + 8.0),
                    Vec2::new(3.0, row.height() - 16.0),
                ),
                CornerRadius::same(1),
                theme::ACCENT,
            );
        } else if hovered {
            painter.rect_filled(row, CornerRadius::same(4), theme::alpha(theme::PANEL2, 220));
        }
        let key_col = if active { theme::ACCENT } else { theme::FAINT };
        painter.text(
            Pos2::new(row.left() + 15.0, row.center().y),
            Align2::LEFT_CENTER,
            (view.index() + 1).to_string(),
            theme::data(10.0),
            key_col,
        );
        let label_col = if active {
            theme::ACCENT
        } else if hovered {
            theme::TEXT
        } else {
            theme::DIM
        };
        painter.text(
            Pos2::new(row.left() + 34.0, row.center().y),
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
                theme::CRITICAL
            } else if active {
                theme::ACCENT
            } else {
                theme::FAINT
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
        y += row_h + 4.0;
    }

    // ---- Scan action pinned to the bottom ----
    let btn_h = 38.0;
    let btn = Rect::from_min_size(
        Pos2::new(left + 12.0, rect.bottom() - 16.0 - btn_h),
        Vec2::new(rect.width() - 24.0, btn_h),
    );
    let sep_y = btn.top() - 24.0;

    // Only surface transient scan state here; results live in the header.
    let elapsed = if snap.scan.running {
        (snap.now - snap.scan.started_unix).max(0.0)
    } else {
        0.0
    };
    let transient = if snap.scan.running {
        Some((format!("Scanning · {:.0}s", elapsed), theme::ACCENT))
    } else {
        snap.scan.last_error.as_deref().map(|err| {
            (
                w::fit_text(&painter, err, &theme::sans(11.0), rect.width() - 32.0),
                theme::WARN,
            )
        })
    };
    if let Some((line, col)) = transient {
        painter.text(
            Pos2::new(left + 15.0, sep_y - 13.0),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &line, &theme::sans_md(11.0), rect.width() - 30.0),
            theme::sans_md(11.0),
            col,
        );
    }

    // Hairline + capture state block.
    painter.line_segment(
        [
            Pos2::new(left + 16.0, sep_y),
            Pos2::new(right - 16.0, sep_y),
        ],
        Stroke::new(1.0, theme::BORDER),
    );
    let demo = snap.simulated || snap.capture.mode == "demo";
    let (cap_label, cap_col) = if state.paused {
        ("View paused".to_owned(), theme::WARN)
    } else if demo {
        (
            if state.startup_notice.is_some() {
                "Demo · live unavailable".to_owned()
            } else {
                "Demo network".to_owned()
            },
            theme::ACCENT,
        )
    } else if snap.capture.mode == "replay" {
        ("Replaying capture".to_owned(), theme::ACCENT)
    } else if snap.capture.error.is_some() {
        ("Capture unavailable".to_owned(), theme::CRITICAL)
    } else if snap.capture.running {
        ("Live capture".to_owned(), theme::OK)
    } else {
        ("Capture stopped".to_owned(), theme::WARN)
    };
    let cap_y = sep_y - 52.0;
    painter.rect_filled(
        Rect::from_min_size(
            Pos2::new(left + 15.0, cap_y - 5.0),
            Vec2::new(2.5, 10.0),
        ),
        CornerRadius::same(1),
        cap_col,
    );
    painter.text(
        Pos2::new(left + 25.0, cap_y),
        Align2::LEFT_CENTER,
        w::fit_text(
            &painter,
            &cap_label,
            &theme::sans_sb(11.5),
            rect.width() - 41.0,
        ),
        theme::sans_sb(11.5),
        theme::TEXT,
    );
    let link_line = if state.paused {
        "snapshot frozen · Space resumes".to_owned()
    } else if demo {
        "synthetic traffic".to_owned()
    } else {
        snap.capture
            .iface
            .as_deref()
            .map(|i| format!("{i} · {}", snap.capture.link))
            .unwrap_or_else(|| snap.capture.link.clone())
    };
    painter.text(
        Pos2::new(left + 25.0, cap_y + 17.0),
        Align2::LEFT_CENTER,
        w::fit_text(
            &painter,
            &link_line,
            &theme::sans(10.5),
            rect.width() - 41.0,
        ),
        theme::sans(10.5),
        theme::FAINT,
    );
    let clock = format!("{} UTC", w::utc_hms(snap.now));
    painter.text(
        Pos2::new(left + 15.0, cap_y - 26.0),
        Align2::LEFT_CENTER,
        clock,
        theme::data(10.0),
        theme::DIM,
    );
    let pkts = format!(
        "{} pkts · {}",
        w::compact_count(snap.capture.packets),
        w::human_bytes(snap.capture.bytes)
    );
    let pkts_font = theme::data(9.5);
    let pw = w::measure(&painter, &pkts, &pkts_font);
    if left + 15.0 + 88.0 < right - 14.0 - pw {
        painter.text(
            Pos2::new(right - 15.0, cap_y - 26.0),
            Align2::RIGHT_CENTER,
            pkts,
            pkts_font,
            theme::FAINT,
        );
    }

    // Primary scan control.
    let running = snap.scan.running;
    let btn_resp = ui.interact(btn, ui.scope_id().with("scan-btn"), Sense::click());
    let btn_hover = btn_resp.hovered() && !running;
    if running {
        painter.rect_filled(btn, CornerRadius::same(4), theme::alpha(theme::ACCENT, 16));
        painter.rect_stroke(
            btn,
            CornerRadius::same(4),
            Stroke::new(1.0, theme::ACCENT),
            StrokeKind::Inside,
        );
        let spin_c = Pos2::new(btn.left() + 20.0, btn.center().y);
        let a0 = (time * 4.5) as f32;
        for k in 0..8 {
            let ang = a0 + k as f32 * std::f32::consts::TAU / 8.0;
            let p = spin_c + Vec2::new(ang.cos(), ang.sin()) * 4.5;
            let a = (50 + k * 24) as u8;
            painter.circle_filled(p, 1.2, theme::alpha(theme::ACCENT, a));
        }
        painter.text(
            Pos2::new(btn.center().x + 8.0, btn.center().y),
            Align2::CENTER_CENTER,
            "Scanning…",
            theme::sans_md(12.0),
            theme::ACCENT,
        );
    } else {
        painter.rect_filled(
            btn,
            CornerRadius::same(4),
            if btn_hover {
                theme::ACCENT_HOVER
            } else {
                theme::ACCENT
            },
        );
        painter.text(
            Pos2::new(btn.center().x - 4.0, btn.center().y),
            Align2::CENTER_CENTER,
            "Scan network",
            theme::sans_bd(12.5),
            theme::DEEP,
        );
        let keycap = Rect::from_center_size(
            Pos2::new(btn.right() - 20.0, btn.center().y),
            Vec2::new(20.0, 20.0),
        );
        painter.rect_filled(keycap, CornerRadius::same(3), theme::alpha(theme::DEEP, 26));
        painter.text(
            keycap.center(),
            Align2::CENTER_CENTER,
            "S",
            theme::data(10.5),
            theme::alpha(theme::DEEP, 210),
        );
    }
    if btn_resp.clicked() && !running {
        backend.request_scan();
    }
    if btn_hover {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let _ = btn_resp.on_hover_text("Scan local subnets for devices and open ports (S)");
}

// ---------------------------------------------------------------------------
// View heading
// ---------------------------------------------------------------------------

fn draw_view_header(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG);
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    let cy = rect.center().y;
    let right = rect.right() - 24.0;
    let btn_h = 28.0;
    let help_rect = Rect::from_min_size(
        Pos2::new(right - 30.0, cy - btn_h / 2.0),
        Vec2::new(30.0, btn_h),
    );
    let report_rect = Rect::from_min_size(
        Pos2::new(help_rect.left() - 8.0 - 78.0, cy - btn_h / 2.0),
        Vec2::new(78.0, btn_h),
    );
    let pause_w = 84.0;
    let pause_rect = Rect::from_min_size(
        Pos2::new(report_rect.left() - 8.0 - pause_w, cy - btn_h / 2.0),
        Vec2::new(pause_w, btn_h),
    );

    // Command-palette trigger: discoverable beside the view actions.
    let search_w = 196.0;
    let search_rect = Rect::from_min_size(
        Pos2::new(pause_rect.left() - 10.0 - search_w, cy - btn_h / 2.0),
        Vec2::new(search_w, btn_h),
    );
    let show_search = search_rect.left() > rect.left() + 250.0;
    if show_search {
        let resp = ui.interact(
            search_rect,
            ui.scope_id().with("palette-chip"),
            Sense::click(),
        );
        let hov = resp.hovered();
        painter.rect_filled(
            search_rect,
            CornerRadius::same(4),
            if hov { theme::RAISED } else { theme::PANEL },
        );
        painter.rect_stroke(
            search_rect,
            CornerRadius::same(4),
            Stroke::new(
                1.0,
                if hov {
                    theme::alpha(theme::ACCENT, 150)
                } else {
                    theme::BORDER
                },
            ),
            StrokeKind::Inside,
        );
        let gx = search_rect.left() + 14.0;
        let gy = cy - 1.0;
        let glyph_col = if hov { theme::ACCENT } else { theme::FAINT };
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
            "Jump to…",
            theme::sans(11.5),
            if hov { theme::TEXT } else { theme::FAINT },
        );
        let key_font = theme::data(9.5);
        let kw = w::measure(&painter, "Ctrl K", &key_font);
        let key_rect = Rect::from_min_size(
            Pos2::new(search_rect.right() - kw - 18.0, cy - 8.5),
            Vec2::new(kw + 12.0, 17.0),
        );
        painter.rect_filled(key_rect, CornerRadius::same(3), theme::PANEL2);
        painter.rect_stroke(
            key_rect,
            CornerRadius::same(3),
            Stroke::new(1.0, theme::BORDER),
            StrokeKind::Inside,
        );
        painter.text(
            key_rect.center(),
            Align2::CENTER_CENTER,
            "Ctrl K",
            key_font,
            theme::FAINT,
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
        theme::WARN,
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
        theme::ACCENT,
    ) {
        state.export_report(snap);
    }
    if header_button(
        ui,
        &painter,
        help_rect,
        "?",
        "help-btn",
        state.help_open,
        theme::ACCENT,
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
        theme::TEXT,
    );
    let tw = w::measure(&painter, title, &title_font);
    let title_end = rect.left() + 24.0 + tw;
    let controls_left = if show_search {
        search_rect.left()
    } else {
        pause_rect.left()
    };
    let status_right = controls_left - 16.0;
    let scope = network_scope(snap);
    let scope_font = theme::data(10.5);
    let status_font = theme::sans(10.5);

    // Status: full sentence only when the header has room for it, otherwise a
    // compact reading. Scanning/error states always have something to say.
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
            theme::ACCENT,
            theme::sans_md(10.5),
        )
    } else if let Some(err) = snap.scan.last_error.as_deref() {
        (
            err.to_owned(),
            "Last scan failed".to_owned(),
            theme::WARN,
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
            theme::FAINT,
            status_font.clone(),
        )
    } else {
        (String::new(), String::new(), theme::FAINT, status_font.clone())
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
    let scope_min = 140.0;
    if !full_status.is_empty() && full_w + scope_min + 28.0 <= space {
        let sx = title_end + 16.0;
        painter.line_segment(
            [Pos2::new(sx - 10.0, cy - 10.0), Pos2::new(sx - 10.0, cy + 10.0)],
            Stroke::new(1.0, theme::BORDER),
        );
        let scope_max = (space - full_w - 28.0).clamp(40.0, 380.0);
        painter.text(
            Pos2::new(sx, cy),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &scope, &scope_font, scope_max),
            scope_font,
            theme::FAINT,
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
        theme::RAISED
    } else {
        theme::PANEL
    };
    let border = if active || hovered {
        theme::alpha(accent, 180)
    } else {
        theme::BORDER
    };
    painter.rect_filled(rect, CornerRadius::same(4), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let color = if active || hovered {
        accent
    } else {
        theme::DIM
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

fn draw_error_banner(ui: &mut Ui, rect: Rect, err: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(
        rect,
        CornerRadius::ZERO,
        theme::ERROR_BG,
    );
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::CRITICAL, 140)),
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
        theme::CRITICAL,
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
        theme::TEXT,
    );
    if show_hint && hint_x > x + 80.0 {
        painter.text(
            Pos2::new(hint_x, cy),
            Align2::LEFT_CENTER,
            hint,
            hint_font,
            theme::DIM,
        );
    }
    let resp = ui.interact(close_rect, ui.scope_id().with("err-close"), Sense::click());
    let color = if resp.hovered() {
        theme::TEXT
    } else {
        theme::DIM
    };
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

fn draw_notice_banner(ui: &mut Ui, rect: Rect, notice: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(
        rect,
        CornerRadius::ZERO,
        theme::NOTICE_BG,
    );
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::WARN, 140)),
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
        theme::WARN,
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
        theme::TEXT,
    );
    let resp = ui.interact(
        close_rect,
        ui.scope_id().with("notice-close"),
        Sense::click(),
    );
    let color = if resp.hovered() {
        theme::TEXT
    } else {
        theme::DIM
    };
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

fn draw_toast(ui: &mut Ui, state: &mut UiState) {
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
    let w_box = (tw + 38.0).min(max_w);
    let rect = Rect::from_min_size(
        Pos2::new(full.right() - w_box - 18.0, full.bottom() - 46.0),
        Vec2::new(w_box, 32.0),
    );
    painter.rect_filled(rect, CornerRadius::same(2), theme::DEEP);
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0, theme::alpha(theme::ACCENT, 170)),
        StrokeKind::Inside,
    );
    painter.circle_filled(
        Pos2::new(rect.left() + 14.0, rect.center().y),
        3.0,
        theme::ACCENT,
    );
    painter.text(
        Pos2::new(rect.left() + 26.0, rect.center().y),
        Align2::LEFT_CENTER,
        fitted,
        font,
        theme::TEXT,
    );
    ui.ctx().request_repaint_after(Duration::from_millis(250));
}

fn draw_help(ui: &mut Ui, state: &mut UiState) {
    let ctx = ui.ctx().clone();
    let mut open = true;
    let mut close = false;
    egui::Window::new("Shortcuts & navigation")
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, -20.0))
        .collapsible(false)
        .resizable(false)
        .default_width(580.0)
        .open(&mut open)
        .show(&ctx, |ui| {
            ui.set_min_width(560.0);
            let heading = |ui: &mut Ui, text: &str| {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(text)
                        .font(theme::sans_bd(11.0))
                        .color(theme::ACCENT),
                );
            };
            let row = |ui: &mut Ui, keys: &str, desc: &str| {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [128.0, 20.0],
                        egui::Label::new(
                            egui::RichText::new(keys)
                                .font(theme::sans_md(11.5))
                                .color(theme::TEXT),
                        ),
                    );
                    ui.label(
                        egui::RichText::new(desc)
                            .font(theme::sans(12.0))
                            .color(theme::DIM),
                    );
                });
            };
            heading(ui, "MOVE");
            row(
                ui,
                "1 – 6",
                "Overview, Devices, Traffic, Threats, Network, Timeline",
            );
            row(
                ui,
                "Ctrl + K",
                "Jump to any device, flow, finding or action",
            );
            row(ui, "/", "Search the current view");
            row(
                ui,
                "Esc",
                "Close overlay, clear flow, clear filters, clear selection",
            );
            heading(ui, "ACT");
            row(ui, "S", "Scan local subnets for devices and open ports");
            row(
                ui,
                "Space",
                "Pause or resume the live view without losing data",
            );
            row(ui, "Report", "Write an offline HTML report to Downloads");
            heading(ui, "INVESTIGATE");
            row(
                ui,
                "Traffic",
                "Click a flow to open its full inspector; click headers to sort",
            );
            row(
                ui,
                "Network",
                "Hover a node to see live rates; click to focus; double-click to inspect",
            );
            row(
                ui,
                "Devices",
                "Rename any device and jump straight to its flows",
            );
            row(
                ui,
                "Threats",
                "Mute noisy findings; mute state is saved locally",
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
    if close || !open {
        state.help_open = false;
    }
}

fn draw_rename(ui: &mut Ui, state: &mut UiState) {
    let Some((ip, mut name)) = state.rename_device.take() else {
        return;
    };
    let ctx = ui.ctx().clone();
    let focus = state.rename_focus;
    state.rename_focus = false;
    let mut save = false;
    let mut cancel = false;
    let mut reset = false;
    egui::Window::new("Rename device")
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, -50.0))
        .collapsible(false)
        .resizable(false)
        .default_width(360.0)
        .show(&ctx, |ui| {
            ui.set_min_width(340.0);
            ui.label(
                egui::RichText::new(format!("{ip} · local alias"))
                    .font(theme::sans(11.0))
                    .color(theme::DIM),
            );
            ui.add_space(6.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut name)
                    .id(egui::Id::unique("np-rename-input"))
                    .hint_text("e.g. Living room TV")
                    .desired_width(340.0)
                    .font(theme::sans(13.0)),
            );
            if focus {
                resp.request_focus();
            }
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Stored only on this machine. Leave empty to use the discovered name.",
                )
                .font(theme::sans(10.5))
                .color(theme::FAINT),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if ui.button("Reset name").clicked() {
                    reset = true;
                }
            });
        });
    if save {
        if state.profile.set_device_name(ip, &name) {
            state.toast(format!("Saved name for {ip}"));
        }
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else if reset {
        if state.profile.set_device_name(ip, "") {
            state.toast(format!("Reset name for {ip}"));
        }
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else if cancel {
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else {
        state.rename_device = Some((ip, name));
    }
}

#[cfg(test)]
mod rate_tests {
    use super::next_ml_rate;

    #[test]
    fn ml_rate_samples_window_and_decays() {
        assert_eq!(next_ml_rate(0.0, 0.1, 100, 200), None);
        assert_eq!(next_ml_rate(0.0, 0.5, 0, 100), None);
        let r = next_ml_rate(0.0, 0.5, 100, 200).expect("rate");
        assert!((r - 200.0).abs() < 0.01);
        let r2 = next_ml_rate(r, 0.5, 200, 200).expect("rate");
        assert!(r2 < r);
        assert_eq!(next_ml_rate(r2, 0.5, 300, 100), Some(0.0));
    }
}

#[cfg(test)]
mod auto_scan_tests {
    use super::*;

    #[test]
    fn manual_scan_completion_restarts_auto_rescan_window() {
        struct FakeBackend {
            manual: AtomicBool,
        }
        impl Backend for FakeBackend {
            fn snapshot(&self) -> Snapshot {
                Default::default()
            }
            fn request_scan(&self) {}
            fn scan_busy_signal(&self) -> bool {
                false
            }
            fn auto_rescan_secs(&self) -> Option<u64> {
                Some(300)
            }
            fn manual_scan_requested(&self) -> bool {
                self.manual.load(Ordering::SeqCst)
            }
            fn clear_manual_scan(&self) {
                self.manual.store(false, Ordering::SeqCst);
            }
        }
        let saved = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let mut app = App::new(
            Box::new(FakeBackend {
                manual: AtomicBool::new(true),
            }),
            GuiOptions::default(),
            saved,
            failed,
        );
        app.auto_next = Some(Instant::now() - Duration::from_secs(1));
        assert!(app.settle_manual_scan());
        let window = app.auto_next.expect("window restarted");
        assert!(window > Instant::now());
        assert!(window - Instant::now() < Duration::from_secs(300));
        // Idempotent: a second settle without a new manual scan changes nothing.
        assert!(!app.settle_manual_scan());
    }

    #[test]
    fn manual_pending_blocks_auto_start_across_busy_idle_race() {
        use std::sync::atomic::AtomicUsize;
        struct FakeBackend {
            manual: Arc<AtomicBool>,
            busy: Arc<AtomicBool>,
            starts: Arc<AtomicUsize>,
        }
        impl Backend for FakeBackend {
            fn snapshot(&self) -> Snapshot {
                Default::default()
            }
            fn request_scan(&self) {}
            fn scan_busy_signal(&self) -> bool {
                self.busy.load(Ordering::SeqCst)
            }
            fn auto_rescan_secs(&self) -> Option<u64> {
                Some(300)
            }
            fn manual_scan_requested(&self) -> bool {
                self.manual.load(Ordering::SeqCst)
            }
            fn clear_manual_scan(&self) {
                self.manual.store(false, Ordering::SeqCst);
            }
            fn auto_start_scan(&self) {
                self.starts.fetch_add(1, Ordering::SeqCst);
            }
        }
        let saved = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let manual = Arc::new(AtomicBool::new(true));
        let busy = Arc::new(AtomicBool::new(true));
        let starts = Arc::new(AtomicUsize::new(0));
        let mut app = App::new(
            Box::new(FakeBackend {
                manual: manual.clone(),
                busy: busy.clone(),
                starts: starts.clone(),
            }),
            GuiOptions::default(),
            saved,
            failed,
        );
        app.auto_next = Some(Instant::now() - Duration::from_secs(1));
        let ctx = egui::Context::default();
        // Scan still busy when the manual settle observes it: pending stays.
        assert!(!app.settle_manual_scan());
        app.pump_auto_rescan(&ctx);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        // The scan goes idle before the deadline check: manual activity still
        // pending must suppress the overdue automatic start.
        busy.store(false, Ordering::SeqCst);
        app.pump_auto_rescan(&ctx);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        // The settle inside the pump already renewed the cooldown.
        let window = app.auto_next.expect("cooldown renewed");
        assert!(window > Instant::now());
        app.pump_auto_rescan(&ctx);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        // Positive path: with no manual activity pending and an expired
        // deadline the scheduler must still fire the automatic scan.
        app.auto_next = Some(Instant::now() - Duration::from_secs(1));
        app.pump_auto_rescan(&ctx);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn busy_at_deadline_retries_without_stacking() {
        use std::sync::atomic::AtomicUsize;
        struct FakeBackend {
            starts: Arc<AtomicUsize>,
        }
        impl Backend for FakeBackend {
            fn snapshot(&self) -> Snapshot {
                Default::default()
            }
            fn request_scan(&self) {}
            fn scan_busy_signal(&self) -> bool {
                true
            }
            fn auto_rescan_secs(&self) -> Option<u64> {
                Some(300)
            }
            fn auto_start_scan(&self) {
                self.starts.fetch_add(1, Ordering::SeqCst);
            }
        }
        let saved = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let starts = Arc::new(AtomicUsize::new(0));
        let mut app = App::new(
            Box::new(FakeBackend {
                starts: starts.clone(),
            }),
            GuiOptions::default(),
            saved,
            failed,
        );
        app.auto_next = Some(Instant::now() - Duration::from_secs(1));
        let ctx = egui::Context::default();
        app.pump_auto_rescan(&ctx);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        let retry = app.auto_next.expect("retry scheduled");
        assert!(retry > Instant::now());
        assert!(retry - Instant::now() <= Duration::from_secs(30));
    }

    #[test]
    fn cancel_scan_uses_live_busy_signal_not_frozen_snapshot() {
        struct FakeBackend {
            busy: Arc<AtomicBool>,
            cancelled: Arc<AtomicBool>,
        }
        impl Backend for FakeBackend {
            fn snapshot(&self) -> Snapshot {
                Default::default()
            }
            fn request_scan(&self) {}
            fn scan_busy_signal(&self) -> bool {
                self.busy.load(Ordering::SeqCst)
            }
            fn auto_rescan_secs(&self) -> Option<u64> {
                None
            }
            fn cancel_scan(&self) {
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }
        let saved = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let busy = Arc::new(AtomicBool::new(true));
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut app = App::new(
            Box::new(FakeBackend {
                busy: busy.clone(),
                cancelled: cancelled.clone(),
            }),
            GuiOptions::default(),
            saved,
            failed,
        );
        app.snap.scan.running = false;
        let ctx = egui::Context::default();
        app.execute_action(palette::PaletteAction::CancelScan, &ctx);
        assert!(cancelled.load(Ordering::SeqCst));
    }
}

