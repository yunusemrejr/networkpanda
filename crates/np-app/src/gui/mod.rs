//! Console application state, actions and view dispatch. Painting helpers for
//! the sidebar, header and banners live in `shell`, modal overlays in
//! `overlays`, and each screen in `views`.

pub mod brand;
pub mod charts;
pub mod dashboards_model;
pub mod palette;
pub mod theme;
pub mod views;
pub mod widgets;
mod overlays;
mod shell;

use crate::profile::{Profile, UI_ZOOM_STEP_PCT};
use overlays::{draw_help, draw_rename};
use shell::{
    draw_error_banner, draw_notice_banner, draw_sidebar, draw_toast, draw_view_header,
    paint_background,
};
use crate::report;
use eframe::egui;
use egui::{Key, Modifiers, Pos2, Rect, Ui, Vec2, ViewportCommand};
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
    /// Optional theme override (`obsidian`, `alabaster`, `high-contrast`).
    pub theme_override: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OverviewChartMode {
    #[default]
    Throughput,
    Classes,
    Packets,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TimeWindow {
    OneMin,
    #[default]
    FiveMin,
    TenMin,
    All,
}

impl TimeWindow {
    pub const ALL: &'static [TimeWindow] = &[
        TimeWindow::OneMin,
        TimeWindow::FiveMin,
        TimeWindow::TenMin,
        TimeWindow::All,
    ];

    pub fn secs(self) -> u16 {
        match self {
            TimeWindow::OneMin => 60,
            TimeWindow::FiveMin => 300,
            TimeWindow::TenMin => 600,
            TimeWindow::All => 0,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TimeWindow::OneMin => "1m",
            TimeWindow::FiveMin => "5m",
            TimeWindow::TenMin => "10m",
            TimeWindow::All => "All",
        }
    }

    pub fn from_secs(secs: u16) -> Self {
        match secs {
            60 => TimeWindow::OneMin,
            600 => TimeWindow::TenMin,
            0 => TimeWindow::All,
            _ => TimeWindow::FiveMin,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Overview,
    Devices,
    Traffic,
    Threats,
    Network,
    Timeline,
    Patterns,
    Dashboards,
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
            6 => View::Patterns,
            7 => View::Dashboards,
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
            View::Patterns => 6,
            View::Dashboards => 7,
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
            "patterns" | "6" => Some(View::Patterns),
            "dashboards" | "dashboard" | "7" => Some(View::Dashboards),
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
            View::Patterns => "Patterns",
            View::Dashboards => "Dashboards",
        }
    }
}

pub struct UiState {
    pub view: View,
    pub time_window: TimeWindow,
    pub selected_device: Option<Ipv4Addr>,
    pub overview_search: String,
    pub focus_overview_search: bool,
    pub device_search: String,
    pub device_filter: Option<RiskLevel>,
    pub device_type_filter: Option<String>,
    pub device_online_only: bool,
    pub device_sort: DeviceSort,
    pub traffic_search: String,
    pub traffic_class: Option<String>,
    pub traffic_proto: Option<String>,
    pub traffic_tls_only: bool,
    pub traffic_problems_only: bool,
    pub traffic_sort: TrafficSort,
    pub traffic_sort_desc: bool,
    pub traffic_scope: TrafficScope,
    pub selected_flow: Option<u64>,
    pub focus_device_search: bool,
    pub focus_traffic_search: bool,
    pub error_dismissed: bool,
    pub notice_dismissed: bool,
    pub fallback_dismissed: bool,
    pub startup_notice: Option<String>,
    pub selected_finding: Option<String>,
    pub selected_pattern: Option<String>,
    pub pattern_search: String,
    pub pattern_rhythm: Option<String>,
    pub pattern_owner_filter: Option<String>,
    pub focus_pattern_search: bool,
    pub overview_chart: OverviewChartMode,
    pub selected_event: Option<String>,
    pub timeline_lens: TimelineLens,
    pub timeline_device: Option<Ipv4Addr>,
    pub timeline_search: String,
    pub focus_timeline_search: bool,
    pub threat_search: String,
    pub threat_severity: Option<Severity>,
    pub threat_category: Option<String>,
    pub show_muted_findings: bool,
    pub show_resolved_findings: bool,
    pub focus_threat_search: bool,
    pub network_search: String,
    pub focus_network_search: bool,
    pub network_zoom: f32,
    pub network_pan: Vec2,
    pub network_show_lan_edges: bool,
    pub active_dashboard: String,
    pub dashboard_edit_mode: bool,
    pub dashboard_device_filter: Option<Ipv4Addr>,
    pub dashboard_search: String,
    pub focus_dashboard_search: bool,
    pub dashboard_add_picker_open: bool,
    pub dashboard_rename_buf: Option<(String, String)>,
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

impl Default for UiState {
    fn default() -> Self {
        Self {
            view: View::default(),
            time_window: TimeWindow::default(),
            selected_device: None,
            overview_search: String::new(),
            focus_overview_search: false,
            device_search: String::new(),
            device_filter: None,
            device_type_filter: None,
            device_online_only: false,
            device_sort: DeviceSort::default(),
            traffic_search: String::new(),
            traffic_class: None,
            traffic_proto: None,
            traffic_tls_only: false,
            traffic_problems_only: false,
            traffic_sort: TrafficSort::Rate,
            traffic_sort_desc: true,
            traffic_scope: TrafficScope::All,
            selected_flow: None,
            focus_device_search: false,
            focus_traffic_search: false,
            error_dismissed: false,
            notice_dismissed: false,
            fallback_dismissed: false,
            startup_notice: None,
            selected_finding: None,
            selected_pattern: None,
            pattern_search: String::new(),
            pattern_rhythm: None,
            pattern_owner_filter: None,
            focus_pattern_search: false,
            overview_chart: OverviewChartMode::Throughput,
            selected_event: None,
            timeline_lens: TimelineLens::All,
            timeline_device: None,
            timeline_search: String::new(),
            focus_timeline_search: false,
            threat_search: String::new(),
            threat_severity: None,
            threat_category: None,
            show_muted_findings: false,
            show_resolved_findings: false,
            focus_threat_search: false,
            network_search: String::new(),
            focus_network_search: false,
            network_zoom: 1.0,
            network_pan: Vec2::ZERO,
            network_show_lan_edges: true,
            active_dashboard: "noc-command".to_owned(),
            dashboard_edit_mode: false,
            dashboard_device_filter: None,
            dashboard_search: String::new(),
            focus_dashboard_search: false,
            dashboard_add_picker_open: false,
            dashboard_rename_buf: None,
            profile: Profile::default(),
            rename_device: None,
            rename_focus: false,
            palette_open: false,
            palette_query: String::new(),
            palette_index: 0,
            palette_focus: false,
            help_open: false,
            paused: false,
            toast: None,
        }
    }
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

    /// Jump to Timeline scoped to one device. The device filter stays active
    /// until cleared, so the lens tabs remain usable within that context.
    pub fn open_device_timeline(&mut self, ip: Ipv4Addr) {
        self.timeline_device = Some(ip);
        self.timeline_lens = TimelineLens::All;
        self.selected_event = None;
        self.view = View::Timeline;
    }

    pub fn open_finding(&mut self, id: String, muted: bool) {
        self.selected_finding = Some(id);
        self.view = View::Threats;
        self.threat_search.clear();
        self.threat_severity = None;
        self.show_muted_findings = muted;
        self.show_resolved_findings = false;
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

    pub fn set_time_window(&mut self, window: TimeWindow) {
        self.time_window = window;
        self.profile.set_time_window_secs(window.secs());
    }

    pub fn open_dashboard(&mut self, id: String) {
        self.active_dashboard = id.clone();
        self.profile.set_active_dashboard(Some(id));
        self.view = View::Dashboards;
    }

    pub fn has_active_filters(&self) -> bool {
        !self.overview_search.is_empty()
            || !self.device_search.is_empty()
            || self.device_filter.is_some()
            || self.device_type_filter.is_some()
            || self.device_online_only
            || !self.traffic_search.is_empty()
            || self.traffic_class.is_some()
            || self.traffic_proto.is_some()
            || self.traffic_tls_only
            || self.traffic_problems_only
            || self.traffic_scope != TrafficScope::All
            || !self.threat_search.is_empty()
            || self.threat_severity.is_some()
            || self.threat_category.is_some()
            || self.show_muted_findings
            || self.show_resolved_findings
            || !self.network_search.is_empty()
            || !self.timeline_search.is_empty()
            || self.timeline_lens != TimelineLens::All
            || self.timeline_device.is_some()
            || !self.pattern_search.is_empty()
            || self.pattern_rhythm.is_some()
            || self.pattern_owner_filter.is_some()
            || !self.dashboard_search.is_empty()
            || self.dashboard_device_filter.is_some()
    }

    pub fn clear_filters(&mut self) {
        self.overview_search.clear();
        self.device_search.clear();
        self.device_filter = None;
        self.device_type_filter = None;
        self.device_online_only = false;
        self.traffic_search.clear();
        self.traffic_class = None;
        self.traffic_proto = None;
        self.traffic_tls_only = false;
        self.traffic_problems_only = false;
        self.traffic_scope = TrafficScope::All;
        self.threat_search.clear();
        self.threat_severity = None;
        self.threat_category = None;
        self.show_muted_findings = false;
        self.show_resolved_findings = false;
        self.network_search.clear();
        self.timeline_search.clear();
        self.timeline_lens = TimelineLens::All;
        self.timeline_device = None;
        self.pattern_search.clear();
        self.pattern_rhythm = None;
        self.pattern_owner_filter = None;
        self.dashboard_search.clear();
        self.dashboard_device_filter = None;
    }

    pub fn open_pattern(&mut self, id: String) {
        self.selected_pattern = Some(id);
        self.pattern_search.clear();
        self.pattern_rhythm = None;
        self.pattern_owner_filter = None;
        self.view = View::Patterns;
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
        let active_theme = options
            .theme_override
            .as_deref()
            .unwrap_or_else(|| profile.theme_name());
        theme::set_mode(theme::ThemeMode::from_name(active_theme));
        let saved_win = TimeWindow::from_secs(profile.time_window_secs());
        let saved_dash = profile
            .active_dashboard_id()
            .unwrap_or("noc-command")
            .to_owned();
        let mut state = UiState {
            view: View::from_index(options.start_view.unwrap_or(0)),
            time_window: saved_win,
            active_dashboard: saved_dash,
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
        if let Some(id) = &self.state.selected_pattern {
            if !self.snap.patterns.iter().any(|p| &p.id == id) {
                self.state.selected_pattern = None;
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
        if let Some(ip) = self.state.timeline_device {
            if !self.snap.devices.iter().any(|d| d.ip == ip) {
                self.state.timeline_device = None;
                self.state.selected_event = None;
            }
        }
    }

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let zoom_key = ctx.input(|i| {
            if !i.modifiers.command {
                return 0i16;
            }
            if i.key_pressed(Key::Equals) || i.key_pressed(Key::Plus) {
                1
            } else if i.key_pressed(Key::Minus) {
                -1
            } else if i.key_pressed(Key::Num0) {
                2
            } else {
                0
            }
        });
        if zoom_key != 0 {
            let changed = match zoom_key {
                1 => self
                    .state
                    .profile
                    .adjust_ui_zoom(UI_ZOOM_STEP_PCT as i16),
                -1 => self
                    .state
                    .profile
                    .adjust_ui_zoom(-(UI_ZOOM_STEP_PCT as i16)),
                _ => self.state.profile.reset_ui_zoom(),
            };
            let pct = self.state.profile.ui_zoom_pct();
            ctx.set_zoom_factor(self.state.profile.ui_zoom_factor());
            if changed || zoom_key == 2 {
                self.state.toast(format!("Interface zoom {pct}% · Ctrl + 0 resets"));
            }
            ctx.request_repaint();
            return;
        }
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
            if self.state.dashboard_add_picker_open {
                self.state.dashboard_add_picker_open = false;
            } else if self.state.dashboard_rename_buf.is_some() {
                self.state.dashboard_rename_buf = None;
            } else if self.state.selected_flow.is_some() {
                self.state.selected_flow = None;
            } else if self.state.has_active_filters() {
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
                i.key_pressed(Key::Num7),
                i.key_pressed(Key::Num8),
            ]
        });
        for (idx, pressed) in keys.iter().enumerate() {
            if *pressed {
                self.state.view = View::from_index(idx);
            }
        }
        if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::D)) {
            self.state.view = View::Dashboards;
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
        if ctx.input(|i| i.key_pressed(Key::T)) {
            let next = self.state.profile.toggle_theme();
            let mode = theme::ThemeMode::from_name(next);
            theme::set_mode(mode);
            theme::apply_style(ctx);
            self.state.toast(format!("Theme · {}", mode.label()));
        }
        if ctx.input(|i| i.key_pressed(Key::Slash)) {
            match self.state.view {
                View::Overview => self.state.focus_overview_search = true,
                View::Devices => self.state.focus_device_search = true,
                View::Traffic => self.state.focus_traffic_search = true,
                View::Threats => self.state.focus_threat_search = true,
                View::Network => self.state.focus_network_search = true,
                View::Timeline => self.state.focus_timeline_search = true,
                View::Patterns => self.state.focus_pattern_search = true,
                View::Dashboards => self.state.focus_dashboard_search = true,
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
            OpenPattern(id) => self.state.open_pattern(id),
            OpenDashboard(id) => self.state.open_dashboard(id),
            SetTimeWindow(win) => {
                self.state.set_time_window(win);
                self.state.toast(format!("Time window · {}", win.label()));
            }
            OpenEvent(id) => {
                self.state.timeline_search.clear();
                self.state.timeline_lens = TimelineLens::All;
                self.state.timeline_device = None;
                self.state.selected_event = Some(id);
                self.state.view = View::Timeline;
            }
            CycleTheme => {
                let next = self.state.profile.toggle_theme();
                let mode = theme::ThemeMode::from_name(next);
                theme::set_mode(mode);
                theme::apply_style(ctx);
                self.state.toast(format!("Theme · {}", mode.label()));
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
        } else if let Some(reason) = snap.autonomous.capture_fallback_reason.clone() {
            if !state.fallback_dismissed {
                let banner = Rect::from_min_size(
                    Pos2::new(main_left, y),
                    Vec2::new(full.right() - main_left, 34.0),
                );
                shell::draw_fallback_banner(ui, banner, &reason, state);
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
        ctx.set_zoom_factor(self.state.profile.ui_zoom_factor());
        // Snapshot fetch throttled to ~4.5 Hz unpaused (0 Hz paused) so cloning
        // 10-minute rolling telemetry histories stays lightweight while UI
        // animations and hover interactions remain responsive.
        if !self.state.paused && self.last_fetch.elapsed() >= Duration::from_millis(220) {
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
            // ~12 Hz unpaused keeps panda mark blink/glance and live traces smooth
            // while paused stays event-driven.
            ctx.request_repaint_after(Duration::from_millis(83));
        } else if let Some(deadline) = self.auto_next {
            // Paused with nothing animated: wake once at the next auto-rescan
            // deadline so scheduled discovery still happens while frozen.
            ctx.request_repaint_after(deadline.saturating_duration_since(Instant::now()));
        }
        /* Paused with nothing animated: no repaint loop; egui redraws on input. */
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        // Headless --screenshot runs under Xvfb start with the root cursor
        // parked at center-screen; suppress synthetic pointer events so hover
        // tooltips and stray row highlights never bake into captures.
        if self.shot.is_some() {
            raw_input
                .events
                .retain(|e| !matches!(e, egui::Event::PointerMoved(_)));
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = theme::bg();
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
        View::Patterns => views::patterns::show(ui, rect, snap, state, time),
        View::Dashboards => views::dashboards::show(ui, rect, snap, state, time),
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
        .with_title("networkpanda — local network intelligence")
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

    #[test]
    fn clear_filters_resets_resolved_muted_and_pattern_state() {
        let mut state = UiState {
            show_resolved_findings: true,
            show_muted_findings: true,
            pattern_search: "netflix".to_owned(),
            pattern_rhythm: Some("streaming".to_owned()),
            threat_search: "dropzone".to_owned(),
            ..Default::default()
        };
        state.clear_filters();
        assert!(!state.show_resolved_findings);
        assert!(!state.show_muted_findings);
        assert!(state.pattern_search.is_empty());
        assert!(state.pattern_rhythm.is_none());
        assert!(state.threat_search.is_empty());

        let mut s2 = UiState {
            show_resolved_findings: true,
            threat_search: "x".to_owned(),
            ..Default::default()
        };
        s2.open_finding("f1".to_owned(), false);
        assert!(!s2.show_resolved_findings);
        assert!(s2.threat_search.is_empty());
        assert_eq!(s2.view, View::Threats);
    }

    #[test]
    fn open_event_clears_timeline_filters_and_selects_event() {
        let backend = crate::preview::PreviewBackend::new();
        let mut app = App::new(
            Box::new(backend),
            GuiOptions::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        app.state.timeline_search = "stale".to_owned();
        app.state.timeline_lens = TimelineLens::Threats;
        app.state.timeline_device = Some(std::net::Ipv4Addr::new(192, 168, 140, 201));
        let ctx = egui::Context::default();
        app.execute_action(palette::PaletteAction::OpenEvent("ev-42".to_owned()), &ctx);
        assert_eq!(app.state.view, View::Timeline);
        assert_eq!(app.state.selected_event.as_deref(), Some("ev-42"));
        assert!(app.state.timeline_search.is_empty());
        assert_eq!(app.state.timeline_lens, TimelineLens::All);
        assert!(app.state.timeline_device.is_none());
    }
}

