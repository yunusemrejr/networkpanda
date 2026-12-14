//! Application shell: backend abstraction, window loop, application bar,
//! view heading, error banner and view dispatch.

pub mod theme;
pub mod views;
pub mod widgets;

use crate::gui::widgets as w;
use eframe::egui;
use egui::{
    Align2, Color32, CornerRadius, CursorIcon, Key, Pos2, Rect, Sense, Stroke, StrokeKind,
    Ui, Vec2, ViewportCommand,
};
use np_core::model::{RiskLevel, Snapshot};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The only seam the GUI needs to the engine.
pub trait Backend: Send + 'static {
    fn snapshot(&self) -> Snapshot;
    fn request_scan(&self);
}

#[derive(Clone, Debug, Default)]
pub struct GuiOptions {
    /// 0 overview, 1 devices, 2 traffic, 3 threats, 4 network.
    pub start_view: Option<usize>,
    /// Save one PNG then exit 0.
    pub screenshot: Option<PathBuf>,
    /// Wait so animations and charts fill in before the screenshot.
    pub screenshot_delay_ms: u64,
    pub initial_device: Option<Ipv4Addr>,
    pub initial_query: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Overview,
    Devices,
    Traffic,
    Threats,
    Network,
}

impl View {
    pub fn from_index(i: usize) -> Self {
        match i {
            1 => View::Devices,
            2 => View::Traffic,
            3 => View::Threats,
            4 => View::Network,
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
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "overview" | "0" => Some(View::Overview),
            "devices" | "1" => Some(View::Devices),
            "traffic" | "2" => Some(View::Traffic),
            "threats" | "3" => Some(View::Threats),
            "network" | "4" => Some(View::Network),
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
        }
    }
}

#[derive(Default)]
pub struct UiState {
    pub view: View,
    pub selected_device: Option<Ipv4Addr>,
    pub device_search: String,
    pub device_filter: Option<RiskLevel>,
    pub traffic_search: String,
    pub traffic_class: Option<String>,
    pub focus_device_search: bool,
    pub focus_traffic_search: bool,
    pub error_dismissed: bool,
    pub selected_finding: Option<String>,
}

impl Default for View {
    fn default() -> Self {
        View::Overview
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
        let mut state = UiState {
            view: View::from_index(options.start_view.unwrap_or(0)),
            ..Default::default()
        };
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
        Self {
            backend,
            snap,
            state,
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
                self.state.selected_finding = None;
            }
        }
    }

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let typing = ctx.memory(|m| m.focused().is_some());
        let esc = ctx.input(|i| i.key_pressed(Key::Escape));
        if esc {
            let has_filters = !self.state.device_search.is_empty()
                || !self.state.traffic_search.is_empty()
                || self.state.device_filter.is_some()
                || self.state.traffic_class.is_some();
            if has_filters {
                self.state.device_search.clear();
                self.state.traffic_search.clear();
                self.state.device_filter = None;
                self.state.traffic_class = None;
            } else {
                self.state.selected_device = None;
                self.state.selected_finding = None;
            }
            ctx.memory_mut(|m| m.stop_text_input());
            return;
        }
        if typing {
            return;
        }
        let keys = ctx.input(|i| {
            [
                i.key_pressed(Key::Num1),
                i.key_pressed(Key::Num2),
                i.key_pressed(Key::Num3),
                i.key_pressed(Key::Num4),
                i.key_pressed(Key::Num5),
            ]
        });
        for (idx, pressed) in keys.iter().enumerate() {
            if *pressed {
                self.state.view = View::from_index(idx);
            }
        }
        if ctx.input(|i| i.key_pressed(Key::S)) && !self.snap.scan.running {
            self.backend.request_scan();
            self.last_fetch = Instant::now() - Duration::from_secs(1);
        }
        if ctx.input(|i| i.key_pressed(Key::Slash)) {
            match self.state.view {
                View::Traffic => self.state.focus_traffic_search = true,
                View::Devices => self.state.focus_device_search = true,
                _ => {
                    self.state.view = View::Devices;
                    self.state.focus_device_search = true;
                }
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
        }
    }

    fn render(&mut self, ui: &mut egui::Ui) {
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
            return;
        }
        paint_background(ui.painter(), full);

        // ---- Application bar ----
        let bar_h = 58.0;
        let bar_rect = Rect::from_min_size(full.min, Vec2::new(full.width(), bar_h));
        draw_topbar(ui, bar_rect, snap, state, backend, time);

        // ---- View heading ----
        let head_h = 56.0;
        let head_rect = Rect::from_min_size(
            Pos2::new(full.left(), bar_rect.bottom()),
            Vec2::new(full.width(), head_h),
        );
        draw_view_header(ui, head_rect, snap, state);
        let mut y = head_rect.bottom();

        // ---- Capture error banner ----
        if let Some(err) = snap.capture.error.as_deref() {
            if !state.error_dismissed {
                let banner = Rect::from_min_size(
                    Pos2::new(full.left(), y),
                    Vec2::new(full.width(), 34.0),
                );
                draw_error_banner(ui, banner, err, state);
                y += 34.0;
            }
        }

        let content_rect = Rect::from_min_max(Pos2::new(full.left(), y), full.max);
        if content_rect.height() > 20.0 && content_rect.width() > 20.0 {
            draw_view(ui, content_rect, snap, state, backend, *ml_rate, time);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Fetch at ~20 Hz; animations run at frame rate from cached snapshot.
        if self.last_fetch.elapsed() >= Duration::from_millis(45) {
            let snap = self.backend.snapshot();
            let infers = snap.ml.flow_infers;
            let now = Instant::now();
            let dt = now.duration_since(self.last_ml_time).as_secs_f32();
            if dt > 0.2 && self.last_ml_infers > 0 && infers >= self.last_ml_infers {
                let delta = (infers - self.last_ml_infers) as f32 / dt;
                self.ml_rate = if self.ml_rate <= 0.0 {
                    delta
                } else {
                    self.ml_rate * 0.7 + delta * 0.3
                };
            }
            self.last_ml_infers = infers;
            self.last_ml_time = now;
            self.snap = snap;
            self.last_fetch = now;
        }
        self.validate_selection();
        self.handle_keys(&ctx);
        self.update_shot(&ctx);
        self.render(ui);
        if self.snap.scan.running {
            ctx.request_repaint_after(Duration::from_millis(50));
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = theme::BG;
        [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0, 1.0]
    }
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
            if w >= 1120.0 && h >= 720.0 && w <= 8000.0 && h <= 8000.0 {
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
        .with_min_inner_size([1120.0, 720.0]);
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

fn paint_background(painter: &egui::Painter, rect: Rect) {
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG);
}

// ---------------------------------------------------------------------------
// Application bar
// ---------------------------------------------------------------------------

const BAR_INK: Color32 = Color32::from_rgb(0x10, 0x1A, 0x23);
const BAR_TEXT: Color32 = Color32::from_rgb(0xF4, 0xF7, 0xFA);
const BAR_MUTED: Color32 = Color32::from_rgb(0xAD, 0xBB, 0xC8);
const BAR_DIM: Color32 = Color32::from_rgb(0x7F, 0x91, 0xA2);
const BAR_ACCENT: Color32 = Color32::from_rgb(0x7D, 0xB2, 0xF0);
const BAR_ALERT: Color32 = Color32::from_rgb(0xFF, 0x9B, 0x8C);
const BAR_BTN: Color32 = Color32::from_rgb(0x2B, 0x68, 0xCB);

fn draw_topbar(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, BAR_INK);

    let x0 = rect.left() + 18.0;
    let cy = rect.center().y;
    draw_logo_mark(&painter, Pos2::new(x0 + 11.0, cy - 1.0));
    let mut x = x0 + 31.0;
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        "networkpanda",
        theme::display(16.0),
        BAR_TEXT,
    );
    x += 122.0;
    painter.line_segment(
        [
            Pos2::new(x, rect.top() + 18.0),
            Pos2::new(x, rect.bottom() - 18.0),
        ],
        Stroke::new(1.0, Color32::from_rgb(0x2C, 0x39, 0x44)),
    );
    x += 14.0;

    let nav = [
        (View::Overview, None, false),
        (View::Devices, Some(snap.totals.devices.to_string()), false),
        (View::Traffic, Some(snap.totals.flows_active.to_string()), false),
        (
            View::Threats,
            Some(snap.totals.findings_total.to_string()),
            snap.totals.findings_high + snap.totals.risk_critical > 0,
        ),
        (View::Network, None, false),
    ];
    for (view, badge, urgent) in nav {
        let label = view.name();
        let font = if state.view == view {
            theme::sans_sb(12.5)
        } else {
            theme::sans_md(12.5)
        };
        let tw = w::measure(&painter, label, &font);
        let bw = badge
            .as_deref()
            .map(|b| w::measure(&painter, b, &theme::sans_md(11.0)) + 7.0)
            .unwrap_or(0.0);
        let tab_w = tw + bw + 22.0;
        let tab = Rect::from_min_size(
            Pos2::new(x, rect.top() + 8.0),
            Vec2::new(tab_w, rect.height() - 8.0),
        );
        let resp = ui.interact(
            tab,
            ui.scope_id().with(("topnav", view.index())),
            Sense::click(),
        );
        let active = state.view == view;
        if active {
            painter.rect_filled(
                tab,
                CornerRadius::ZERO,
                Color32::from_rgb(0x1A, 0x27, 0x33),
            );
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(tab.left(), tab.bottom() - 2.0),
                    Vec2::new(tab.width(), 2.0),
                ),
                CornerRadius::ZERO,
                BAR_ACCENT,
            );
        } else if resp.hovered() {
            painter.rect_filled(
                tab,
                CornerRadius::ZERO,
                Color32::from_rgb(0x18, 0x25, 0x31),
            );
        }
        let text_col = if active { BAR_TEXT } else { BAR_MUTED };
        painter.text(
            Pos2::new(tab.left() + 11.0, cy),
            Align2::LEFT_CENTER,
            label,
            font,
            text_col,
        );
        if let Some(b) = badge {
            painter.text(
                Pos2::new(tab.left() + 11.0 + tw + 6.0, cy),
                Align2::LEFT_CENTER,
                b,
                theme::sans_md(10.5),
                if urgent { BAR_ALERT } else { BAR_DIM },
            );
        }
        if resp.clicked() {
            state.view = view;
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        x += tab_w + 2.0;
    }

    // Right cluster: capture state, scan action, clock.
    let right = rect.right() - 18.0;
    let clock = format!("{} UTC", w::utc_hms(snap.now));
    let clock_w = w::measure(&painter, &clock, &theme::sans_md(12.5));
    painter.text(
        Pos2::new(right, cy + 0.5),
        Align2::RIGHT_CENTER,
        clock,
        theme::sans_md(12.5),
        BAR_TEXT,
    );
    let clock_left = right - clock_w;

    let btn_w = 98.0;
    let btn = Rect::from_min_size(
        Pos2::new(clock_left - 18.0 - btn_w, cy - 15.0),
        Vec2::new(btn_w, 30.0),
    );
    let running = snap.scan.running;
    let btn_resp = ui.interact(btn, ui.scope_id().with("scan-btn"), Sense::click());
    let btn_hover = btn_resp.hovered() && !running;
    if running {
        painter.rect_filled(
            btn,
            CornerRadius::same(2),
            Color32::from_rgb(0x1A, 0x27, 0x33),
        );
        painter.rect_stroke(
            btn,
            CornerRadius::same(2),
            Stroke::new(1.0, BAR_ACCENT),
            StrokeKind::Inside,
        );
        let spin_c = Pos2::new(btn.left() + 17.0, cy);
        let a0 = (time * 4.5) as f32;
        for k in 0..8 {
            let ang = a0 + k as f32 * std::f32::consts::TAU / 8.0;
            let p = spin_c + Vec2::new(ang.cos(), ang.sin()) * 4.5;
            let a = (50 + k * 24) as u8;
            painter.circle_filled(p, 1.2, theme::alpha(BAR_ACCENT, a));
        }
        painter.text(
            Pos2::new(btn.center().x + 8.0, cy),
            Align2::CENTER_CENTER,
            "Scanning…",
            theme::sans_md(11.5),
            BAR_TEXT,
        );
    } else {
        painter.rect_filled(
            btn,
            CornerRadius::same(2),
            if btn_hover {
                Color32::from_rgb(0x3E, 0x7B, 0xDF)
            } else {
                BAR_BTN
            },
        );
        painter.text(
            btn.center(),
            Align2::CENTER_CENTER,
            "Scan network",
            theme::sans_sb(11.5),
            Color32::from_rgb(0xF7, 0xFA, 0xFD),
        );
    }
    if btn_resp.clicked() && !running {
        backend.request_scan();
    }
    if btn_hover {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let _ = btn_resp.on_hover_text("Scan local subnets for devices and open ports (S)");

    let demo = snap.simulated || snap.capture.mode == "demo";
    let (status_text, status_color) = if demo {
        ("Demo network".to_owned(), BAR_ACCENT)
    } else if snap.capture.mode == "replay" {
        ("Replaying capture".to_owned(), BAR_ACCENT)
    } else if snap.capture.error.is_some() {
        ("Capture unavailable".to_owned(), BAR_ALERT)
    } else if snap.capture.running {
        let iface = snap.capture.iface.as_deref().unwrap_or("interface");
        (format!("Capturing · {iface}"), Color32::from_rgb(0x6F, 0xC2, 0x9A))
    } else {
        ("Capture stopped".to_owned(), BAR_ALERT)
    };
    let status_font = theme::sans_md(11.5);
    let max_status = (btn.left() - 24.0 - x).max(60.0);
    let fitted = w::fit_text(&painter, &status_text, &status_font, max_status - 14.0);
    let sw = w::measure(&painter, &fitted, &status_font);
    let sx = btn.left() - 18.0 - sw;
    if sx > x + 8.0 {
        painter.circle_filled(Pos2::new(sx - 9.0, cy), 3.0, status_color);
        painter.text(
            Pos2::new(sx, cy + 0.5),
            Align2::LEFT_CENTER,
            fitted,
            status_font,
            BAR_MUTED,
        );
    }
}

fn draw_logo_mark(painter: &egui::Painter, c: Pos2) {
    let paper = Color32::from_rgb(0xF6, 0xF9, 0xFC);
    let ink = BAR_INK;
    // Ears and head are paper on the ink bar; features are ink.
    painter.circle_filled(c + Vec2::new(-7.0, -7.2), 4.0, paper);
    painter.circle_filled(c + Vec2::new(7.0, -7.2), 4.0, paper);
    let face = c + Vec2::new(0.0, 1.2);
    painter.circle_filled(face, 9.8, paper);
    painter.circle_filled(face + Vec2::new(-3.7, -0.8), 2.7, ink);
    painter.circle_filled(face + Vec2::new(3.7, -0.8), 2.7, ink);
    painter.circle_filled(face + Vec2::new(-4.2, -1.4), 0.75, paper);
    painter.circle_filled(face + Vec2::new(3.2, -1.4), 0.75, paper);
    painter.circle_filled(face + Vec2::new(0.0, 3.5), 1.3, ink);
    painter.line_segment(
        [face + Vec2::new(-1.5, 5.2), face + Vec2::new(0.0, 6.1)],
        Stroke::new(1.0, ink),
    );
    painter.line_segment(
        [face + Vec2::new(0.0, 6.1), face + Vec2::new(1.5, 5.2)],
        Stroke::new(1.0, ink),
    );
}

// ---------------------------------------------------------------------------
// View heading
// ---------------------------------------------------------------------------

fn draw_view_header(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG);
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    let title = state.view.name();
    painter.text(
        Pos2::new(rect.left() + 22.0, rect.center().y),
        Align2::LEFT_CENTER,
        title,
        theme::display(21.0),
        theme::TEXT,
    );
    let tw = w::measure(&painter, title, &theme::display(21.0));
    let scope = network_scope(snap);
    let scope_font = theme::sans_md(11.5);
    let sx = rect.left() + 22.0 + tw + 14.0;
    painter.line_segment(
        [
            Pos2::new(sx - 7.0, rect.center().y - 8.0),
            Pos2::new(sx - 7.0, rect.center().y + 8.0),
        ],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.text(
        Pos2::new(sx, rect.center().y),
        Align2::LEFT_CENTER,
        w::fit_text(&painter, &scope, &scope_font, (rect.width() * 0.45).max(80.0)),
        scope_font,
        theme::DIM,
    );

    let right = rect.right() - 22.0;
    if snap.scan.running {
        let msg = snap
            .scan
            .notes
            .last()
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Scanning local network…".to_owned());
        let font = theme::sans_md(11.5);
        let fitted = w::fit_text(&painter, &msg, &font, 360.0);
        painter.text(
            Pos2::new(right, rect.center().y),
            Align2::RIGHT_CENTER,
            fitted,
            font,
            theme::CYAN,
        );
    } else if let Some(err) = snap.scan.last_error.as_deref() {
        let font = theme::sans_md(11.5);
        let fitted = w::fit_text(&painter, err, &font, 360.0);
        painter.text(
            Pos2::new(right, rect.center().y),
            Align2::RIGHT_CENTER,
            fitted,
            font,
            theme::AMBER,
        );
    }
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
        return "demo network 192.168.140.0/24".to_owned();
    }
    "local network".to_owned()
}

// ---------------------------------------------------------------------------
// Error banner
// ---------------------------------------------------------------------------

fn draw_error_banner(ui: &mut Ui, rect: Rect, err: &str, state: &mut UiState) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::from_rgb(0xFB, 0xEE, 0xEA));
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::alpha(theme::RED, 110)),
    );
    let cy = rect.center().y;
    let mut x = rect.left() + 22.0;
    let tag = "Capture issue";
    let tag_font = theme::sans_sb(11.5);
    let tag_w = w::measure(&painter, tag, &tag_font);
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        tag,
        tag_font,
        theme::RED,
    );
    x += tag_w + 12.0;
    let close_rect = Rect::from_center_size(
        Pos2::new(rect.right() - 20.0, cy),
        Vec2::new(24.0, 24.0),
    );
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
    let color = if resp.hovered() { theme::TEXT } else { theme::DIM };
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
