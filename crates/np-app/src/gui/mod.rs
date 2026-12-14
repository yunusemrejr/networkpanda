//! Application shell: Backend abstraction, GuiOptions, eframe loop, top bar,
//! event ticker, error banner, status bar and view dispatch.

pub mod theme;
pub mod views;
pub mod widgets;

use crate::gui::theme::*;
use crate::gui::widgets as w;
use eframe::egui;
use egui::{
    Align2, Color32, CornerRadius, CursorIcon, Frame, Key, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, Vec2, ViewportCommand,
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
            View::Overview => "OVERVIEW",
            View::Devices => "DEVICES",
            View::Traffic => "TRAFFIC",
            View::Threats => "THREATS",
            View::Network => "NETWORK",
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
            backend,
            ml_rate,
            shot,
            ..
        } = self;
        let shot_pending = shot.as_ref().map(|s| !s.closed).unwrap_or(false);

        egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::BG).inner_margin(0))
            .show(ui, |ui| {
                let full = ui.available_rect_before_wrap();
                if full.width() < 10.0 || full.height() < 10.0 {
                    return;
                }
                paint_background(ui.painter(), full, time);

                // ---- Top bar ----
                let top_h = 66.0;
                let top_rect = Rect::from_min_size(full.min, Vec2::new(full.width(), top_h));
                draw_topbar(ui, top_rect, snap, state, backend.as_ref(), time);

                // ---- Event ticker ----
                let mut y = full.min.y + top_h;
                let ticker_rect = Rect::from_min_size(Pos2::new(full.min.x, y), Vec2::new(full.width(), 26.0));
                draw_ticker(ui, ticker_rect, snap, time);
                y += 26.0;

                // ---- Capture error banner ----
                if let Some(err) = snap.capture.error.as_deref() {
                    if !state.error_dismissed {
                        let banner = Rect::from_min_size(Pos2::new(full.min.x, y), Vec2::new(full.width(), 32.0));
                        if draw_error_banner(ui, banner, err, state) {
                            // dismissed this frame; fall through (still occupy no height next frame)
                        }
                        y += 32.0;
                    }
                }

                // ---- Status bar (pinned bottom) ----
                let status_h = 26.0;
                let status_rect = Rect::from_min_max(
                    Pos2::new(full.min.x, full.max.y - status_h),
                    full.max,
                );
                let content_rect = Rect::from_min_max(
                    Pos2::new(full.min.x, y),
                    Pos2::new(full.max.x, (full.max.y - status_h).max(y)),
                );
                if content_rect.height() > 20.0 && content_rect.width() > 20.0 {
                    draw_view(ui, content_rect, snap, state, backend.as_ref(), *ml_rate, time);
                }
                draw_status_bar(ui, status_rect, snap, *ml_rate, time);
            });

        if shot_pending {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else {
            ctx.request_repaint_after(Duration::from_millis(33));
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

fn paint_background(painter: &egui::Painter, rect: Rect, time: f64) {
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG);
    // Fine grid
    let step = 32.0;
    let mut x = rect.left() + step;
    while x < rect.right() {
        painter.line_segment(
            [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
            Stroke::new(1.0, alpha(theme::GRID, 80)),
        );
        x += step;
    }
    let mut y = rect.top() + step;
    while y < rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0, alpha(theme::GRID, 80)),
        );
        y += step;
    }
    // Faint intersection dots
    let mut gx = rect.left() + step;
    while gx < rect.right() {
        let mut gy = rect.top() + step;
        while gy < rect.bottom() {
            painter.circle_filled(Pos2::new(gx, gy), 0.8, alpha(theme::FAINT, 70));
            gy += step;
        }
        gx += step;
    }
    // Scanlines
    let mut sy = rect.top();
    while sy < rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), sy), Pos2::new(rect.right(), sy)],
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(0, 0, 0, 22)),
        );
        sy += 4.0;
    }
    // Drifting highlight scanline, very subtle
    let span = rect.height().max(1.0);
    let drift = ((time as f32 * 18.0) % (span + 160.0)) - 80.0;
    let dy = rect.top() + drift;
    if dy > rect.top() && dy < rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), dy), Pos2::new(rect.right(), dy)],
            Stroke::new(1.0, alpha(theme::CYAN, 12)),
        );
    }
    // Vignette: darken edges
    let steps = 14;
    for i in 0..steps {
        let t = i as f32 / steps as f32;
        let a = ((1.0 - t).powi(2) * 70.0) as u8;
        let edge = 58.0 * (1.0 - t);
        painter.rect_filled(
            Rect::from_min_size(rect.min, Vec2::new(rect.width(), edge.max(1.0))),
            CornerRadius::ZERO,
            Color32::from_rgba_unmultiplied(2, 3, 7, a),
        );
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left(), rect.bottom() - edge.max(1.0)),
                Vec2::new(rect.width(), edge.max(1.0)),
            ),
            CornerRadius::ZERO,
            Color32::from_rgba_unmultiplied(2, 3, 7, a),
        );
    }
}

// ---------------------------------------------------------------------------
// Top bar
// ---------------------------------------------------------------------------

fn draw_topbar(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    backend: &dyn Backend,
    time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::PANEL);
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    painter.line_segment(
        [
            Pos2::new(rect.left(), rect.top() + 0.5),
            Pos2::new(rect.right(), rect.top() + 0.5),
        ],
        Stroke::new(1.0, alpha(theme::CYAN, 40)),
    );

    // ---- Logo ----
    let compact = rect.width() < 1200.0;
    let logo_size = if compact { 15.5 } else { 17.0 };
    let mark_c = Pos2::new(rect.left() + 32.0, rect.top() + 31.0);
    draw_logo_mark(&painter, mark_c, time);
    let word_x = rect.left() + 56.0;
    let word = "NETWORK//PANDA";
    let word_font = theme::display(logo_size);
    let word_w = w::measure(&painter, word, &word_font);
    // Chromatic ghosting
    painter.text(
        Pos2::new(word_x - 1.4, rect.top() + 15.0),
        Align2::LEFT_TOP,
        word,
        word_font.clone(),
        alpha(theme::CYAN, 110),
    );
    painter.text(
        Pos2::new(word_x + 1.4, rect.top() + 15.0),
        Align2::LEFT_TOP,
        word,
        word_font.clone(),
        alpha(theme::MAGENTA, 110),
    );
    painter.text(
        Pos2::new(word_x, rect.top() + 15.0),
        Align2::LEFT_TOP,
        word,
        word_font,
        theme::TEXT,
    );
    let sub_x = word_x + 1.0;
    let sub_w = w::tracked_text(
        &painter,
        Pos2::new(sub_x, rect.top() + 40.0),
        "NETWORK INTELLIGENCE",
        theme::mono_md(8.5),
        theme::CYAN,
        1.1,
    );
    painter.text(
        Pos2::new(sub_x + sub_w + 8.0, rect.top() + 40.0),
        Align2::LEFT_TOP,
        format!("v{}", snap.version),
        theme::mono(8.5),
        theme::FAINT,
    );
    let logo_end = (word_x + word_w).max(sub_x + sub_w + 42.0) + 8.0;

    // ---- Right side: scan button, clock, mode pill, iface ----
    let scan_w = 128.0;
    let scan_h = 32.0;
    let scan_rect = Rect::from_min_size(
        Pos2::new(
            rect.right() - 16.0 - scan_w,
            rect.top() + (rect.height() - scan_h) * 0.5,
        ),
        Vec2::new(scan_w, scan_h),
    );
    let scan_resp = ui.interact(scan_rect, ui.scope_id().with("scan-btn"), Sense::click());
    let running = snap.scan.running;
    let scan_hover = scan_resp.hovered() && !running;
    if scan_hover {
        let glow = scan_rect.expand(3.0);
        painter.rect_stroke(
            glow,
            CornerRadius::same(4),
            Stroke::new(4.0, alpha(theme::MAGENTA, 38)),
            StrokeKind::Outside,
        );
    }
    let scan_fill = if running {
        theme::RAISED
    } else if scan_hover {
        Color32::from_rgb(0xFF, 0x56, 0xAD)
    } else {
        theme::MAGENTA
    };
    painter.rect_filled(scan_rect, CornerRadius::same(2), scan_fill);
    painter.rect_stroke(
        scan_rect,
        CornerRadius::same(2),
        Stroke::new(
            1.0,
            if running {
                alpha(theme::CYAN, 100)
            } else {
                alpha(theme::TEXT, 70)
            },
        ),
        StrokeKind::Inside,
    );
    let scan_text_color = if running { theme::CYAN } else { theme::DEEP };
    if running {
        // Spinner
        let c = Pos2::new(scan_rect.left() + 18.0, scan_rect.center().y);
        let r = 6.0;
        let a0 = (time * 5.0) as f32;
        for k in 0..8 {
            let ang = a0 + k as f32 * std::f32::consts::TAU / 8.0;
            let p = c + Vec2::new(ang.cos(), ang.sin()) * r;
            let a = (40 + k * 25) as u8;
            painter.circle_filled(p, 1.4, alpha(theme::CYAN, a));
        }
        let label = "SCANNING…";
        let font = theme::mono_bd(10.5);
        let g = painter.layout_no_wrap(label.to_owned(), font, scan_text_color);
        painter.galley(
            Pos2::new(
                scan_rect.center().x + 4.0 - g.size().x * 0.5,
                scan_rect.center().y - g.size().y * 0.5,
            ),
            g,
            scan_text_color,
        );
    } else {
        let label = "SCAN NETWORK";
        let font = theme::mono_bd(10.5);
        let g = painter.layout_no_wrap(label.to_owned(), font, scan_text_color);
        painter.galley(
            scan_rect.center() - g.size() * 0.5,
            g,
            scan_text_color,
        );
    }
    if scan_resp.clicked() && !running {
        backend.request_scan();
    }
    if scan_hover {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let _ = scan_resp.on_hover_text("Start an active scan of local subnets (S)");

    // Clock
    let clock_w = 74.0;
    let clock_right = scan_rect.left() - 14.0;
    let clock_rect = Rect::from_min_size(
        Pos2::new(clock_right - clock_w, rect.top() + 16.0),
        Vec2::new(clock_w, 34.0),
    );
    painter.text(
        Pos2::new(clock_rect.right(), rect.top() + 15.0),
        Align2::RIGHT_TOP,
        w::utc_hms(snap.now),
        theme::mono_bd(13.0),
        theme::TEXT,
    );
    w::tracked_text_right(
        &painter,
        clock_rect.right(),
        rect.top() + 35.0,
        "UTC",
        theme::mono_md(8.0),
        theme::FAINT,
        1.0,
    );

    // Mode pill
    let (mode_label, mode_color) = if snap.simulated || snap.capture.mode == "demo" {
        (
            if rect.width() < 1180.0 {
                "DEMO"
            } else {
                "SIMULATION"
            },
            theme::MAGENTA,
        )
    } else if snap.capture.mode == "replay" {
        ("REPLAY", theme::VIOLET)
    } else {
        ("LIVE", theme::CYAN)
    };
    let mode_font = theme::mono_md(9.5);
    let mode_w = w::tracked_width(&painter, mode_label, &mode_font, 0.9) + 30.0;
    let mode_h = 22.0;
    let mode_rect = Rect::from_min_size(
        Pos2::new(
            clock_rect.left() - 14.0 - mode_w,
            rect.top() + (rect.height() - mode_h) * 0.5,
        ),
        Vec2::new(mode_w, mode_h),
    );
    painter.rect_filled(mode_rect, CornerRadius::same(11), alpha(mode_color, 22));
    painter.rect_stroke(
        mode_rect,
        CornerRadius::same(11),
        Stroke::new(1.0, alpha(mode_color, 110)),
        StrokeKind::Inside,
    );
    let pulse = if mode_label == "LIVE" {
        0.55 + 0.45 * (time * 4.0).sin().abs()
    } else {
        0.75
    };
    let dot_c = Pos2::new(mode_rect.left() + 11.0, mode_rect.center().y);
    painter.circle_filled(dot_c, 4.5, alpha(mode_color, (pulse * 60.0) as u8));
    painter.circle_filled(dot_c, 2.5, mode_color);
    w::tracked_text(
        &painter,
        Pos2::new(mode_rect.left() + 19.0, mode_rect.center().y - 6.0),
        mode_label,
        mode_font,
        mode_color,
        0.9,
    );
    let _ = ui
        .interact(mode_rect, ui.scope_id().with("mode-pill"), Sense::hover())
        .on_hover_text(match mode_label {
            "LIVE" => "Capturing live traffic from a real network interface.",
            "REPLAY" => "Replaying a saved capture file.",
            _ => "Simulated network preview — live capture not active.",
        });

    // Interface chip (hidden on narrower windows)
    let mut right_edge = mode_rect.left() - 12.0;
    if rect.width() >= 1300.0 {
        let iface = snap.capture.iface.as_deref().unwrap_or("—");
        let text = format!("IF {iface}");
        let font = theme::mono(9.5);
        let tw = w::measure(&painter, &text, &font);
        painter.text(
            Pos2::new(right_edge - tw, rect.top() + 27.0),
            Align2::LEFT_TOP,
            text,
            font,
            theme::DIM,
        );
        painter.circle_filled(
            Pos2::new(right_edge - tw - 9.0, rect.top() + 32.5),
            2.0,
            if snap.capture.running {
                theme::LIME
            } else {
                theme::FAINT
            },
        );
        right_edge -= tw + 22.0;
    }
    let _ = right_edge;

    // ---- Nav tabs ----
    let badges = [
        (View::Overview, None, false),
        (
            View::Devices,
            Some(snap.totals.devices.to_string()),
            false,
        ),
        (
            View::Traffic,
            Some(snap.totals.flows_active.to_string()),
            false,
        ),
        (
            View::Threats,
            Some(snap.totals.findings_total.to_string()),
            snap.totals.findings_high > 0,
        ),
        (View::Network, None, false),
    ];
    let tab_font = theme::mono_bd(10.5);
    let area_l = logo_end + 12.0;
    let area_r = mode_rect.left() - (if rect.width() >= 1300.0 { 86.0 } else { 12.0 });
    let avail = (area_r - area_l).max(0.0);
    let layout_tabs = |pad: f32, gap: f32, show_badges: bool| -> (Vec<f32>, f32) {
        let mut widths = Vec::with_capacity(5);
        for (view, badge, is_badge) in &badges {
            let tw = w::tracked_width(&painter, view.name(), &tab_font, 0.9);
            let bw = if show_badges {
                match badge {
                    Some(b) => {
                        if *is_badge {
                            w::measure(&painter, b, &theme::mono_bd(9.0)) + 12.0
                        } else {
                            w::measure(&painter, b, &theme::mono_md(9.5)) + 7.0
                        }
                    }
                    None => 0.0,
                }
            } else {
                0.0
            };
            widths.push(tw + bw + pad * 2.0);
        }
        let total: f32 = widths.iter().sum::<f32>() + gap * 4.0;
        (widths, total)
    };
    let mut pad = if rect.width() < 1240.0 { 8.0 } else { 11.0 };
    let mut tab_gap = if rect.width() < 1240.0 { 4.0 } else { 8.0 };
    let mut show_badges = true;
    let (mut widths, mut total_w) = layout_tabs(pad, tab_gap, true);
    if total_w > avail {
        pad = 5.0;
        tab_gap = 2.0;
        (widths, total_w) = layout_tabs(pad, tab_gap, true);
    }
    if total_w > avail {
        show_badges = false;
        (widths, total_w) = layout_tabs(pad, tab_gap, false);
    }
    let mut x = if avail > total_w {
        area_l + (avail - total_w) * 0.5
    } else {
        area_l
    };
    for ((view, badge, is_badge), width) in badges.iter().zip(widths.iter()) {
        let tab_rect = Rect::from_min_size(
            Pos2::new(x, rect.top() + 8.0),
            Vec2::new(*width, rect.height() - 12.0),
        );
        let resp = ui.interact(tab_rect, ui.scope_id().with(("tab", view.index())), Sense::click());
        let active = state.view == *view;
        let hovered = resp.hovered();
        if active {
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(tab_rect.left(), tab_rect.top() + 6.0),
                    Pos2::new(tab_rect.right(), rect.bottom()),
                ),
                CornerRadius::ZERO,
                alpha(theme::CYAN, 10),
            );
        } else if hovered {
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(tab_rect.left(), tab_rect.top() + 6.0),
                    Pos2::new(tab_rect.right(), rect.bottom()),
                ),
                CornerRadius::ZERO,
                alpha(theme::RAISED, 140),
            );
        }
        let color = if active {
            theme::CYAN
        } else if hovered {
            theme::TEXT
        } else {
            theme::DIM
        };
        let label_x = tab_rect.left() + pad;
        w::tracked_text(
            &painter,
            Pos2::new(label_x, tab_rect.center().y - 8.0),
            view.name(),
            tab_font.clone(),
            color,
            0.9,
        );
        let label_w = w::tracked_width(&painter, view.name(), &tab_font, 0.9);
        if show_badges && badge.is_some() {
            let b = badge.as_ref().unwrap();
            let bx = label_x + label_w + 7.0;
            if *is_badge {
                let badge_font = theme::mono_bd(9.0);
                let gw = w::measure(&painter, b, &badge_font);
                let brect = Rect::from_min_size(
                    Pos2::new(bx, tab_rect.center().y - 8.5),
                    Vec2::new(gw + 12.0, 17.0),
                );
                painter.rect_filled(brect, CornerRadius::same(8), theme::RED);
                painter.text(
                    Pos2::new(brect.center().x, brect.center().y),
                    Align2::CENTER_CENTER,
                    b,
                    badge_font,
                    theme::DEEP,
                );
            } else {
                painter.text(
                    Pos2::new(bx, tab_rect.center().y),
                    Align2::LEFT_CENTER,
                    b,
                    theme::mono_md(9.5),
                    if active { theme::CYAN } else { theme::FAINT },
                );
            }
        }
        if active {
            // Glowing underline
            let y = rect.bottom() - 2.0;
            let ux0 = tab_rect.left() + 6.0;
            let ux1 = tab_rect.right() - 6.0;
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(ux0 - 4.0, y - 4.0), Pos2::new(ux1 + 4.0, y + 1.0)),
                CornerRadius::ZERO,
                alpha(theme::CYAN, 28),
            );
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(ux0, y - 1.0), Pos2::new(ux1, y + 1.5)),
                CornerRadius::ZERO,
                theme::CYAN,
            );
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(ux0, y), Pos2::new(ux1, y + 5.0)),
                CornerRadius::ZERO,
                alpha(theme::CYAN, 30),
            );
        }
        if resp.clicked() {
            state.view = *view;
        }
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        x += *width + tab_gap;
    }
}

fn draw_logo_mark(painter: &egui::Painter, c: Pos2, time: f64) {
    // Angular panda-eye / reticle mark with chromatic offset.
    let r = 13.0;
    let pts = |off: Vec2, scale: f32| {
        vec![
            c + off + Vec2::new(0.0, -r * scale),
            c + off + Vec2::new(r * 0.86 * scale, 0.0),
            c + off + Vec2::new(0.0, r * scale),
            c + off + Vec2::new(-r * 0.86 * scale, 0.0),
        ]
    };
    let ghost_m = pts(Vec2::new(1.6, 0.0), 1.0);
    painter.add(egui::Shape::closed_line(
        ghost_m,
        Stroke::new(1.5, alpha(theme::MAGENTA, 150)),
    ));
    let ghost_c = pts(Vec2::new(-1.6, 0.0), 1.0);
    painter.add(egui::Shape::closed_line(
        ghost_c,
        Stroke::new(1.5, alpha(theme::CYAN, 150)),
    ));
    let main = pts(Vec2::ZERO, 0.82);
    painter.add(egui::Shape::closed_line(main, Stroke::new(1.6, theme::TEXT)));
    // Inner pupil pulse
    let p = 0.65 + 0.35 * (time * 2.0).sin().abs();
    painter.circle_filled(c, 4.0, alpha(theme::CYAN, (p * 60.0) as u8));
    painter.circle_filled(c, 2.4, theme::CYAN);
    painter.line_segment(
        [c + Vec2::new(-20.0, 0.0), c + Vec2::new(-15.0, 0.0)],
        Stroke::new(1.0, alpha(theme::CYAN, 120)),
    );
    painter.line_segment(
        [c + Vec2::new(15.0, 0.0), c + Vec2::new(20.0, 0.0)],
        Stroke::new(1.0, alpha(theme::MAGENTA, 120)),
    );
}

// ---------------------------------------------------------------------------
// Event ticker
// ---------------------------------------------------------------------------

fn draw_ticker(ui: &mut Ui, rect: Rect, snap: &Snapshot, time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::DEEP);
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, theme::BORDER),
    );
    let cy = rect.center().y;
    let mut x = rect.left() + 14.0;
    // Live marker
    let p = 0.5 + 0.5 * (time * 3.5).sin().abs();
    painter.circle_filled(Pos2::new(x + 3.0, cy), 4.0, alpha(theme::CYAN, (p * 55.0) as u8));
    painter.circle_filled(Pos2::new(x + 3.0, cy), 2.2, theme::CYAN);
    x += 12.0;
    let lw = w::tracked_text(
        &painter,
        Pos2::new(x, cy - 5.5),
        "EVENT STREAM",
        theme::mono_bd(8.5),
        theme::CYAN,
        1.1,
    );
    x += lw + 12.0;
    painter.line_segment(
        [Pos2::new(x - 5.0, cy - 6.0), Pos2::new(x - 5.0, cy + 6.0)],
        Stroke::new(1.0, alpha(theme::BORDER, 255)),
    );
    let right_limit = rect.right() - 10.0;
    let mut sorted: Vec<&np_core::model::EventItem> = snap.events.iter().collect();
    sorted.sort_by(|a, b| b.t.partial_cmp(&a.t).unwrap_or(std::cmp::Ordering::Equal));
    if sorted.is_empty() {
        painter.text(
            Pos2::new(x, cy),
            Align2::LEFT_CENTER,
            "No events yet — waiting for network activity",
            theme::mono(10.0),
            theme::FAINT,
        );
        return;
    }
    let font = theme::mono(10.0);
    let dim_font = theme::mono(10.0);
    for (idx, ev) in sorted.iter().enumerate() {
        if right_limit - x < 40.0 {
            break;
        }
        let ts = w::utc_hms(ev.t);
        let sev = ev.severity.label();
        let sev_color = severity_color(ev.severity);
        let ts_w = w::measure(&painter, &ts, &font) + 8.0;
        let tag = format!("[{sev}]");
        let tag_w = w::measure(&painter, &tag, &theme::mono_bd(9.5)) + 8.0;
        let sep_w = if idx > 0 { 16.0 } else { 0.0 };
        let text_avail = right_limit - x - sep_w - ts_w - tag_w;
        if text_avail < 60.0 {
            break;
        }
        if idx > 0 {
            painter.text(
                Pos2::new(x, cy),
                Align2::LEFT_CENTER,
                "·",
                theme::mono_md(12.0),
                theme::FAINT,
            );
            x += sep_w;
        }
        painter.text(
            Pos2::new(x, cy),
            Align2::LEFT_CENTER,
            ts,
            dim_font.clone(),
            theme::FAINT,
        );
        x += ts_w;
        painter.text(
            Pos2::new(x, cy),
            Align2::LEFT_CENTER,
            tag,
            theme::mono_bd(9.5),
            sev_color,
        );
        x += tag_w;
        let fitted = w::fit_text(&painter, &ev.text, &font, text_avail - 2.0);
        let tw = w::measure(&painter, &fitted, &font);
        let text_color = if idx == 0 {
            theme::TEXT
        } else if ev.severity.rank() >= 2 {
            alpha(sev_color, 220)
        } else {
            theme::DIM
        };
        painter.text(
            Pos2::new(x, cy),
            Align2::LEFT_CENTER,
            fitted,
            font.clone(),
            text_color,
        );
        x += tw;
        // If the last one was truncated, stop.
        if tw >= text_avail - 2.0 {
            break;
        }
    }
}

/// Returns true if dismissed this frame.
fn draw_error_banner(ui: &mut Ui, rect: Rect, err: &str, state: &mut UiState) -> bool {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, alpha(theme::AMBER, 22));
    painter.line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0, alpha(theme::AMBER, 110)),
    );
    painter.rect_filled(
        Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height())),
        CornerRadius::ZERO,
        theme::AMBER,
    );
    let cy = rect.center().y;
    let mut x = rect.left() + 14.0;
    let tag = "CAPTURE ERROR";
    let tag_w = w::tracked_text(
        &painter,
        Pos2::new(x, cy - 5.5),
        tag,
        theme::mono_bd(9.0),
        theme::AMBER,
        1.0,
    );
    x += tag_w + 14.0;
    let hint = "Open terminal and run ./run.sh --demo to explore without capture, or install dumpcap.";
    let hint_font = theme::mono(9.5);
    let close_w = 26.0;
    let hint_w = w::measure(&painter, hint, &hint_font);
    let hint_x = (rect.right() - close_w - 10.0 - hint_w).max(x + 120.0);
    let err_max = (hint_x - 14.0 - x).max(40.0);
    let err_fitted = w::fit_text(&painter, err, &theme::mono_md(10.5), err_max);
    painter.text(
        Pos2::new(x, cy),
        Align2::LEFT_CENTER,
        err_fitted,
        theme::mono_md(10.5),
        theme::TEXT,
    );
    let hint_max = rect.right() - close_w - 12.0 - hint_x;
    if hint_max > 80.0 {
        let fitted = w::fit_text(&painter, hint, &hint_font, hint_max);
        painter.text(
            Pos2::new(hint_x, cy),
            Align2::LEFT_CENTER,
            fitted,
            hint_font,
            theme::DIM,
        );
    }
    let close_rect = Rect::from_center_size(
        Pos2::new(rect.right() - 18.0, cy),
        Vec2::new(22.0, 22.0),
    );
    let resp = ui.interact(close_rect, ui.scope_id().with("err-close"), Sense::click());
    let color = if resp.hovered() { theme::TEXT } else { theme::DIM };
    painter.text(
        close_rect.center(),
        Align2::CENTER_CENTER,
        "×",
        theme::mono_bd(13.0),
        color,
    );
    let clicked = resp.clicked();
    let _ = resp.on_hover_text("Dismiss");
    if clicked {
        state.error_dismissed = true;
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Status bar
// ---------------------------------------------------------------------------

fn draw_status_bar(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    ml_rate: f32,
    _time: f64,
) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, theme::DEEP);
    painter.line_segment(
        [rect.left_top(), rect.right_top()],
        Stroke::new(1.0, theme::BORDER),
    );
    let cy = rect.center().y;
    let left_x = rect.left() + 14.0;

    // Left: capture info
    let mode_txt = if snap.simulated || snap.capture.mode == "demo" {
        "DEMO"
    } else {
        &snap.capture.mode.to_ascii_uppercase()
    };
    let iface = snap.capture.iface.as_deref().unwrap_or("—");
    let link = if snap.capture.link.is_empty() {
        "unknown"
    } else {
        &snap.capture.link
    };
    let left_str = format!(
        "CAPTURE {} · {} · link {} · {} pkts",
        mode_txt,
        iface,
        link,
        w::compact_count(snap.capture.packets)
    );
    let cap_color = if snap.capture.error.is_some() {
        theme::AMBER
    } else {
        theme::DIM
    };
    let left_max = rect.width() * 0.42;
    let fitted_left = w::fit_text(&painter, &left_str, &theme::mono(9.5), left_max);
    let lw = w::measure(&painter, &fitted_left, &theme::mono(9.5));
    painter.text(
        Pos2::new(left_x, cy),
        Align2::LEFT_CENTER,
        fitted_left,
        theme::mono(9.5),
        cap_color,
    );
    let left_resp = ui.interact(
        Rect::from_min_size(
            Pos2::new(left_x, rect.top()),
            Vec2::new((lw + 8.0).max(80.0), rect.height()),
        ),
        ui.scope_id().with("status-capture"),
        Sense::hover(),
    );
    let cap_tip = match snap.capture.error.as_deref() {
        Some(e) => format!(
            "Capture error: {e}\nHint: open a terminal and run ./run.sh --demo to explore without capture, or install dumpcap."
        ),
        None => format!(
            "Capture mode: {} · interface {} · link layer {} · {} packets",
            snap.capture.mode, iface, link, snap.capture.packets
        ),
    };
    let _ = left_resp.on_hover_text(cap_tip);

    // Middle: ML telemetry
    let ml_str = format!(
        "ML: {} infers/s · 14 classes · {} trees",
        if ml_rate > 0.0 {
            w::compact_count(ml_rate.round() as u64)
        } else {
            "—".to_owned()
        },
        snap.ml.flow_trees
    );
    let ml_w = w::measure(&painter, &ml_str, &theme::mono(9.5));
    let ml_x = (rect.center().x - ml_w * 0.5)
        .max(left_x + lw + 18.0)
        .min(rect.right() - ml_w - 12.0);
    painter.text(
        Pos2::new(ml_x, cy),
        Align2::LEFT_CENTER,
        ml_str,
        theme::mono(9.5),
        theme::DIM,
    );
    let ml_resp = ui.interact(
        Rect::from_min_size(Pos2::new(ml_x, rect.top()), Vec2::new(ml_w, rect.height())),
        ui.scope_id().with("status-ml"),
        Sense::hover(),
    );
    let _ = ml_resp.on_hover_text(format!(
        "ML engine {} · flow forest {} trees · inferred {} flows at {:.2} µs each · SIMD {}",
        snap.ml.version,
        snap.ml.flow_trees,
        snap.ml.flow_infers,
        if snap.ml.flow_infers > 0 {
            snap.ml.flow_infer_ns as f64 / snap.ml.flow_infers as f64 / 1000.0
        } else {
            0.0
        },
        if snap.ml.simd_enabled { "AVX2" } else { "off" }
    ));

    // Right: keyboard hints
    let hints = "1–5 views · S scan · / search · Esc clear";
    let hw = w::measure(&painter, hints, &theme::mono(9.0));
    let hints_x = rect.right() - 14.0 - hw;
    if hints_x > ml_x + ml_w + 12.0 {
        painter.text(
            Pos2::new(hints_x, cy),
            Align2::LEFT_CENTER,
            hints,
            theme::mono(9.0),
            theme::FAINT,
        );
    }
}
