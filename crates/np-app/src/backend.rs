//! Real analysis backend: live capture via dumpcap / AF_PACKET, pcap replay and
//! the active LAN scan worker, all feeding one shared `Analyzer`.

use crate::gui::Backend;
use np_core::analyzer::{Analyzer, NetworkContext};
use np_core::ffi;
use np_core::model::Snapshot;
use np_core::scanner::{self, ScanOptions};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const DEFAULT_AUTO_SCAN_INTERVAL_SECS: u64 = 300;
pub const MIN_AUTO_SCAN_INTERVAL_SECS: u64 = 30;
pub const MAX_AUTO_SCAN_INTERVAL_SECS: u64 = 3600;
const PROBE_INTERVAL: Duration = Duration::from_secs(15);
const PROBE_INITIAL_DELAY: Duration = Duration::from_millis(150);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const NP_ERR_PERM: i32 = -4;
const NO_NEXT_SCAN: u64 = u64::MAX;
const AF_PACKET_FALLBACK_REASON: &str = "dumpcap unavailable; using AF_PACKET";
const PROBE_ONLY_FALLBACK_REASON: &str = "live packet capture needs dumpcap or CAP_NET_RAW; running autonomous LAN scan, interface telemetry, and local gateway/DNS probes";

pub fn clamp_auto_scan_interval(secs: u64) -> u64 {
    secs.clamp(MIN_AUTO_SCAN_INTERVAL_SECS, MAX_AUTO_SCAN_INTERVAL_SECS)
}

struct StopGate {
    stopped: Mutex<bool>,
    cv: Condvar,
}

impl StopGate {
    fn new() -> Self {
        Self {
            stopped: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn is_stopped(&self) -> bool {
        *self.stopped.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn signal(&self) {
        let mut guard = self.stopped.lock().unwrap_or_else(|p| p.into_inner());
        *guard = true;
        self.cv.notify_all();
    }

    /// Sleep up to `dur` with 0% CPU, returning `true` immediately if signaled.
    fn wait_timeout(&self, dur: Duration) -> bool {
        let deadline = Instant::now() + dur;
        let mut guard = self.stopped.lock().unwrap_or_else(|p| p.into_inner());
        while !*guard {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (g, _) = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            guard = g;
        }
        true
    }

    /// Block with 0% CPU until `signal()` is called.
    fn wait_until_stopped(&self) {
        let mut guard = self.stopped.lock().unwrap_or_else(|p| p.into_inner());
        while !*guard {
            guard = self.cv.wait(guard).unwrap_or_else(|p| p.into_inner());
        }
    }
}

struct StopPipe {
    tx: Mutex<Option<PipeWriter>>,
}

impl StopPipe {
    fn create() -> io::Result<(PipeReader, Self)> {
        let (rx, tx) = io::pipe()?;
        Ok((
            rx,
            Self {
                tx: Mutex::new(Some(tx)),
            },
        ))
    }

    fn wake(&self) {
        let mut guard = self.tx.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut tx) = guard.take() {
            let _ = tx.write_all(&[1u8]);
            drop(tx);
        }
    }
}

#[derive(Clone, Debug)]
struct CaptureStatusState {
    backend: String,
    fallback_reason: Option<String>,
}

pub struct EngineBackend {
    shared: Arc<Mutex<Analyzer>>,
    scan_busy: Arc<AtomicBool>,
    scan_stop: Arc<AtomicBool>,
    scan_thread: Mutex<Option<JoinHandle<()>>>,
    capture_stop: Arc<AtomicBool>,
    stop_gate: Arc<StopGate>,
    stop_pipe: Option<Arc<StopPipe>>,
    capture_status: Arc<Mutex<CaptureStatusState>>,
    capture_thread: Mutex<Option<JoinHandle<()>>>,
    probe_thread: Mutex<Option<JoinHandle<()>>>,
    child: Arc<Mutex<Option<Child>>>,
    extra_cidrs: Arc<Vec<String>>,
    replay_mode: bool,
    ml_ok: bool,
    manual_requested: Arc<AtomicBool>,
    auto_scan_interval_secs: Arc<AtomicU64>,
    started_at: Instant,
    next_scan_offset_ms: Arc<AtomicU64>,
}

fn iface_is_virtual(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "docker",
        "veth",
        "br-",
        "virbr",
        "lxc",
        "lxd",
        "cni",
        "flannel",
        "podman",
        "tailscale",
        "zt",
        "wg",
        "tun",
        "tap",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

fn ipv4_in_subnet(ip: Ipv4Addr, netmask: Ipv4Addr, target: Ipv4Addr) -> bool {
    let mask = u32::from(netmask);
    (u32::from(ip) & mask) == (u32::from(target) & mask)
}

/// Pick the interface carrying the default route when possible. Container and
/// VPN bridges can be up with an IPv4 address but see no LAN traffic, so they
/// must never shadow the real uplink.
fn pick_interface() -> Option<String> {
    let interfaces = scanner::list_interfaces();
    let gateway = scanner::default_gateway();
    if let Some(gw) = gateway {
        for iface in &interfaces {
            if !iface.is_up || iface.is_loopback {
                continue;
            }
            for (idx, ip) in iface.ipv4.iter().enumerate() {
                let mask = iface
                    .netmask
                    .get(idx)
                    .copied()
                    .unwrap_or(Ipv4Addr::new(255, 255, 255, 255));
                if ipv4_in_subnet(*ip, mask, gw) {
                    return Some(iface.name.clone());
                }
            }
        }
    }
    let mut candidates: Vec<&scanner::InterfaceInfo> = interfaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback && !i.ipv4.is_empty())
        .collect();
    candidates.sort_by_key(|i| {
        (
            iface_is_virtual(&i.name),
            i.ipv4.iter().all(|ip| ip.is_link_local()),
            i.name.clone(),
        )
    });
    if let Some(iface) = candidates.first() {
        return Some(iface.name.clone());
    }
    interfaces
        .iter()
        .find(|i| i.is_up && !i.is_loopback && !iface_is_virtual(&i.name))
        .or_else(|| interfaces.iter().find(|i| i.is_up && !i.is_loopback))
        .map(|i| i.name.clone())
}

fn dumpcap_binary() -> String {
    if let Ok(p) = std::env::var("NP_DUMPCAP") {
        if !p.trim().is_empty() {
            return p;
        }
    }
    for candidate in ["/usr/bin/dumpcap", "/usr/sbin/dumpcap", "/bin/dumpcap"] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_owned();
        }
    }
    "dumpcap".to_owned()
}

impl EngineBackend {
    /// Start live capture. Returns an error when no usable interface exists;
    /// capture permission errors are surfaced through `Snapshot.capture.error`.
    pub fn live(
        iface: Option<String>,
        extra_cidrs: Vec<String>,
        seed: u32,
    ) -> Result<Self, String> {
        Self::live_with_interval(iface, extra_cidrs, seed, DEFAULT_AUTO_SCAN_INTERVAL_SECS)
    }

    pub fn live_with_interval(
        iface: Option<String>,
        extra_cidrs: Vec<String>,
        seed: u32,
        auto_scan_interval_secs: u64,
    ) -> Result<Self, String> {
        let interval = clamp_auto_scan_interval(auto_scan_interval_secs);
        let iface = match iface {
            Some(i) => {
                let known = scanner::list_interfaces().iter().any(|x| x.name == i);
                if !known {
                    return Err(format!("network interface '{i}' was not found"));
                }
                i
            }
            None => {
                pick_interface().ok_or_else(|| "no active network interface found".to_owned())?
            }
        };
        let ctx = NetworkContext::from_system(&extra_cidrs);
        let mut analyzer = Analyzer::new(ctx, false, seed);
        analyzer.set_capture_link("dumpcap", Some(&iface));
        analyzer.update_autonomous_status("dumpcap", None, interval, Some(interval));
        let shared = Arc::new(Mutex::new(analyzer));
        let capture_stop = Arc::new(AtomicBool::new(false));
        let stop_gate = Arc::new(StopGate::new());
        let (stop_rx, stop_pipe_inner) = StopPipe::create()
            .map_err(|e| format!("could not create stop pipe: {e}"))?;
        let stop_pipe = Arc::new(stop_pipe_inner);
        let capture_status = Arc::new(Mutex::new(CaptureStatusState {
            backend: "dumpcap".to_owned(),
            fallback_reason: None,
        }));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let extra = Arc::new(extra_cidrs);
        let auto_scan_atomic = Arc::new(AtomicU64::new(interval));
        let started_at = Instant::now();
        let next_scan_offset_ms = Arc::new(AtomicU64::new(interval.saturating_mul(1000)));

        let shared_c = shared.clone();
        let stop_c = capture_stop.clone();
        let gate_c = stop_gate.clone();
        let status_c = capture_status.clone();
        let child_c = child_slot.clone();
        let iface_c = iface.clone();
        let interval_c = auto_scan_atomic.clone();
        let capture_thread = std::thread::Builder::new()
            .name("np-live-capture".to_owned())
            .spawn(move || {
                capture_live_worker(
                    shared_c, iface_c, stop_c, gate_c, stop_rx, status_c, child_c, interval_c,
                );
            })
            .map_err(|e| format!("could not start capture thread: {e}"))?;

        let shared_p = shared.clone();
        let gate_p = stop_gate.clone();
        let probe_thread = std::thread::Builder::new()
            .name("np-probe".to_owned())
            .spawn(move || {
                probe_health_worker(shared_p, gate_p);
            })
            .ok();

        let ml_ok = {
            let a = shared.lock().unwrap_or_else(|p| p.into_inner());
            !a.ml_is_null()
        };

        Ok(Self {
            shared,
            scan_busy: Arc::new(AtomicBool::new(false)),
            scan_stop: Arc::new(AtomicBool::new(false)),
            scan_thread: Mutex::new(None),
            capture_stop,
            stop_gate,
            stop_pipe: Some(stop_pipe),
            capture_status,
            capture_thread: Mutex::new(Some(capture_thread)),
            probe_thread: Mutex::new(probe_thread),
            child: child_slot,
            extra_cidrs: extra,
            replay_mode: false,
            ml_ok,
            manual_requested: Arc::new(AtomicBool::new(false)),
            auto_scan_interval_secs: auto_scan_atomic,
            started_at,
            next_scan_offset_ms,
        })
    }

    pub fn set_auto_scan_interval_secs(&self, secs: u64) {
        let clamped = clamp_auto_scan_interval(secs);
        self.auto_scan_interval_secs.store(clamped, Ordering::Relaxed);
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        let max_next = now_ms.saturating_add(clamped.saturating_mul(1000));
        let cur = self.next_scan_offset_ms.load(Ordering::Relaxed);
        if cur == NO_NEXT_SCAN || cur > max_next {
            self.next_scan_offset_ms.store(max_next, Ordering::Relaxed);
        }
    }

    /// Replay a pcap file through the full analysis pipeline.
    pub fn replay(path: PathBuf, extra_cidrs: Vec<String>, seed: u32) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!("capture file not found: {}", path.display()));
        }
        let ctx = NetworkContext::from_system(&extra_cidrs);
        let mut analyzer = Analyzer::new(ctx, true, seed);
        let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        analyzer.setup_capture("replay", "pcap", file_name, true);
        let shared = Arc::new(Mutex::new(analyzer));
        let capture_stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let extra = Arc::new(extra_cidrs);

        let shared_c = shared.clone();
        let stop_c = capture_stop.clone();
        let capture_thread = std::thread::Builder::new()
            .name("np-replay".to_owned())
            .spawn(move || {
                let result = ffi::capture_file(&path, |pkt| {
                    if stop_c.load(Ordering::Relaxed) {
                        return true;
                    }
                    let mut a = shared_c.lock().unwrap_or_else(|p| p.into_inner());
                    a.on_packet(&pkt);
                    false
                });
                let mut a = shared_c.lock().unwrap_or_else(|p| p.into_inner());
                if let Err(code) = result {
                    let msg = ffi::capture_error_text(code).to_owned();
                    a.set_capture_error(&msg);
                } else {
                    a.mark_capture_stopped();
                }
            })
            .map_err(|e| format!("could not start replay thread: {e}"))?;

        let ml_ok = {
            let a = shared.lock().unwrap_or_else(|p| p.into_inner());
            !a.ml_is_null()
        };

        Ok(Self {
            shared,
            scan_busy: Arc::new(AtomicBool::new(false)),
            scan_stop: Arc::new(AtomicBool::new(false)),
            scan_thread: Mutex::new(None),
            capture_stop,
            stop_gate: Arc::new(StopGate::new()),
            stop_pipe: None,
            capture_status: Arc::new(Mutex::new(CaptureStatusState {
                backend: "replay".to_owned(),
                fallback_reason: None,
            })),
            capture_thread: Mutex::new(Some(capture_thread)),
            probe_thread: Mutex::new(None),
            child: child_slot,
            extra_cidrs: extra,
            replay_mode: true,
            ml_ok,
            manual_requested: Arc::new(AtomicBool::new(false)),
            auto_scan_interval_secs: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
            next_scan_offset_ms: Arc::new(AtomicU64::new(NO_NEXT_SCAN)),
        })
    }

    /// Wait until replay/capture processing has ended (for headless JSON runs).
    pub fn wait_for_capture(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        loop {
            let running = self
                .shared
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .capture_running();
            if !running {
                let mut guard = self
                    .capture_thread
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(handle) = guard.take() {
                    let _ = handle.join();
                }
                return true;
            }
            if start.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn capture_error(&self) -> Option<String> {
        let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        guard.capture_error().map(|s| s.to_owned())
    }

    pub fn is_scan_running(&self) -> bool {
        self.scan_busy.load(Ordering::SeqCst)
    }
}

impl Backend for EngineBackend {
    fn scan_busy_signal(&self) -> bool {
        self.is_scan_running()
    }

    fn ml_healthy(&self) -> bool {
        // Health cached at construction: the engine degrades to a null no-op
        // engine at init and never recovers, so no lock at startup time.
        self.ml_ok
    }

    fn auto_rescan_secs(&self) -> Option<u64> {
        if self.replay_mode {
            None
        } else {
            Some(self.auto_scan_interval_secs.load(Ordering::Relaxed))
        }
    }

    fn snapshot(&self) -> Snapshot {
        let status = self.capture_status.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let interval = self.auto_scan_interval_secs.load(Ordering::Relaxed);
        let next_in = if self.replay_mode {
            None
        } else if self.is_scan_running() {
            Some(0)
        } else {
            let target_ms = self.next_scan_offset_ms.load(Ordering::Relaxed);
            if target_ms == NO_NEXT_SCAN {
                Some(interval)
            } else {
                let now_ms = self.started_at.elapsed().as_millis() as u64;
                Some(target_ms.saturating_sub(now_ms) / 1000)
            }
        };
        let mut analyzer = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        analyzer.on_tick();
        if !self.replay_mode {
            analyzer.update_autonomous_status(&status.backend, status.fallback_reason, interval, next_in);
        }
        analyzer.snapshot()
    }

    fn request_scan_cancel(&self) {
        self.scan_stop.store(true, Ordering::SeqCst);
    }

    fn request_scan(&self) {
        self.start_scan_inner(true);
    }

    fn cancel_scan(&self) {
        self.request_scan_cancel();
        self.manual_requested.store(true, Ordering::SeqCst);
    }

    fn manual_scan_requested(&self) -> bool {
        self.manual_requested.load(Ordering::SeqCst)
    }

    fn clear_manual_scan(&self) {
        self.manual_requested.store(false, Ordering::SeqCst);
        let interval = self.auto_scan_interval_secs.load(Ordering::Relaxed);
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        self.next_scan_offset_ms.store(now_ms.saturating_add(interval.saturating_mul(1000)), Ordering::Relaxed);
    }

    fn auto_start_scan(&self) {
        self.start_scan_inner(false);
    }

    fn start_scan_inner(&self, manual: bool) {
        if manual {
            self.manual_requested.store(true, Ordering::SeqCst);
        }
        if self.scan_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let interval = self.auto_scan_interval_secs.load(Ordering::Relaxed);
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        self.next_scan_offset_ms.store(now_ms.saturating_add(interval.saturating_mul(1000)), Ordering::Relaxed);
        self.scan_stop.store(false, Ordering::SeqCst);
        {
            let mut analyzer = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            let hint = scan_hint(&analyzer.context().subnets, &self.extra_cidrs);
            analyzer.set_scan_running(&hint);
        }
        let shared = self.shared.clone();
        let busy = self.scan_busy.clone();
        let extra = self.extra_cidrs.clone();
        let stop = self.scan_stop.clone();
        let spawned = std::thread::Builder::new()
            .name("np-scan".to_owned())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let opts = ScanOptions {
                        extra_cidrs: (*extra).clone(),
                        stop: Some(stop),
                        ..ScanOptions::default()
                    };
                    scanner::scan(&opts)
                }));
                {
                    let mut analyzer = shared.lock().unwrap_or_else(|p| p.into_inner());
                    match result {
                        Ok(report) => analyzer.apply_scan_report(&report),
                        Err(_) => analyzer.set_scan_error("scan worker crashed"),
                    }
                }
                busy.store(false, Ordering::SeqCst);
            });
        let mut guard = self.scan_thread.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(handle) = guard.take() {
            let _ = handle.join();
        }
        match spawned {
            Ok(handle) => *guard = Some(handle),
            Err(e) => {
                self.scan_busy.store(false, Ordering::SeqCst);
                let mut analyzer = self.shared.lock().unwrap_or_else(|p| p.into_inner());
                analyzer.set_scan_error(&format!("could not start scan worker: {e}"));
            }
        }
    }
}

impl Drop for EngineBackend {
    fn drop(&mut self) {
        self.capture_stop.store(true, Ordering::SeqCst);
        self.scan_stop.store(true, Ordering::SeqCst);
        self.stop_gate.signal();
        if let Some(ref pipe) = self.stop_pipe {
            pipe.wake();
        }
        {
            let mut child = self.child.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        {
            let mut guard = self
                .capture_thread
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        {
            let mut guard = self
                .probe_thread
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        {
            let mut guard = self.scan_thread.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

fn scan_hint(subnets: &[(Ipv4Addr, u8)], extra_cidrs: &[String]) -> String {
    if !subnets.is_empty() {
        subnets
            .iter()
            .map(|(net, prefix)| format!("{net}/{prefix}"))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        extra_cidrs.first().cloned().unwrap_or_default()
    }
}

fn next_backoff(current: Duration) -> Duration {
    (current * 2).min(Duration::from_secs(8))
}

fn set_status(
    status_slot: &Arc<Mutex<CaptureStatusState>>,
    shared: &Arc<Mutex<Analyzer>>,
    interval: &Arc<AtomicU64>,
    backend: &str,
    reason: Option<String>,
) {
    {
        let mut st = status_slot.lock().unwrap_or_else(|p| p.into_inner());
        st.backend = backend.to_owned();
        st.fallback_reason = reason.clone();
    }
    let iv = interval.load(Ordering::Relaxed);
    let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
    a.update_autonomous_status(backend, reason, iv, Some(iv));
}

#[allow(clippy::too_many_arguments)]
fn capture_live_worker(
    shared: Arc<Mutex<Analyzer>>,
    iface: String,
    stop: Arc<AtomicBool>,
    stop_gate: Arc<StopGate>,
    stop_rx: PipeReader,
    status_slot: Arc<Mutex<CaptureStatusState>>,
    child_slot: Arc<Mutex<Option<Child>>>,
    interval: Arc<AtomicU64>,
) {
    let bin = dumpcap_binary();
    let mut backoff = Duration::from_secs(1);
    let mut dumpcap_ever_worked = false;
    let mut dumpcap_fail_streak: u32 = 0;

    while !stop.load(Ordering::Relaxed) && !stop_gate.is_stopped() {
        let mut cmd = Command::new(&bin);
        cmd.args(["-i", &iface, "-P", "-q", "-w", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let dumpcap_ok = match cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut stdout) = child.stdout.take() {
                    let aborted = {
                        let mut slot = child_slot.lock().unwrap_or_else(|p| p.into_inner());
                        if stop.load(Ordering::Relaxed) {
                            let _ = child.kill();
                            let _ = child.wait();
                            true
                        } else {
                            *slot = Some(child);
                            false
                        }
                    };
                    if aborted {
                        break;
                    }
                    set_status(&status_slot, &shared, &interval, "dumpcap", None);
                    {
                        let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                        a.set_capture_link("dumpcap", Some(&iface));
                    }
                    let fd = stdout.as_raw_fd();
                    let mut delivered_any = false;
                    let result = ffi::capture_stream_fd(fd, |pkt| {
                        if stop.load(Ordering::Relaxed) {
                            return true;
                        }
                        delivered_any = true;
                        let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                        a.on_packet(&pkt);
                        false
                    });
                    {
                        let mut slot = child_slot.lock().unwrap_or_else(|p| p.into_inner());
                        if let Some(mut c) = slot.take() {
                            let _ = c.kill();
                            let _ = c.wait();
                        }
                    }
                    let mut drain = [0u8; 64];
                    while stdout.read(&mut drain).map(|n| n > 0).unwrap_or(false) {}
                    drop(stdout);
                    if delivered_any {
                        dumpcap_ever_worked = true;
                        dumpcap_fail_streak = 0;
                        backoff = Duration::from_secs(1);
                    } else if dumpcap_ever_worked {
                        dumpcap_fail_streak = dumpcap_fail_streak.saturating_add(1);
                        if dumpcap_fail_streak >= 3 {
                            dumpcap_ever_worked = false;
                            dumpcap_fail_streak = 0;
                        }
                    }
                    matches!(result, Ok(n) if n > 0)
                } else {
                    let _ = child.kill();
                    let _ = child.wait();
                    false
                }
            }
            Err(_) => false,
        };

        if stop.load(Ordering::Relaxed) || stop_gate.is_stopped() {
            break;
        }
        if dumpcap_ok || dumpcap_ever_worked {
            {
                let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                a.set_capture_error("capture stream ended — reconnecting…");
            }
            if stop_gate.wait_timeout(backoff) {
                break;
            }
            backoff = next_backoff(backoff);
            continue;
        }

        // dumpcap unavailable or exited with 0 packets: try stoppable AF_PACKET fallback.
        set_status(
            &status_slot,
            &shared,
            &interval,
            "af_packet",
            Some(AF_PACKET_FALLBACK_REASON.to_owned()),
        );
        {
            let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
            a.set_capture_link("af_packet", Some(&iface));
        }
        let af_res = ffi::capture_live_afpacket_stoppable(&iface, stop_rx.as_raw_fd(), |pkt| {
            if stop.load(Ordering::Relaxed) {
                return true;
            }
            let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
            a.on_packet(&pkt);
            false
        });
        if stop.load(Ordering::Relaxed) || stop_gate.is_stopped() {
            break;
        }
        match af_res {
            Ok(_) => {
                if stop_gate.wait_timeout(backoff) {
                    break;
                }
                backoff = next_backoff(backoff);
            }
            Err(NP_ERR_PERM) => {
                // Honest degraded live mode: keep LAN scans, sysfs interface metrics,
                // and local gateway/DNS probes running with 0% capture busy-wait.
                set_status(
                    &status_slot,
                    &shared,
                    &interval,
                    "probe-only",
                    Some(PROBE_ONLY_FALLBACK_REASON.to_owned()),
                );
                {
                    let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                    a.setup_capture("live", "probe-only", Some(iface.clone()), true);
                }
                stop_gate.wait_until_stopped();
                break;
            }
            Err(code) => {
                let base = ffi::capture_error_text(code);
                {
                    let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                    a.set_capture_error(&format!("AF_PACKET fallback failed: {base}"));
                }
                if stop_gate.wait_timeout(backoff) {
                    break;
                }
                backoff = next_backoff(backoff);
            }
        }
    }
    drop(stop_rx);
    if stop.load(Ordering::Relaxed) {
        let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
        a.mark_capture_stopped();
    }
}

fn probe_health_worker(shared: Arc<Mutex<Analyzer>>, stop_gate: Arc<StopGate>) {
    if stop_gate.wait_timeout(PROBE_INITIAL_DELAY) {
        return;
    }
    loop {
        let gw = scanner::default_gateway();
        let resolvers = scanner::system_dns_resolvers();
        if gw.is_some() || !resolvers.is_empty() {
            let (gw_rtt, res_rtts) = scanner::probe_local_health(gw, &resolvers, PROBE_TIMEOUT);
            if !stop_gate.is_stopped() {
                let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                a.record_probe_round(gw, gw_rtt, &res_rtts);
            }
        }
        if stop_gate.wait_timeout(PROBE_INTERVAL) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_hint_formats_subnets() {
        let subnets = vec![
            (Ipv4Addr::new(192, 168, 1, 0), 24),
            (Ipv4Addr::new(10, 0, 0, 0), 8),
        ];
        assert_eq!(
            scan_hint(&subnets, &["172.16.0.0/12".to_owned()]),
            "192.168.1.0/24, 10.0.0.0/8"
        );
    }

    #[test]
    fn scan_hint_falls_back_to_extra_cidrs() {
        assert_eq!(
            scan_hint(&[], &["172.16.0.0/12".to_owned()]),
            "172.16.0.0/12"
        );
        assert_eq!(scan_hint(&[], &[]), "");
    }

    #[test]
    fn backoff_doubles_capped_at_eight_seconds() {
        let mut b = Duration::from_secs(1);
        let mut seen = vec![b];
        for _ in 0..4 {
            b = next_backoff(b);
            seen.push(b);
        }
        assert_eq!(
            seen,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(8),
            ]
        );
    }

    #[test]
    fn auto_scan_interval_clamps_to_safe_bounds() {
        assert_eq!(clamp_auto_scan_interval(0), MIN_AUTO_SCAN_INTERVAL_SECS);
        assert_eq!(clamp_auto_scan_interval(29), MIN_AUTO_SCAN_INTERVAL_SECS);
        assert_eq!(clamp_auto_scan_interval(30), 30);
        assert_eq!(clamp_auto_scan_interval(300), 300);
        assert_eq!(clamp_auto_scan_interval(3600), 3600);
        assert_eq!(clamp_auto_scan_interval(9999), MAX_AUTO_SCAN_INTERVAL_SECS);
    }

    #[test]
    fn stop_gate_and_pipe_wake_promptly() {
        let gate = Arc::new(StopGate::new());
        let gate_c = gate.clone();
        let t0 = Instant::now();
        let handle = std::thread::spawn(move || gate_c.wait_timeout(Duration::from_secs(10)));
        std::thread::sleep(Duration::from_millis(15));
        gate.signal();
        let stopped = handle.join().expect("join");
        assert!(stopped);
        assert!(t0.elapsed() < Duration::from_millis(300));

        let (mut rx, pipe) = StopPipe::create().expect("pipe");
        pipe.wake();
        let mut b = [0u8; 1];
        assert_eq!(rx.read(&mut b).expect("read"), 1);
        assert_eq!(b[0], 1);
    }

    #[test]
    fn fallback_status_transitions_propagate_to_snapshot() {
        let shared = Arc::new(Mutex::new(Analyzer::new(
            NetworkContext::default(),
            false,
            1,
        )));
        let slot = Arc::new(Mutex::new(CaptureStatusState {
            backend: "initializing".to_owned(),
            fallback_reason: None,
        }));
        let interval = Arc::new(AtomicU64::new(DEFAULT_AUTO_SCAN_INTERVAL_SECS));

        set_status(&slot, &shared, &interval, "dumpcap", None);
        let s1 = shared.lock().unwrap().snapshot();
        assert_eq!(s1.autonomous.capture_backend, "dumpcap");
        assert!(s1.autonomous.capture_fallback_reason.is_none());

        set_status(
            &slot,
            &shared,
            &interval,
            "af_packet",
            Some(AF_PACKET_FALLBACK_REASON.to_owned()),
        );
        let s2 = shared.lock().unwrap().snapshot();
        assert_eq!(s2.autonomous.capture_backend, "af_packet");
        assert_eq!(
            s2.autonomous.capture_fallback_reason.as_deref(),
            Some(AF_PACKET_FALLBACK_REASON)
        );

        set_status(
            &slot,
            &shared,
            &interval,
            "probe-only",
            Some(PROBE_ONLY_FALLBACK_REASON.to_owned()),
        );
        let s3 = shared.lock().unwrap().snapshot();
        assert_eq!(s3.autonomous.capture_backend, "probe-only");
        assert_eq!(
            s3.autonomous.capture_fallback_reason.as_deref(),
            Some(PROBE_ONLY_FALLBACK_REASON)
        );
    }
}
