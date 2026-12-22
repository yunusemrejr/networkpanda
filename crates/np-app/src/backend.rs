//! Real analysis backend: live capture via dumpcap / AF_PACKET, pcap replay and
//! the active LAN scan worker, all feeding one shared `Analyzer`.

use crate::gui::Backend;
use np_core::analyzer::{Analyzer, NetworkContext};
use np_core::ffi;
use np_core::model::Snapshot;
use np_core::scanner::{self, ScanOptions};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct EngineBackend {
    shared: Arc<Mutex<Analyzer>>,
    scan_busy: Arc<AtomicBool>,
    scan_stop: Arc<AtomicBool>,
    scan_thread: Mutex<Option<JoinHandle<()>>>,
    capture_stop: Arc<AtomicBool>,
    capture_thread: Mutex<Option<JoinHandle<()>>>,
    child: Arc<Mutex<Option<Child>>>,
    extra_cidrs: Arc<Vec<String>>,
    replay_mode: bool,
    ml_ok: bool,
    manual_requested: Arc<AtomicBool>,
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
        let shared = Arc::new(Mutex::new(analyzer));
        let capture_stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let extra = Arc::new(extra_cidrs);

        let shared_c = shared.clone();
        let stop_c = capture_stop.clone();
        let child_c = child_slot.clone();
        let iface_c = iface.clone();
        let capture_thread = std::thread::Builder::new()
            .name("np-live-capture".to_owned())
            .spawn(move || {
                capture_live_worker(shared_c, iface_c, stop_c, child_c);
            })
            .map_err(|e| format!("could not start capture thread: {e}"))?;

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
            capture_thread: Mutex::new(Some(capture_thread)),
            child: child_slot,
            extra_cidrs: extra,
            replay_mode: false,
            ml_ok,
            manual_requested: Arc::new(AtomicBool::new(false)),
        })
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
            capture_thread: Mutex::new(Some(capture_thread)),
            child: child_slot,
            extra_cidrs: extra,
            replay_mode: true,
            ml_ok,
            manual_requested: Arc::new(AtomicBool::new(false)),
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
            Some(300)
        }
    }

    fn snapshot(&self) -> Snapshot {
        match self.shared.lock() {
            Ok(mut analyzer) => {
                analyzer.on_tick();
                analyzer.snapshot()
            }
            Err(poisoned) => {
                // A panic inside a worker must not take the UI down.
                let mut analyzer = poisoned.into_inner();
                analyzer.on_tick();
                analyzer.snapshot()
            }
        }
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

fn sleep_with_stop(stop: &AtomicBool, dur: Duration) -> bool {
    let deadline = Instant::now() + dur;
    loop {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}

fn capture_live_worker(
    shared: Arc<Mutex<Analyzer>>,
    iface: String,
    stop: Arc<AtomicBool>,
    child_slot: Arc<Mutex<Option<Child>>>,
) {
    let bin = dumpcap_binary();
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        let mut cmd = Command::new(&bin);
        cmd.args(["-i", &iface, "-P", "-q", "-w", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = match cmd.spawn() {
            Ok(c) => {
                backoff = Duration::from_secs(1);
                c
            }
            Err(e) => {
                let msg = format!(
                    "live capture unavailable: could not start dumpcap ({e}). Install dumpcap or run with --demo."
                );
                {
                    let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                    a.set_capture_error(&msg);
                }
                if sleep_with_stop(&stop, backoff) {
                    break;
                }
                backoff = next_backoff(backoff);
                continue;
            }
        };
        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            {
                let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
                a.set_capture_error("live capture unavailable: dumpcap produced no pipe");
            }
            if sleep_with_stop(&stop, backoff) {
                break;
            }
            backoff = next_backoff(backoff);
            continue;
        };
        {
            let mut slot = child_slot.lock().unwrap_or_else(|p| p.into_inner());
            *slot = Some(child);
        }
        {
            let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
            a.set_capture_link("dumpcap", Some(&iface));
        }
        use std::os::fd::AsRawFd;
        let fd = stdout.as_raw_fd();
        let result = ffi::capture_stream_fd(fd, |pkt| {
            if stop.load(Ordering::Relaxed) {
                return true;
            }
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
        // Keep stdout alive until the stream loop finished, then drain and drop.
        let mut drain = [0u8; 64];
        while stdout.read(&mut drain).map(|n| n > 0).unwrap_or(false) {}
        drop(stdout);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        {
            let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(code) = result {
                let base = ffi::capture_error_text(code);
                a.set_capture_error(&format!("{base} — reconnecting…"));
            } else {
                a.set_capture_error("capture stream ended — reconnecting…");
            }
        }
        if sleep_with_stop(&stop, backoff) {
            break;
        }
        backoff = next_backoff(backoff);
    }
    if stop.load(Ordering::Relaxed) {
        let mut a = shared.lock().unwrap_or_else(|p| p.into_inner());
        a.mark_capture_stopped();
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
}
