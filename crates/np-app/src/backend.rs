//! Real analysis backend: live capture via dumpcap / AF_PACKET, pcap replay and
//! the active LAN scan worker, all feeding one shared `Analyzer`.

use crate::gui::Backend;
use np_core::analyzer::{Analyzer, NetworkContext};
use np_core::ffi;
use np_core::model::Snapshot;
use np_core::scanner::{self, ScanOptions};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct EngineBackend {
    shared: Arc<Mutex<Analyzer>>,
    scan_busy: Arc<AtomicBool>,
    scan_thread: Mutex<Option<JoinHandle<()>>>,
    capture_stop: Arc<AtomicBool>,
    capture_thread: Mutex<Option<JoinHandle<()>>>,
    child: Arc<Mutex<Option<Child>>>,
    extra_cidrs: Arc<Vec<String>>,
}

fn pick_interface() -> Option<String> {
    let interfaces = scanner::list_interfaces();
    if let Some(iface) = interfaces
        .iter()
        .find(|i| i.is_up && !i.is_loopback && !i.ipv4.is_empty())
    {
        return Some(iface.name.clone());
    }
    interfaces
        .iter()
        .find(|i| i.is_up && !i.is_loopback)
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
            None => pick_interface().ok_or_else(|| "no active network interface found".to_owned())?,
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

        Ok(Self {
            shared,
            scan_busy: Arc::new(AtomicBool::new(false)),
            scan_thread: Mutex::new(None),
            capture_stop,
            capture_thread: Mutex::new(Some(capture_thread)),
            child: child_slot,
            extra_cidrs: extra,
        })
    }

    /// Replay a pcap file through the full analysis pipeline.
    pub fn replay(path: PathBuf, extra_cidrs: Vec<String>, seed: u32) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!("capture file not found: {}", path.display()));
        }
        let ctx = NetworkContext::from_system(&extra_cidrs);
        let mut analyzer = Analyzer::new(ctx, true, seed);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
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
                    if let Ok(mut a) = shared_c.lock() {
                        a.on_packet(&pkt);
                    }
                    false
                });
                if let Ok(mut a) = shared_c.lock() {
                    if let Err(code) = result {
                        let msg = ffi::capture_error_text(code).to_owned();
                        a.set_capture_error(&msg);
                    } else {
                        a.mark_capture_stopped();
                    }
                }
            })
            .map_err(|e| format!("could not start replay thread: {e}"))?;

        Ok(Self {
            shared,
            scan_busy: Arc::new(AtomicBool::new(false)),
            scan_thread: Mutex::new(None),
            capture_stop,
            capture_thread: Mutex::new(Some(capture_thread)),
            child: child_slot,
            extra_cidrs: extra,
        })
    }

    /// Wait until replay/capture processing has ended (for headless JSON runs).
    pub fn wait_for_capture(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        loop {
            let running = self
                .shared
                .lock()
                .map(|a| a.capture_running())
                .unwrap_or(false);
            if !running {
                if let Ok(mut guard) = self.capture_thread.lock() {
                    if let Some(handle) = guard.take() {
                        let _ = handle.join();
                    }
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
        self.shared
            .lock()
            .ok()
            .and_then(|a| a.capture_error().map(|s| s.to_owned()))
    }

    pub fn is_scan_running(&self) -> bool {
        self.scan_busy.load(Ordering::SeqCst)
    }
}

impl Backend for EngineBackend {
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

    fn request_scan(&self) {
        if self.scan_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared = self.shared.clone();
        let busy = self.scan_busy.clone();
        let extra = self.extra_cidrs.clone();
        let spawned = std::thread::Builder::new()
            .name("np-scan".to_owned())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let opts = ScanOptions {
                        extra_cidrs: (*extra).clone(),
                        ..ScanOptions::default()
                    };
                    scanner::scan(&opts)
                }));
                if let Ok(mut analyzer) = shared.lock() {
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
                if let Ok(mut analyzer) = self.shared.lock() {
                    analyzer.set_scan_error(&format!("could not start scan worker: {e}"));
                }
            }
        }
    }
}

impl Drop for EngineBackend {
    fn drop(&mut self) {
        self.capture_stop.store(true, Ordering::SeqCst);
        if let Ok(mut child) = self.child.lock() {
            if let Some(c) = child.as_mut() {
                let _ = c.kill();
            }
        }
        if let Ok(mut guard) = self.capture_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self.scan_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

fn capture_live_worker(
    shared: Arc<Mutex<Analyzer>>,
    iface: String,
    stop: Arc<AtomicBool>,
    child_slot: Arc<Mutex<Option<Child>>>,
) {
    let bin = dumpcap_binary();
    let mut cmd = Command::new(&bin);
    cmd.args(["-i", &iface, "-P", "-q", "-w", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = format!(
                "live capture unavailable: could not start dumpcap ({e}). Install dumpcap or run with --demo."
            );
            if let Ok(mut a) = shared.lock() {
                a.set_capture_error(&msg);
            }
            return;
        }
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        if let Ok(mut a) = shared.lock() {
            a.set_capture_error("live capture unavailable: dumpcap produced no pipe");
        }
        return;
    };
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Ok(mut a) = shared.lock() {
        a.set_capture_link("dumpcap", Some(&iface));
    }
    use std::os::fd::AsRawFd;
    let fd = stdout.as_raw_fd();
    let result = ffi::capture_stream_fd(fd, |pkt| {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        if let Ok(mut a) = shared.lock() {
            a.on_packet(&pkt);
        }
        false
    });
    let mut child_opt = child_slot.lock().ok().and_then(|mut g| g.take());
    if let Some(c) = child_opt.as_mut() {
        let _ = c.kill();
        let _ = c.wait();
    }
    // Keep stdout alive until the stream loop finished.
    let mut drain = [0u8; 64];
    while stdout.read(&mut drain).map(|n| n > 0).unwrap_or(false) {}
    if let Ok(mut a) = shared.lock() {
        if stop.load(Ordering::Relaxed) {
            a.mark_capture_stopped();
        } else if let Err(code) = result {
            let base = ffi::capture_error_text(code);
            a.set_capture_error(base);
        } else {
            a.set_capture_error("capture stream ended unexpectedly");
        }
    }
}
