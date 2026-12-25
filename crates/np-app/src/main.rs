//! networkpanda command line entry point.

use np_app::backend::{clamp_auto_scan_interval, EngineBackend, DEFAULT_AUTO_SCAN_INTERVAL_SECS};
use np_app::export_csv;
use np_app::gui::{self, Backend, GuiOptions, View};
use np_app::preview::PreviewBackend;
use np_app::profile::Profile;
use np_app::report;
use np_core::ffi;
use np_core::scanner::{self, ScanOptions};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "\
networkpanda — local network intelligence console

USAGE:
    ./run.sh [OPTIONS]
    networkpanda [OPTIONS]

MODES:
    (default)             Live capture on the active interface
    --demo                Simulated network for exploring without capture
    --replay <FILE.pcap>  Analyze a saved capture file

OPTIONS:
    --iface <NAME>        Capture interface (default: auto)
    --cidr <CIDR>         Extra subnet for discovery/analysis (repeatable)
    --view <NAME|0-7>     Start view: overview, devices, traffic, threats, network, timeline, patterns, dashboards
    --scan-interval <S>   Autonomous LAN rescan interval in seconds (30-3600, default 300)
    --theme <NAME>        Theme preset: obsidian, alabaster (light), high-contrast
    --device <IP>         Select this device at startup
    --query <TEXT>        Pre-fill the device/traffic search
    --screenshot <PNG>    Save one frame to PNG and exit
    --delay-ms <MS>       Screenshot settle delay (default 1200)
    --seconds <N>         Live capture duration for --json/--csv/--report headless runs
    --json                Print JSON report (with --demo, --replay, --scan-only or --seconds)
    --csv <FILE>          Write the flow table as CSV and exit (with --demo, --replay or --seconds)
    --report <FILE.html>  Write an offline HTML incident report with SVG charts and exit
    --scan-only           Run one LAN scan, print the result and exit
    --seed <N>            Deterministic engine seed
    -h, --help            Show this help
    -V, --version         Show version

KEYS:
    1-8 views   S rescan LAN   / search   Ctrl K omni-search   D dashboards
    Space pause live view   T cycle theme   Ctrl +/-/0 zoom   ? help
    Esc clear flow/filter/selection
";

struct Cli {
    demo: bool,
    replay: Option<PathBuf>,
    iface: Option<String>,
    view: Option<usize>,
    theme: Option<String>,
    device: Option<Ipv4Addr>,
    query: Option<String>,
    screenshot: Option<PathBuf>,
    delay_ms: u64,
    seconds: Option<f64>,
    json: bool,
    scan_only: bool,
    csv_out: Option<PathBuf>,
    report_out: Option<PathBuf>,
    cidrs: Vec<String>,
    scan_interval: u64,
    seed: u32,
    help: bool,
    version: bool,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            demo: false,
            replay: None,
            iface: None,
            view: None,
            theme: None,
            device: None,
            query: None,
            screenshot: None,
            delay_ms: 1200,
            seconds: None,
            json: false,
            scan_only: false,
            csv_out: None,
            report_out: None,
            cidrs: Vec::new(),
            scan_interval: DEFAULT_AUTO_SCAN_INTERVAL_SECS,
            seed: 20_240_607,
            help: false,
            version: false,
        }
    }
}

fn parse_args() -> Result<Cli, String> {
    let mut cli = Cli::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{name} needs a value"))
    }
    while i < args.len() {
        let raw = args[i].clone();
        let (name, inline) = match raw.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
            _ => (raw.clone(), None),
        };
        macro_rules! value {
            () => {
                match &inline {
                    Some(v) => v.clone(),
                    None => take_value(&args, &mut i, &name)?,
                }
            };
        }
        match name.as_str() {
            "-h" | "--help" => cli.help = true,
            "-V" | "--version" => cli.version = true,
            "--demo" => cli.demo = true,
            "--json" => cli.json = true,
            "--scan-only" => cli.scan_only = true,
            "--csv" => cli.csv_out = Some(PathBuf::from(value!())),
            "--report" => cli.report_out = Some(PathBuf::from(value!())),
            "--theme" => cli.theme = Some(value!()),
            "--replay" => cli.replay = Some(PathBuf::from(value!())),
            "--iface" => cli.iface = Some(value!()),
            "--cidr" => cli.cidrs.push(value!()),
            "--view" => {
                let v = value!();
                let lower = v.to_ascii_lowercase();
                if lower == "dashboards" || lower == "dashboard" || lower == "7" {
                    cli.view = Some(7);
                } else {
                    cli.view = Some(
                        View::from_name(&v)
                            .ok_or_else(|| format!("unknown view '{v}'"))?
                            .index(),
                    );
                }
            }
            "--scan-interval" => {
                let v = value!();
                let secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --scan-interval value '{v}'"))?;
                cli.scan_interval = clamp_auto_scan_interval(secs);
            }
            "--device" => {
                let v = value!();
                cli.device = Some(
                    v.parse::<Ipv4Addr>()
                        .map_err(|_| format!("invalid device IP '{v}'"))?,
                );
            }
            "--query" => cli.query = Some(value!()),
            "--screenshot" => cli.screenshot = Some(PathBuf::from(value!())),
            "--delay-ms" => {
                let v = value!();
                cli.delay_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --delay-ms value '{v}'"))?;
            }
            "--seconds" => {
                let v = value!();
                let secs = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --seconds value '{v}'"))?;
                if !secs.is_finite() {
                    return Err(format!("--seconds must be a finite number, got '{v}'"));
                }
                cli.seconds = Some(secs.clamp(0.2, 3600.0));
            }
            "--seed" => {
                let v = value!();
                cli.seed = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --seed '{v}'"))?;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    Ok(cli)
}

fn run_scan_only(cli: &Cli) -> i32 {
    let opts = ScanOptions {
        extra_cidrs: cli.cidrs.clone(),
        ..ScanOptions::default()
    };
    let report = scanner::scan(&opts);
    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("networkpanda: failed to encode scan report: {e}");
                return 1;
            }
        }
    } else {
        println!(
            "scan: {} hosts in {} ms on {}",
            report.hosts.len(),
            report.duration_ms,
            if report.subnets.is_empty() {
                "—".to_owned()
            } else {
                report
                    .subnets
                    .iter()
                    .map(|s| s.cidr.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        for h in &report.hosts {
            let name = h
                .hostname
                .clone()
                .or_else(|| h.vendor.clone())
                .unwrap_or_else(|| "unknown".to_owned());
            let ports = if h.open_ports.is_empty() {
                String::new()
            } else {
                format!(
                    " ports {}",
                    h.open_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            println!("  {:<15} {}{}", h.ip, name, ports);
        }
        for note in &report.notes {
            println!("  note: {note}");
        }
    }
    0
}

fn emit_headless_outputs(cli: &Cli, snap: &np_core::model::Snapshot) -> i32 {
    if let Some(p) = &cli.csv_out {
        if let Err(e) = export_csv::write_flows_csv(snap, p) {
            eprintln!("networkpanda: {e}");
            return 1;
        }
    }
    if let Some(p) = &cli.report_out {
        let profile = Profile::load();
        let html = report::report_html(snap, &profile);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Err(e) = std::fs::write(p, html) {
            eprintln!("networkpanda: could not write report: {e}");
            return 1;
        }
    }
    if !cli.json {
        return 0;
    }
    match serde_json::to_string_pretty(snap) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("networkpanda: failed to encode report: {e}");
            1
        }
    }
}

fn run_replay_json(cli: &Cli, path: PathBuf) -> i32 {
    let backend = match EngineBackend::replay(path, cli.cidrs.clone(), cli.seed) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("networkpanda: {e}");
            return 1;
        }
    };
    if !backend.wait_for_capture(Duration::from_secs(60)) {
        eprintln!("networkpanda: replay timed out");
        return 1;
    }
    let snap = backend.snapshot();
    if let Some(err) = &snap.capture.error {
        eprintln!("networkpanda: {err}");
        return 1;
    }
    emit_headless_outputs(cli, &snap)
}

fn run_demo_json(cli: &Cli) -> i32 {
    let backend = PreviewBackend::new();
    let snap = backend.snapshot();
    emit_headless_outputs(cli, &snap)
}

fn run_live_json(cli: &Cli, seconds: f64) -> i32 {
    let backend = match EngineBackend::live_with_interval(cli.iface.clone(), cli.cidrs.clone(), cli.seed, cli.scan_interval) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("networkpanda: {e}");
            return 1;
        }
    };
    std::thread::sleep(Duration::from_secs_f64(seconds));
    let snap = backend.snapshot();
    if let Some(err) = &snap.capture.error {
        eprintln!("networkpanda: {err}");
        return 1;
    }
    emit_headless_outputs(cli, &snap)
}

fn main() {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("networkpanda: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    if cli.help {
        print!("{USAGE}");
        return;
    }
    if cli.version {
        println!("networkpanda {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if cli.scan_only {
        std::process::exit(run_scan_only(&cli));
    }

    let headless_json = (cli.json || cli.csv_out.is_some() || cli.report_out.is_some())
        && (cli.replay.is_some() || cli.seconds.is_some() || cli.demo)
        && cli.screenshot.is_none();
    if headless_json {
        if let Some(path) = cli.replay.clone() {
            std::process::exit(run_replay_json(&cli, path));
        }
        if let Some(secs) = cli.seconds {
            std::process::exit(run_live_json(&cli, secs));
        }
        std::process::exit(run_demo_json(&cli));
    }
    if (cli.json || cli.csv_out.is_some() || cli.report_out.is_some())
        && cli.replay.is_none()
        && cli.seconds.is_none()
        && !cli.demo
    {
        eprintln!("networkpanda: --json/--csv/--report needs --replay FILE, --scan-only, --demo or --seconds N");
        std::process::exit(2);
    }

    let mut startup_notice: Option<String> = None;
    let backend: Box<dyn Backend> = if cli.demo {
        Box::new(PreviewBackend::new())
    } else if let Some(path) = cli.replay.clone() {
        match EngineBackend::replay(path, cli.cidrs.clone(), cli.seed) {
            Ok(b) => Box::new(b),
            Err(e) => {
                eprintln!("networkpanda: {e}");
                std::process::exit(1);
            }
        }
    } else {
        let effective_interval = if cli.scan_interval == np_app::backend::DEFAULT_AUTO_SCAN_INTERVAL_SECS {
            Profile::load().auto_scan_interval_secs()
        } else {
            cli.scan_interval
        };
        match EngineBackend::live_with_interval(cli.iface.clone(), cli.cidrs.clone(), cli.seed, effective_interval) {
            Ok(b) => {
                // Zero-touch autonomous LAN discovery on launch (keeps periodic rescan active).
                b.auto_start_scan();
                Box::new(b)
            }
            Err(e) => {
                eprintln!("networkpanda: {e} — falling back to demo mode");
                startup_notice = Some(format!(
                    "Live capture unavailable: {e}. Showing the simulated demo network."
                ));
                Box::new(PreviewBackend::new())
            }
        }
    };

    for notice in startup_self_check(backend.as_ref()) {
        startup_notice = Some(match startup_notice.take() {
            Some(prev) => format!("{prev} {notice}"),
            None => notice,
        });
    }

    let options = GuiOptions {
        start_view: cli.view,
        screenshot: cli.screenshot,
        screenshot_delay_ms: cli.delay_ms,
        initial_device: cli.device,
        initial_query: cli.query,
        startup_notice,
        theme_override: cli.theme,
    };
    if let Err(e) = gui::run_gui(backend, options) {
        eprintln!("networkpanda: GUI failed: {e}");
        std::process::exit(1);
    }
}

/// Bounded startup self-check: surface a broken backend engine or unsupported
/// capture linktypes before the console opens, instead of failing mid-session.
fn startup_self_check(backend: &dyn Backend) -> Vec<String> {
    let mut notices = Vec::new();
    if !backend.ml_healthy() {
        notices.push("ML engine failed to start; classification disabled.".to_owned());
    }
    for lt in [1u32, 113, 276] {
        if !ffi::check_linktype(lt) {
            notices.push(format!(
                "capture linktype {lt} unsupported; some captures may fail."
            ));
        }
    }
    notices
}
