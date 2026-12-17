# networkpanda

A local-first network intelligence console for Linux. networkpanda captures or
replays traffic, discovers devices on your LAN, classifies flows and device
fingerprints with a built-in ML engine, and turns the results into a small set
of concrete findings and next steps.

Everything runs on your machine. There is no telemetry, cloud service or
external network dependency.

![networkpanda overview](docs/overview.png)

![networkpanda timeline](docs/timeline.png)

## Quick start

```bash
./run.sh                 # build if needed, then open the live console
./run.sh --demo          # explore a simulated home network (no privileges needed)
./run.sh --replay capture.pcap
./run.sh --scan-only     # one LAN discovery scan, printed as JSON
```

`run.sh` builds the release binary on first use or whenever sources change,
passes through every CLI flag, and starts a private Xvfb display automatically
when no display is available (useful for servers and CI screenshots).

### Requirements

- Linux x86_64 with a Rust toolchain (edition 2021) and a C/C++ compiler.
- `dumpcap` with `cap_net_admin,cap_net_raw=eip` for live capture (default
  lookup: `/usr/bin/dumpcap`, override with `NP_DUMPCAP=/path/to/dumpcap`).
  Without it, networkpanda still runs discovery scans and replay, and falls
  back to demo mode if live capture cannot start.
- A display for the GUI (X11 or Wayland). Replay and scans do not need one.

## Using the console

| View | What it answers |
| --- | --- |
| Overview | Is anything wrong right now, how much traffic is moving, and what should I do first? |
| Devices | Who is on the network, what are they, and what have they been talking to? |
| Traffic | Which flows exist, between whom, and what kind of traffic are they? |
| Threats | Why a finding exists, what was observed, and the concrete next action. |
| Network | Topology at a glance, scan controls, discovery results and ML engine status. |
| Timeline | What happened, in order: findings, resolutions, device activity and scans, with an incident brief and risk trajectory. |

Keys: `1`–`6` switch views, `S` starts a discovery scan, `/` focuses search,
`Esc` clears the current selection or search.

## CLI

```
networkpanda [OPTIONS]

MODES
  (default)             Live capture on the active interface
  --demo                Simulated network for exploring without capture
  --replay <FILE>       Analyze a saved capture file (.pcap or .pcapng)

OPTIONS
  --iface <NAME>        Capture interface (default: auto)
  --cidr <CIDR>         Extra subnet for discovery/analysis (repeatable)
  --view <NAME|0-5>     Start view: overview, devices, traffic, threats, network, timeline
  --device <IP>         Select this device at startup
  --query <TEXT>        Pre-fill the device/traffic search
  --screenshot <PNG>    Save one frame to PNG and exit
  --delay-ms <MS>       Screenshot settle delay (default 1200)
  --seconds <N>         Live capture duration for --json headless runs
  --json                Print JSON report (with --replay, --scan-only or --seconds)
  --scan-only           Run one LAN scan, print the result and exit
  --seed <N>            Deterministic engine seed
  -h, --help            Show this help
  -V, --version         Show version
```

Headless examples:

```bash
./run.sh --replay capture.pcap --json > report.json
./run.sh --scan-only --json > scan.json
./run.sh --seconds 5 --json > live.json
./run.sh --demo --view threats --screenshot threats.png
./run.sh --demo --view timeline --screenshot timeline.png
```

`--json` output is the full `Snapshot` model: capture metadata, monotonic session
totals, devices with risk deltas and risk history, flows, active and resolved
findings, linked timeline events, recommendations, traffic history, scan summary
and ML state.

## What it does under the hood

- **Capture** (`c/np_capture.c`): a bounds-checked C11 L2–L7 parser with support
  for Ethernet/SLL/raw link types, classic pcap streams and pcapng files
  (Enhanced/Simple Packet Blocks, per-interface link type and timestamp
  resolution). Live capture streams `dumpcap -P -w -` into the parser; the
  analyzer never parses raw bytes itself.
- **Flow and risk analysis** (`crates/np-core/src/analyzer.rs`): tracks flows,
  per-device bandwidth buckets, ARP/DNS/HTTP/TLS/SSH evidence, asset guesses
  and exposure. Generates findings for exposed services, port scans, bulk
  exfiltration, DNS tunnelling and streaming anomalies, each with a concrete
  recommendation. Findings keep their first-seen time, accumulate evidence and
  move to a bounded resolved archive when the condition clears. DNS heuristics
  use a sliding 2-minute window, session totals stay cumulative across flow
  eviction, and each device carries a risk delta plus a 5-minute risk history.
  Every detection, escalation, resolution, scan and device discovery emits a
  linked timeline event.
- **Discovery** (`crates/np-core/src/scanner.rs`): enumerates local interfaces,
  probes the local subnets with ICMP/ARP/SSDP/mDNS/TCP connect probes, and
  identifies hosts, vendors and common services without external tools.
- **ML engine** (`cpp/np_ml.cpp`, C++17, no dependencies): random-forest priors
  for 14 flow classes and 10 device classes, an online softmax head that learns
  from weak labels on observed flows, and a Half-Space Trees + EWMA z-score
  anomaly detector. AVX2 batch inference is used when available with a scalar
  fallback.
- **Console** (`crates/np-app`): an egui/eframe desktop UI painted directly for
  crisp, low-text operational views. The `Backend` trait separates the
  simulated preview from the live/replay engine.

The entire unsafe FFI boundary lives in `crates/np-core/src/ffi.rs`.

## Project layout

```
run.sh                 entry point: build, display handling, launch
crates/np-core/        parser/capture bridge, analyzer, scanner, JSON model
crates/np-app/         egui console + CLI binary (`networkpanda`)
c/                     C11 packet capture/parser + tests
cpp/                   C++17 ML engine + tests
assets/fonts/          bundled Archivo fonts (SIL OFL)
scripts/check.sh       build + run all native and Rust test suites
docs/                  screenshots
```

## Verification

```bash
scripts/check.sh       # C + C++ tests, cargo test, workspace check
./run.sh --version
./run.sh --scan-only --json
./run.sh --demo --view timeline --screenshot timeline.png
```

The C test suite covers parser and pcap error paths; C++ tests cover
classification, anomaly scoring and ML self-test. Rust tests cover the FFI
wrappers, scanner helpers, the local probe path, cumulative totals across flow
eviction, DNS-window expiry, finding resolution archives and risk deltas.

## Privacy and safety

- Capture and analysis are local. networkpanda does not upload packets, device
  names or findings anywhere.
- Active discovery sends only local ARP/ICMP, SSDP/mDNS discovery probes and
  TCP connect probes to local subnets (or subnets explicitly passed with
  `--cidr`).
- Live capture inherits only the capabilities of `dumpcap`; networkpanda itself
  does not need to run as root.

## License

MIT
