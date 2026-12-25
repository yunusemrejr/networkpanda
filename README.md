# networkpanda

A local-first network intelligence console for Linux. networkpanda captures or
replays traffic, discovers devices on your LAN, classifies flows and device
fingerprints with a built-in ML engine, and turns the results into a small set
of concrete findings and next steps.

Everything runs on your machine. There is no telemetry, cloud service or
external network dependency.

![networkpanda overview](docs/overview.png)

![networkpanda devices](docs/devices.png)

![networkpanda traffic](docs/traffic.png)

![networkpanda threats](docs/threats.png)

![networkpanda network](docs/network.png)

![networkpanda timeline](docs/timeline.png)

![networkpanda patterns](docs/patterns.png)

![networkpanda dashboards](docs/dashboards.png)

## Design

The console ships with three WCAG AA–verified instrument themes selectable from
the header, command palette (`Ctrl+K`), or `--theme`:

- **Obsidian** (default): warm sumi-inkstone surfaces (`#131015`) stepped by
  lightness, chalk-bone ink, etched bamboo-citrine (`#D8F25A`) reserved for
  primary actions and selection, glacier cerulean (`#67B8F7`) for download
  flux, and signal vermilion-coral (`#F57B62`) for upload flux.
- **Alabaster** (daylight): anodized warm aluminum ground (`#ECEAE4`) with
  deep bamboo-olive primary actions and high-contrast cobalt/vermilion/crimson
  semantics.
- **High contrast**: deep obsidian ground with boosted hairline borders and
  AAA-level contrast.

- **Type**: Host Grotesk Bold for display figures and titles (with native arrow
  `↓ ↑ → ↔` and Turkish glyph coverage), Nunito Sans (400/600/700/800) for
  proportional UI prose and controls, and JetBrains Mono strictly for
  fixed-width data (IPs, MACs, rates, timestamps, keycaps). Bundled under
  `assets/fonts/`.
- **Mark**: a geometric vector panda mark that animates live in the console
  header (blink, glance, ear twitch, radar arc), synchronized with
  `assets/logo.svg`, `assets/logo-mark.svg`, `assets/icon-*.png`, and the
  inline mark in exported HTML reports.
- **Charts & trends**: 10-minute rolling telemetry with `1m` / `5m` / `10m` /
  `All` time-window slicing, interactive hover crosshairs with packet-rate &
  total readouts, P95 envelopes and incident markers on Overview (Down/Up,
  Stacked Classes, and Packets modes), side-by-side Bandwidth & calibrated
  0–100 Risk trajectory charts in Devices, class-mix & direction-split strips
  plus inline rate bars in Traffic, chronological Event density histogram in
  Timeline, cadence trend + frequency bars + device × service heatmap in
  Patterns, and 22 interactive L2–L7 telemetry widgets across Dashboards Studio.
- **Layout**: every view adapts cleanly from 1440×900 desktop down to the
  800×600 minimum window.
- **Report**: exported HTML reports share the Obsidian/Alabaster palette
  (including `@media (prefers-color-scheme: light)` and `@media print`),
  synchronized inline panda mark, and offline inline SVG throughput & class/
  rhythm distribution charts — zero scripts and zero external URLs.

## Quick start

```bash
./run.sh                 # build if needed, then open the live console
./run.sh --demo          # explore a simulated home network (no privileges needed)
./run.sh --replay capture.pcap
./run.sh --demo --json   # full simulated snapshot as JSON (headless)
./run.sh --scan-only     # one LAN discovery scan, printed as JSON
```

`run.sh` builds the release binary on first use or whenever sources change,
passes through every CLI flag, and starts a private Xvfb display automatically
when no display is available (useful for servers and CI screenshots).

### Requirements

- Linux x86_64 with a Rust toolchain (edition 2021) and a C/C++ compiler.
- `dumpcap` with `cap_net_admin,cap_net_raw=eip` for live capture (default
  lookup: `/usr/bin/dumpcap`, override with `NP_DUMPCAP=/path/to/dumpcap`).
  If `dumpcap` is unavailable, live mode automatically falls back to native
  Linux `AF_PACKET` sockets, and finally to unprivileged **probe-only** mode
  (keeping LAN discovery, interface sysfs telemetry, and local gateway/DNS
  probes running).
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
| Patterns | Which devices talk to which services, how often, and what to ask the device owner. |
| Dashboards | Built-in NOC presets (8 operational domains) and dynamic custom dashboard builder with 22 L2–L7 telemetry widgets. |

### Working with the console

- **Omni-search & command palette** (`Ctrl+K`): fuzzy-jump to any device, flow,
  finding, pattern, dashboard preset, view or action — scan, cancel scan, pause,
  cycle theme, export report, copy Markdown brief, mute a finding, show help.
- **Header controls**: global `1m` / `5m` / `10m` / `All` time-window selector,
  `Pause`, `Report` (writes a self-contained HTML incident report with inline
  SVG charts and L4/DNS/TLS/interface telemetry to `~/Downloads` or `NP_REPORT_DIR`),
  theme switcher, and `?` shortcut sheet.
- **Dashboards Studio** (`8` or `D`): 8 built-in NOC presets (*NOC Command*,
  *Bandwidth*, *TCP / L4*, *DNS & TLS*, *Security*, *LAN & IPv6*, *Interfaces*,
  *Autonomy*) plus **Customize** mode to add, remove,
  reorder and resize 22 live telemetry widgets, filter by device, search widgets,
  and create/clone/rename/delete persisted custom dashboards.
- **Traffic**: starts sorted by `Rate (Mbps)` descending with inline rate bars,
  protocol/TLS/problem filters, clickable class-mix & direction-split strips,
  and a detailed flow inspector with RTT, retransmits, TLS version/cipher, SNI,
  HTTP/DNS evidence and one-click drilldown.
- **Devices**: sort by Risk/Traffic/Name/IP, filter by risk, Online status or
  device type, search names/aliases/IPs/vendors/ports, inspect bandwidth, 0–100
  risk trajectory, per-device RTT/DNS/TLS/LAN telemetry, rename with a local
  alias, or jump straight to Traffic, Timeline, or a device-scoped Dashboard.
- **Threats**: switch between Active, Muted and Resolved findings, filter by
  severity and category, inspect the linked device's risk trajectory, mute or
  copy a brief, and jump directly to the affected device or related flows.
- **Patterns**: search by device, service, host, owner hint or rhythm, filter
  by rhythm or service owner, click frequency bars or heatmap cells, and copy a
  ready-to-send owner check-in note.
- **Network**: pan/zoom traffic-weighted topology with risk halos, LAN P2P
  east-west edge overlay, local search, live gateway/DNS probe health, scan
  start/cancel, ML engine status and interface throughput/drop telemetry.
- **Timeline**: filter by All / Threats / Devices / Scans / Resolved, search
  chronological events, scope to one device, and open linked findings.

Keys: `1`–`8` switch views, `D` opens Dashboards, `S` rescans the LAN, `Ctrl+K`
opens omni-search, `/` focuses the current search, `Space` pauses/resumes,
`T` cycles themes, `Ctrl` + `=`/`−`/`0` zooms 80–150%, `?` opens help, `Esc`
clears overlays or filters.

Device aliases, muted findings and interface zoom are saved locally in
`${XDG_CONFIG_HOME:-~/.config}/networkpanda/profile.json` (override with
`NP_PROFILE`). They never leave your machine.

## CLI

```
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
```

Headless examples:

```bash
./run.sh --replay capture.pcap --json > report.json
./run.sh --scan-only --json > scan.json
./run.sh --seconds 5 --json > live.json
./run.sh --demo --json > demo.json
./run.sh --demo --view threats --screenshot threats.png
./run.sh --demo --view timeline --screenshot timeline.png
```

`--json` output is the full `Snapshot` model: capture metadata, monotonic session
totals, devices with risk deltas and risk history, flows, active and resolved
findings, linked timeline events, recommendations, traffic history, scan summary
and ML state. `--demo --json` produces the same schema from the simulated demo
network without needing a display or capture privileges.

## What it does under the hood

- **Capture** (`c/np_capture.c`): a bounds-checked C11 L2–L7 parser with support
  for Ethernet/SLL/raw link types, classic pcap streams and pcapng files
  (Enhanced/Simple Packet Blocks, per-interface link type and timestamp
  resolution). Live capture streams `dumpcap -P -w -` into the parser, falling back to
  stoppable `AF_PACKET` or unprivileged probe-only mode; the analyzer never
  parses raw bytes itself.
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
  simulated preview from the live/replay engine. The shell is split into
  `gui/mod.rs` (state, actions, dispatch), `gui/shell.rs` (sidebar, header,
  banners, toast), `gui/overlays.rs` (help, rename), `gui/theme.rs`,
  `gui/brand.rs` and `gui/views/`.

The entire unsafe FFI boundary lives in `crates/np-core/src/ffi.rs`.

## Project layout

```
run.sh                 entry point: build, display handling, launch
crates/np-core/        parser/capture bridge, analyzer, scanner, JSON model
crates/np-app/         egui console + CLI binary (`networkpanda`)
c/                     C11 packet capture/parser + tests
cpp/                   C++17 ML engine + tests
assets/fonts/          bundled Host Grotesk, Nunito Sans, JetBrains Mono + their SIL OFL texts
assets/                panda logo SVG/PNG and window icon sizes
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
eviction, DNS-window expiry, finding resolution archives and risk deltas, plus
GUI helpers for traffic filtering/sorting, flow detail text, palette search,
topology math, profile persistence (including zoom and legacy JSON),
device-scoped timeline filtering, command palette actions and offline report
export.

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
