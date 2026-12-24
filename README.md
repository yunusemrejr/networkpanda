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

## Design

The console uses a "phosphor bench" identity: a pine-black ground (`#090D0C`),
warm bone ink, acid-chartreuse signal (`#C8FF4D`) for primary actions,
selection and download traffic, and hot coral (`#FF7B59`) for upload traffic.
Glow is reserved for the mark and live traces, never for text or fields.

- **Type**: Sora for display figures and titles, Archivo for prose and
  controls, DM Mono only for addresses, rates, timestamps and keycaps. All
  families are bundled under `assets/fonts/` with their OFL licences.
- **Mark**: a detailed vector panda mark that animates live in the console
  header (blink, glance, ear twitch, radar arc), with static SVG masters in
  `assets/logo.svg` and `assets/logo-mark.svg` and an inline mark in exported
  HTML reports.
- **Layout**: every view adapts from desktop widths down to the 800×600 minimum
  window (stacked vitals, wrapped chips, responsive topology labels, a narrowed
  incident brief and compact chart rows).
- **Report**: exported HTML reports share the palette, typography hierarchy
  and inline logo, and remain fully offline single files.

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
| Patterns | Which devices talk to which services, how often, and what to ask the device owner. |

### Working with the console

- **Command palette** (`Ctrl+K`): fuzzy-jump to any device, flow, finding, view
  or action — scan, cancel scan, pause, export report, copy Markdown brief,
  mute a finding, show help. Arrow keys move, `Enter` runs, `Esc` closes.
- **Header controls**: `Pause` freezes the live view for inspection, `Report`
  writes a self-contained HTML incident report to `~/Downloads` when it exists
  (otherwise the current directory; override with `NP_REPORT_DIR`), and `?`
  opens the shortcut sheet. The palette's *Copy incident brief* puts a Markdown
  summary on the clipboard.
- **Flow inspector** (Traffic): click any flow for endpoints, live rate,
  forward/reverse split, ML class confidence, hostnames/protocol evidence
  (SNI, HTTP host, DNS, TLS, TCP flags), plus *Open device*, *Copy details*,
  *Close* and *Filter to <class>*. Sort columns by Time/Rate/Class/Traffic/
  Packets/Age, filter by class chips and scope (All/Active/Outbound/Inbound/LAN),
  and search across IPs, ports, hosts, protocols and classes.
- **Devices**: sort by Risk/Traffic/Name/IP, search names/aliases/IPs/vendors,
  rename any device with a local alias, jump to its flows or its own Timeline,
  copy its IP, and click its top flows to open the inspector. `Open finding`
  jumps straight to the finding detail.
- **Threats**: search evidence, filter by severity, mute/unmute findings (muted
  findings stay under the Muted chip), copy a finding brief, open the affected
  device, or click a related flow to inspect it in Traffic.
- **Network**: traffic-weighted topology with risk halos, cursor focus and
  double-click to inspect a device, scan start/cancel, ML engine status and a
  four-column discovery band.
- **Timeline**: filter by All / Threats / Devices / Scans / Resolved, scope
  activity to one device from *Devices → Timeline* (the device bar stays until
  *Show all devices*), and open the linked finding or device from the incident
  brief.

Keys: `1`–`7` switch views, `S` starts a discovery scan, `Ctrl+K` opens the
command palette, `/` focuses the current search, `Space` pauses/resumes live
data, `Ctrl` + `=`/`−`/`0` zooms the interface 80–150% or resets it, `?` opens
help, `Esc` clears the selected flow, filters or selection.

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
    --view <NAME|0-6>     Start view: overview, devices, traffic, threats, network, timeline, patterns
    --device <IP>         Select this device at startup
    --query <TEXT>        Pre-fill the device/traffic search
    --screenshot <PNG>    Save one frame to PNG and exit
    --delay-ms <MS>       Screenshot settle delay (default 1200)
    --seconds <N>         Live capture duration for --json headless runs
    --json                Print JSON report (with --demo, --replay, --scan-only or --seconds)
    --csv <FILE>          Write the flow table as CSV and exit (with --demo, --replay or --seconds)
    --scan-only           Run one LAN scan, print the result and exit
    --seed <N>            Deterministic engine seed
    -h, --help            Show this help
    -V, --version         Show version

KEYS:
    1-7 views   S scan network   / search   Ctrl K command palette
    Space pause live view   Ctrl +/-/0 zoom   ? help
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
assets/fonts/          bundled Archivo, Sora, DM Mono + their SIL OFL texts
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
