# Baseline (before improvements)

Recorded 2026-12-21 before any edit, commit 70cfefbb050109a1e69352ee7979580248cacfb8. Gate: `scripts/check.sh` green, release build OK. Environment: Linux x86_64, 12 cores, no CAP_NET_RAW.

## Measured baseline numbers

| Aspect | Baseline | How measured |
| --- | --- | --- |
| Native+Rust suites | all green (`scripts/check.sh`: C parser tests, C++ ML tests, cargo test workspace, cargo check) | `scripts/check.sh` |
| Release binary | `target/release/networkpanda` 16,143,024 bytes | `ls -la` |
| `./run.sh --demo --json` wall | ~0.01 s (3 runs), exit 0, peak RSS ~7.9 MB | `/usr/bin/time -v` |
| `--demo --json` output | 110,441 bytes valid JSON, Snapshot keys present | python json.load |
| Screenshots per view | all exit 0; overview 200,780 B / devices 199,076 / traffic 172,320 / threats 207,261 / network 191,215 / timeline 218,419 | `./run.sh --demo --view <v> --screenshot /tmp/base_<v>.png` |
| Demo GUI idle (Xvfb :99, overview, unpaused) | RSS ~123 MB steady over 30 s, CPU ~16 % | ps sampling 5 s x 6 |
| Replay benchmark | wall 0.42/0.42/0.44 s, peak RSS ~62.7 MB, 50k frames /tmp/bench.pcap | `/usr/bin/time -v ./run.sh --replay /tmp/bench.pcap --json` x3 |

Paused-demo idle NOT verified via keys (Xvfb :99 has no WM; xdotool focus failed). Code: `gui/mod.rs:781-785` still `request_repaint_after(250 ms)` while paused -> repaints continue; re-measure after repaint gating.

Startup `./run.sh --demo --json` includes build check; release prebuilt so fast path measured.

## Gap inventory (file:line evidence)

High leverage (fix first):
1. Passive ARP discovery broken: analyzer `analyzer.rs:1109-1115` ARP-reply branch calls `pkt.src_v4()` which requires `ip_version == 4` (`ffi.rs:148-150`), but C parser sets `ip_version = 0` for ARP (`c/np_capture.c:773`), pinned by sanity invariant `c/test_capture.c:364-370`. Dead code -> no `note_l2(...,"arp")` ever fires. Fix: ARP-specific accessor reading `src_ip[0..4]` when `eth_type == 0x0806`, keep `ip_version == 0` ABI; regression test; ensure no bogus ARP IP flows (`analyzer.rs:1115-1130` fallthrough).
2. Repaint-while-paused busy loop `gui/mod.rs:753-785`: snapshot fetch ~20 Hz unpaused clones/sorts state; `request_repaint_after(250 ms)` even paused; `EngineBackend` shares `Arc<Mutex<Analyzer>>` (`backend.rs:18-27`) -> capture lock per packet vs GUI snapshot at 20 Hz.
3. Preview/live ABI drift: `preview.rs:11` CLASSES[0]="web" but native class 0 "unknown", web=1 (`cpp/np_ml.cpp:2182-2186`).
4. `crates/np-core/build.rs:19-40`: AVX2 detected on build host via /proc/cpuinfo, compiled in `-mavx2 -mfma` -> illegal-instruction risk; runtime dispatch needed.
5. Panics outside tests: 19 non-test unwrap/expect hits (analyzer 12, scanner 5, preview 2) plus report.rs/profile.rs/gui unwraps to audit (50 total grep hits incl tests).

Medium:
6. Oversized modules: analyzer.rs 3608, scanner.rs 2746, gui/mod.rs 1922, preview.rs 1966, report.rs 608.
7. Min window 1120x720 (`gui/mod.rs:908`); R2 requires 800x600 open without clipped/crashing UI.
8. IPv6 parsed but discarded by analysis (`analyzer.rs:1115-1135` non-IPv4 early return).
9. FFI repr(C) layouts manually duplicated (`ffi.rs:23-62`) need ABI size/align tests; unsafe impl Send thread affinity undocumented.
10. docs/*.png stale after UI changes; README CLI matrix verify line-by-line vs ./run.sh --help.
11. Robustness checks: corrupt NP_PROFILE json, NP_DUMPCAP=/nonexistent fallback, truncated pcap nonzero exit + message, Ctrl-C clean exit.
12. dumpcap live-capture availability unverified headless; fallbacks testable headless.

## After improvements (re-baseline 2026-12-22)

Benchmark pcap regenerated (`/tmp/bench.pcap`, 50k frames) so old-pcap figures do
not compare; warm-run set below is the comparison set.

| Aspect | After | How measured |
| --- | --- | --- |
| Native+Rust suites | all green | `scripts/check.sh` exit 0; `cargo test --workspace` 46 + 31 passed |
| Release binary | 16,153,392 bytes (+10,368 B vs baseline) | `ls -l target/release/networkpanda` |
| `./run.sh --demo --json` | exit 0 3 runs ~0.01 s, valid JSON 110,432 bytes, Snapshot keys present, RSS ~7.7-7.9 MB | `/usr/bin/time -f` x3, `python json.load` |
| Screenshots per view | all exit 0 1440x900: overview 279,287 B / devices 237,538 / traffic 229,884 / threats 193,756 / network 204,081 / timeline 204,966 | `env -u DISPLAY -u WAYLAND_DISPLAY ./run.sh --demo --view <v> --delay-ms 3000 --screenshot` |
| Min window 800x600 per view | all exit 0, every view exactly 800x600 px | `env -u DISPLAY -u WAYLAND_DISPLAY NP_WINDOW_SIZE=800x600 ./run.sh --demo --view <v> --screenshot` |
| Replay benchmark warm | wall 0.44/0.44/0.44 s, peak RSS ~63.5-63.8 MB, 50k frames | `/usr/bin/time -v ./run.sh --replay /tmp/bench.pcap --json` x3 warm |

Re-verified after final edits: paused-demo idle CPU 0.00% average over 60 s pidstat after pause settle (unpaused ~14-16%); docs/*.png regenerated from the final 1440x900 screenshots.

## After brand & responsive console pass (2026-12-24)

This pass replaced the plum/teal console skin with the pine-black "phosphor
bench" identity, bundled Sora + Archivo + DM Mono, added the vector panda mark
(window chrome, favicon-style assets, exported report header), and gave every
view a dedicated compact layout for the 800×600 minimum window. A follow-up
component pass added saved interface zoom (80–150%, Ctrl +/-/0), device-scoped
Timeline filtering from Devices (with a clearable device bar), and split the
2,327-line `gui/mod.rs` into `mod.rs` (1,294), `shell.rs` (870) and
`overlays.rs` (177).

| Aspect | After | How measured |
| --- | --- | --- |
| Native+Rust suites | all green — 61 np-app + 43 np-core tests in the local tree (clean checkout: 61 + 40; three core tests belong to preserved unstaged analyzer edits), C capture and C++ ML suites pass | `./scripts/check.sh` exit 0; clean worktree `cargo test --workspace && cargo build --release -p np-app` |
| Release binary | 16,494,000 bytes (clean checkout build) | `stat -c %s target/release/networkpanda` |
| `./run.sh --demo --json` | exit 0, 0.026 s warm, valid JSON 110,428–110,450 bytes, 17 top-level keys | 3 runs, `python json.load` |
| `./run.sh --demo --csv` | exit 0, 39 flow rows + header | `/tmp/np_flows.csv` |
| Screenshots 1440×900 | all 6 views exit 0, exact 1440×900 PNGs in `docs/` (recaptured from the clean checkout binary) | `env -u DISPLAY -u WAYLAND_DISPLAY ./run.sh --demo --view <v> --screenshot docs/<v>.png --delay-ms 2600` |
| Screenshots 800×600 | all 6 views exit 0, exact 800×600 PNGs | same with `NP_WINDOW_SIZE=800x600` (`.ogpi/final_compact/`) |
| Exported HTML report | offline single file renders in Chromium with pine palette, inline panda mark and readable tables | previewed via headless Chromium full-page screenshot |
| Glyph coverage | `↓ ↑ → ↔` resolved through epaint's bundled `Hack` fallback (Sora/DM Mono lack arrows; Archivo has only ↓ ↑) | final compact/wide renders show arrows, no tofu boxes |

Fixed in this pass: right-rail duplication and evidence truncation on Overview,
compact Network swapped to a readable topology ledger (name + full ↓↑ rates per device), compact ML shows top classes with full Mbps units, discovery fits all four columns, compact Overview gained explicit Open finding / All findings actions,
incident title crowding and narrow brief on Timeline, clipped action buttons and
hidden recommendation on Threats, status-dot clutter across all views, and
old-palette report CSS. `cargo clippy --workspace --all-targets` is clean.

## After instrument design, charts & multi-theme overhaul (2026-12-25)

Replaced the pine-black/Sora/Archivo/DM Mono skin with the 3-theme instrument
system (`Obsidian` sumi-inkstone `#131015`, `Alabaster` anodized daylight
`#ECEAE4`, `HighContrast`), bundled Host Grotesk + Nunito Sans + JetBrains Mono
(true SFNT TTFs verified at runtime by unit test), unified the panda mark across
`brand.rs`, `assets/logo*.svg`, `assets/icon-*.png`, and `report.rs`, eliminated
startup flatline clamping in `preview.rs`, built interactive charts across all 7
views, and embedded offline SVG trend & distribution charts into `report.rs`.

| Aspect | After | How measured |
| --- | --- | --- |
| Native + Rust suites | all green — 92,572 C checks, C++ ML tests, 85 `np-app` + 44 `np-core` tests | `./scripts/check.sh` exit 0 |
| Clippy | zero warnings | `cargo clippy --workspace --all-targets -- -D warnings` |
| Release binary | rebuilt cleanly with `cargo build --release -p np-app` | `./target/release/networkpanda --version` |
| CLI smoke checks | `--demo --json` (12 devices, 44 flows, 19 patterns), `--demo --csv` (44 rows + header), `--scan-only --json`, `--demo --report` | all exit 0 |
| Screenshots 1440×900 | all 7 views refreshed in `docs/*.png` (including `docs/patterns.png`) + Obsidian/Alabaster checks | `--demo --seed 1 --view <v> --screenshot docs/<v>.png` |
| Screenshots 800×600 | all 7 views verified with zero text overlap/clipping | `NP_WINDOW_SIZE=800x600` |
| Offline HTML report | rendered in headless Chromium with inline SVG throughput & class/rhythm charts, zero scripts/external URLs | `--demo --seed 1 --report .ogpi/after/report.html` |
