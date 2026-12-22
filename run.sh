#!/usr/bin/env bash
# networkpanda launcher: builds the release binary when needed and runs it.
# Usage: ./run.sh [--demo] [--replay FILE.pcap] [--screenshot out.png] [options]
# Headless: ./run.sh --demo --json   ./run.sh --scan-only --json
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

BIN="$ROOT/target/release/networkpanda"
NEEDS_BUILD=0
if [[ ! -x "$BIN" || "${NP_REBUILD:-0}" == "1" ]]; then
  NEEDS_BUILD=1
elif [[ -n "$(find crates c cpp Cargo.toml Cargo.lock assets -newer "$BIN" -print -quit 2>/dev/null)" ]]; then
  NEEDS_BUILD=1
fi

if [[ "$NEEDS_BUILD" == "1" ]]; then
  echo "networkpanda: building release binary…" >&2
  if ! cargo build --release -p np-app; then
    echo "networkpanda: build failed" >&2
    exit 1
  fi
fi

# Headless invocations do not need a display server.
NEEDS_DISPLAY=1
for arg in "$@"; do
  case "$arg" in
    -h|--help|-V|--version|--json|--scan-only) NEEDS_DISPLAY=0 ;;
  esac
done

XVFB_PID=""
cleanup() {
  if [[ -n "$XVFB_PID" ]]; then
    kill "$XVFB_PID" 2>/dev/null || true
    wait "$XVFB_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [[ "$NEEDS_DISPLAY" == "1" && -z "${DISPLAY:-}" && -z "${WAYLAND_DISPLAY:-}" ]]; then
  XVFB_BIN="${XVFB:-}"
  if [[ -z "$XVFB_BIN" ]]; then
    if command -v Xvfb >/dev/null 2>&1; then
      XVFB_BIN="$(command -v Xvfb)"
    elif [[ -x "$HOME/.local/bin/Xvfb" ]]; then
      XVFB_BIN="$HOME/.local/bin/Xvfb"
    fi
  fi
  if [[ -n "$XVFB_BIN" ]]; then
    DISPLAY_NUM=99
    while [[ -e "/tmp/.X${DISPLAY_NUM}-lock" ]]; do
      DISPLAY_NUM=$((DISPLAY_NUM + 1))
    done
    export DISPLAY=":${DISPLAY_NUM}"
    "$XVFB_BIN" "$DISPLAY" -screen 0 1600x1000x24 >/dev/null 2>&1 &
    XVFB_PID=$!
    # Wait until the display actually answers; a cold Xvfb start can lag behind
    # the fixed sleep and break first-frame screenshot runs.
    if command -v xdpyinfo >/dev/null 2>&1; then
      for _ in $(seq 1 50); do
        if xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then break; fi
        sleep 0.1
      done
      if ! xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then
        echo "networkpanda: warning: Xvfb not answering after 5s, continuing" >&2
      fi
    else
      sleep 1.5
    fi
  else
    echo "networkpanda: no display found. Run with --demo/--json/--scan-only or set DISPLAY." >&2
    exit 1
  fi
fi

"$BIN" "$@"
exit $?
