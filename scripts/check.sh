#!/usr/bin/env bash
# Run all native and Rust test suites for networkpanda.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cd "$ROOT"

echo "==> C capture/parser tests"
gcc -std=c11 -O2 -Wall -Wextra -Werror c/np_capture.c c/test_capture.c -o "$TMP/np_c_test"
"$TMP/np_c_test"

echo "==> C++ ML tests"
g++ -std=c++17 -O2 -pthread -Wall -Wextra -Werror cpp/np_ml.cpp cpp/test_ml.cpp -o "$TMP/np_ml_test"
"$TMP/np_ml_test"

echo "==> Rust workspace tests"
cargo test --workspace --no-fail-fast

echo "==> Rust workspace check"
cargo check --workspace

echo "All checks passed."
