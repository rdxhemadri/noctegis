#!/usr/bin/env bash
# Network-free smoke tour of the Phase 1 MVP. Builds the release binary if
# needed, uses a throwaway Soteria home, and cleans up afterwards.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${SOTERIA_BIN:-$ROOT/target/release/soteria}"

if [[ ! -x "$BIN" ]]; then
    echo "==> building $BIN (cargo build --release --locked)"
    (cd "$ROOT" && cargo build --release --locked)
fi

DEMO_HOME="$(mktemp -d "${TMPDIR:-/tmp}/soteria-demo.XXXXXX")"
trap 'rm -rf "$DEMO_HOME"' EXIT

soteria() { "$BIN" --home "$DEMO_HOME" "$@"; }

echo "==> 1. init + doctor"
soteria init
soteria doctor

echo
echo "==> 2. egress firewall policy check (offline; no traffic is sent)"
set +e
soteria firewall check www.google-analytics.com example.com
check_status=$?
set -e
echo "firewall check exit code: $check_status (3 = at least one host denied)"
if [[ "$check_status" -ne 3 ]]; then
    echo "unexpected firewall check exit code" >&2
    exit 1
fi

echo
echo "==> 3. per-app decoy machine identity (rotates once per epoch)"
soteria decoy bundle --app firefox
echo "mac for firefox: $(soteria decoy get --app firefox --kind mac)"
echo "mac for chromium: $(soteria decoy get --app chromium --kind mac)"

echo
echo "==> 4. sandboxed agent: writes only in its workspace, no network"
soteria agent run -- /bin/sh -c 'echo "written by a sandboxed agent" > out.txt && cat out.txt'
set +e
soteria agent run -- /bin/cat /etc/hostname >/dev/null 2>&1
read_status=$?
set -e
echo "reading /etc/hostname inside the sandbox exit code: $read_status (non-zero = denied)"

echo
echo "==> 5. metadata-only audit trail"
soteria audit tail --limit 6

echo
echo "Demo complete. The throwaway home $DEMO_HOME will now be removed."
