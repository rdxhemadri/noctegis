#!/usr/bin/env bash
# Network-free smoke tour of the Phase 1 MVP. Builds the release binary if
# needed, uses a throwaway Noctegis home, and cleans up afterwards.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${NOCTEGIS_BIN:-$ROOT/target/release/noctegis}"

if [[ ! -x "$BIN" ]]; then
    echo "==> building $BIN (cargo build --release --locked)"
    (cd "$ROOT" && cargo build --release --locked)
fi

DEMO_HOME="$(mktemp -d "${TMPDIR:-/tmp}/noctegis-demo.XXXXXX")"
trap 'rm -rf "$DEMO_HOME"' EXIT

noctegis() { "$BIN" --home "$DEMO_HOME" "$@"; }

echo "==> 1. init + doctor"
noctegis init
noctegis doctor

echo
echo "==> 2. egress firewall policy check (offline; no traffic is sent)"
set +e
noctegis firewall check www.google-analytics.com example.com
check_status=$?
set -e
echo "firewall check exit code: $check_status (3 = at least one host denied)"
if [[ "$check_status" -ne 3 ]]; then
    echo "unexpected firewall check exit code" >&2
    exit 1
fi

echo
echo "==> 3. per-app decoy machine identity (rotates once per epoch)"
noctegis decoy bundle --app firefox
echo "mac for firefox: $(noctegis decoy get --app firefox --kind mac)"
echo "mac for chromium: $(noctegis decoy get --app chromium --kind mac)"

echo
echo "==> 4. sandboxed agent: writes only in its workspace, no network"
noctegis agent run -- /bin/sh -c 'echo "written by a sandboxed agent" > out.txt && cat out.txt'
set +e
noctegis agent run -- /bin/cat /etc/hostname >/dev/null 2>&1
read_status=$?
set -e
echo "reading /etc/hostname inside the sandbox exit code: $read_status (non-zero = denied)"

echo
echo "==> 5. metadata-only audit trail (HMAC hash-chained)"
noctegis audit tail --limit 6
noctegis audit verify

echo
echo "Demo complete. The throwaway home $DEMO_HOME will now be removed."
