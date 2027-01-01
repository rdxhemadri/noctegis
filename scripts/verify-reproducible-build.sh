#!/usr/bin/env bash
# Build the release binary twice in separate target directories and verify
# that the outputs are byte-for-byte identical.
#
# Source, Cargo target, and Cargo registry paths are remapped to fixed virtual
# prefixes so machine-local paths do not leak into the binary. The workspace
# path may contain spaces, so flags are passed via CARGO_ENCODED_RUSTFLAGS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v cargo >/dev/null 2>&1; then
    echo "verify-reproducible-build: cargo not found in PATH" >&2
    exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/noctegis-repro.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

TARGET_A="$WORK/a/target"
TARGET_B="$WORK/b/target"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --pretty=%ct 2>/dev/null || echo 0)}"
export CARGO_INCREMENTAL=0
unset RUSTFLAGS

# Unit separator (\x1f) is the separator Cargo expects in CARGO_ENCODED_RUSTFLAGS.
SEP=$'\x1f'
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${ROOT}=/noctegis${SEP}--remap-path-prefix=${TARGET_A}=/noctegis/target${SEP}--remap-path-prefix=${TARGET_B}=/noctegis/target${SEP}--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"

echo "Building twice with locked dependencies (source remapped to /noctegis)..."
cargo build --locked --release -p noctegis-cli --bin noctegis --target-dir "$TARGET_A" >/dev/null
cargo build --locked --release -p noctegis-cli --bin noctegis --target-dir "$TARGET_B" >/dev/null

BIN_A="$TARGET_A/release/noctegis"
BIN_B="$TARGET_B/release/noctegis"
for bin in "$BIN_A" "$BIN_B"; do
    if [[ ! -x "$bin" ]]; then
        echo "verify-reproducible-build: expected binary missing: $bin" >&2
        exit 1
    fi
done

HASH_A="$(sha256sum "$BIN_A" | awk '{print $1}')"
HASH_B="$(sha256sum "$BIN_B" | awk '{print $1}')"
SIZE="$(stat -c '%s' "$BIN_A" 2>/dev/null || stat -f '%z' "$BIN_A")"

echo "build A: sha256 $HASH_A"
echo "build B: sha256 $HASH_B"
echo "binary size: $SIZE bytes"
echo "source_date_epoch: $SOURCE_DATE_EPOCH"

if ! cmp -s "$BIN_A" "$BIN_B"; then
    echo "FAIL: the two release builds differ" >&2
    if command -v diffoscope >/dev/null 2>&1; then
        diffoscope "$BIN_A" "$BIN_B" || true
    fi
    exit 1
fi

echo "OK: reproducible — both builds are byte-identical."
