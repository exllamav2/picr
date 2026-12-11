#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/picr-interop-build.XXXXXX")
GO_BIN="$BUILD_DIR/picr-interop-go"
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/tmp/picr-interop-target}
CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}
RUST_BIN="$CARGO_TARGET_DIR/debug/examples/interop"

cleanup() {
    rm -f "$GO_BIN"
    rmdir "$BUILD_DIR" 2>/dev/null || true
}
trap cleanup EXIT

echo "building Go interop binary"
(
    cd "$ROOT/impl/picr-libp2p-go"
    go build -o "$GO_BIN" ./cmd/picr-interop
)

echo "building Rust interop example"
export CARGO_TARGET_DIR CARGO_PROFILE_DEV_DEBUG
cargo build --manifest-path "$ROOT/impl/picr-libp2p-rs/Cargo.toml" --example interop

test -x "$GO_BIN"
test -x "$RUST_BIN"

echo "running interop scenarios"
python3 "$ROOT/tools/interop/interop_runner.py" \
    --go-bin "$GO_BIN" \
    --rust-bin "$RUST_BIN"
