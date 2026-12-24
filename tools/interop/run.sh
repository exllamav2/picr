#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/picr-interop-build.XXXXXX")
GO_BIN="$BUILD_DIR/picr-interop-go"
CARGO_MESSAGES="$BUILD_DIR/cargo-messages.jsonl"
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/impl/picr-libp2p-rs/target/interop}
CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}

cleanup() {
    rm -f "$GO_BIN" "$CARGO_MESSAGES"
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
# Cargo can treat a replaced final artifact as fresh. Vary only the example
# crate metadata so the example is relinked while dependency artifacts stay
# cached.
RUSTC_METADATA=$(python3 -c 'import secrets; print("picr" + secrets.token_hex(8))')
if cargo rustc \
    --manifest-path "$ROOT/impl/picr-libp2p-rs/Cargo.toml" \
    --example interop \
    --message-format=json-render-diagnostics \
    -- -C "metadata=$RUSTC_METADATA" >"$CARGO_MESSAGES"; then
    cargo_rc=0
else
    cargo_rc=$?
fi

if ! RUST_BIN=$(python3 - "$CARGO_MESSAGES" "$cargo_rc" <<'PY'
import json
import sys

messages_path = sys.argv[1]
cargo_rc = int(sys.argv[2])
artifact = None

with open(messages_path, encoding="utf-8") as messages:
    for line in messages:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            print(line, file=sys.stderr, end="")
            continue

        if record.get("reason") == "compiler-message":
            rendered = record.get("message", {}).get("rendered")
            if rendered:
                print(rendered, file=sys.stderr, end="")
                if not rendered.endswith("\n"):
                    print(file=sys.stderr)

        if record.get("reason") != "compiler-artifact":
            continue
        target = record.get("target", {})
        executable = record.get("executable")
        if (
            target.get("name") == "interop"
            and "example" in target.get("kind", [])
            and executable
        ):
            artifact = executable

if cargo_rc != 0:
    sys.exit(0)
if artifact is None:
    print("cargo did not report an executable for the interop example", file=sys.stderr)
    sys.exit(3)
print(artifact)
PY
); then
    echo "Rust interop build did not produce a usable cargo artifact report" >&2
    exit 1
fi
if [ "$cargo_rc" -ne 0 ]; then
    exit "$cargo_rc"
fi

test -x "$GO_BIN"
test -x "$RUST_BIN"

echo "installing js interop dependencies"
(
    cd "$ROOT/impl/picr-libp2p-js"
    npm ci --ignore-scripts --no-audit --no-fund --loglevel=error
)

echo "running interop scenarios"
python3 "$ROOT/tools/interop/interop_runner.py" \
    --go-bin "$GO_BIN" \
    --rust-bin "$RUST_BIN" \
    --js-helper "$ROOT/impl/picr-libp2p-js/test-support/interop.ts"

echo "running pin file checks"
python3 "$ROOT/tools/interop/pin_file_runner.py" \
    --go-bin "$GO_BIN" \
    --rust-bin "$RUST_BIN" \
    ${PICR_INTEROP_PYTHON:+--python-bin "$PICR_INTEROP_PYTHON"}

echo "running negotiation check scenarios"
python3 "$ROOT/tools/interop/negotiation_runner.py" \
    --go-bin "$GO_BIN" \
    --rust-bin "$RUST_BIN" \
    ${PICR_INTEROP_PYTHON:+--python-bin "$PICR_INTEROP_PYTHON"}
