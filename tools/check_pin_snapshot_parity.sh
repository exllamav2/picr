#!/usr/bin/env bash
# Verify byte-for-byte PICRPINS v1 parity across Rust, Go, TypeScript, and Python.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/picr-pin-parity.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/out" "$WORK/rust/src" "$WORK/go" "$WORK/bin"

cat > "$WORK/rust/Cargo.toml" <<EOF
[package]
name = "picr-pin-parity"
version = "0.0.0"
edition = "2021"

[dependencies]
picr-core = { path = "$ROOT/impl/picr-core" }
EOF

cat > "$WORK/rust/src/main.rs" <<'RS'
use picr_core::{Pin, PinPolicy, PinStore};
use std::env;

fn policy() -> PinPolicy {
    let mut policy = PinPolicy::default();
    policy.capacity = 100_000;
    policy
}

fn seed() -> PinStore<String> {
    let mut store = PinStore::new(policy()).unwrap();
    let records = [
        ("", Pin { level: 3, binding: false, last_refreshed: 0, last_suite: Some(0x11ec) }),
        ("12D3KooWabc", Pin { level: 5, binding: true, last_refreshed: 1000, last_suite: None }),
        ("é", Pin { level: 0, binding: true, last_refreshed: 1u64 << 63, last_suite: Some(0xffff) }),
        ("\u{ff5e}", Pin { level: 2, binding: false, last_refreshed: u64::MAX, last_suite: Some(0) }),
        ("😀", Pin { level: 4, binding: true, last_refreshed: 42, last_suite: Some(0x11eb) }),
        ("Z", Pin { level: 1, binding: false, last_refreshed: 7, last_suite: None }),
        ("a", Pin { level: 1, binding: true, last_refreshed: 7, last_suite: Some(1) }),
    ];
    for (peer, pin) in records {
        assert!(store.restore(peer.to_string(), pin, u64::MAX));
    }
    store
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args[1].as_str() {
        "write" => seed().save_to_file(&args[2]).unwrap(),
        "copy" | "extend" => {
            let mut store = PinStore::<String>::load_from_file(&args[2], policy(), u64::MAX).unwrap();
            if args[1] == "extend" {
                let pin = Pin { level: 1, binding: false, last_refreshed: 1, last_suite: None };
                assert!(store.restore("z".to_owned(), pin, u64::MAX));
            }
            store.save_to_file(&args[3]).unwrap();
        }
        _ => panic!("bad mode"),
    }
}
RS

cat > "$WORK/go/go.mod" <<EOF
module picr-pin-parity

go 1.22

require github.com/exllamav2/picr/impl/picr-go v0.0.0

replace github.com/exllamav2/picr/impl/picr-go => $ROOT/impl/picr-go
EOF

cat > "$WORK/go/main.go" <<'GO'
package main

import (
	"fmt"
	"os"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func policy() picr.PinPolicy {
	policy := picr.DefaultPinPolicy()
	policy.Capacity = 100_000
	return policy
}

func seed() *picr.PinStore[string] {
	store, err := picr.NewPinStore[string](policy())
	if err != nil {
		panic(err)
	}
	suite := func(value uint16) *picr.SuiteID {
		suite := picr.SuiteID(value)
		return &suite
	}
	now := picr.Time(^uint64(0))
	records := []struct {
		peer string
		pin  picr.Pin
	}{
		{"", picr.Pin{Level: 3, Binding: false, LastRefreshed: 0, LastSuite: suite(0x11ec)}},
		{"12D3KooWabc", picr.Pin{Level: 5, Binding: true, LastRefreshed: 1000}},
		{"é", picr.Pin{Level: 0, Binding: true, LastRefreshed: 1 << 63, LastSuite: suite(0xffff)}},
		{"\uff5e", picr.Pin{Level: 2, Binding: false, LastRefreshed: ^uint64(0), LastSuite: suite(0)}},
		{"😀", picr.Pin{Level: 4, Binding: true, LastRefreshed: 42, LastSuite: suite(0x11eb)}},
		{"Z", picr.Pin{Level: 1, Binding: false, LastRefreshed: 7}},
		{"a", picr.Pin{Level: 1, Binding: true, LastRefreshed: 7, LastSuite: suite(1)}},
	}
	for _, record := range records {
		if !store.Restore(record.peer, record.pin, now) {
			panic(fmt.Sprintf("restore %q", record.peer))
		}
	}
	return store
}

func main() {
	switch os.Args[1] {
	case "write":
		if err := picr.SavePinStore(os.Args[2], seed()); err != nil {
			panic(err)
		}
	case "copy", "extend":
		store, err := picr.LoadPinStore(os.Args[2], policy(), picr.Time(^uint64(0)))
		if err != nil {
			panic(err)
		}
		if os.Args[1] == "extend" && !store.Restore("z", picr.Pin{Level: 1, LastRefreshed: 1}, 1) {
			panic("restore z")
		}
		if err := picr.SavePinStore(os.Args[3], store); err != nil {
			panic(err)
		}
	default:
		panic("bad mode")
	}
}
GO

cat > "$WORK/js.mjs" <<EOF
import { PinStore, defaultPinPolicy } from '$ROOT/impl/picr-js/src/index.ts';
import { loadPinStore, savePinStore } from '$ROOT/impl/picr-js/src/persist.ts';

function policy() {
  return { ...defaultPinPolicy(), capacity: 100_000 };
}

function seed() {
  const store = new PinStore(policy());
  const now = (1n << 64n) - 1n;
  const records = [
    ['', { level: 3, binding: false, lastRefreshed: 0n, lastSuite: 0x11ec }],
    ['12D3KooWabc', { level: 5, binding: true, lastRefreshed: 1000n, lastSuite: null }],
    ['é', { level: 0, binding: true, lastRefreshed: 1n << 63n, lastSuite: 0xffff }],
    ['\uff5e', { level: 2, binding: false, lastRefreshed: now, lastSuite: 0 }],
    ['😀', { level: 4, binding: true, lastRefreshed: 42n, lastSuite: 0x11eb }],
    ['Z', { level: 1, binding: false, lastRefreshed: 7n, lastSuite: null }],
    ['a', { level: 1, binding: true, lastRefreshed: 7n, lastSuite: 1 }],
  ];
  for (const [peer, pin] of records) {
    if (!store.restore(peer, pin, now)) throw new Error("restore " + peer);
  }
  return store;
}

if (process.argv[2] === 'write') {
  savePinStore(process.argv[3], seed());
} else if (['copy', 'extend'].includes(process.argv[2])) {
  const store = loadPinStore(process.argv[3], policy(), (1n << 64n) - 1n);
  if (process.argv[2] === 'extend' && !store.restore('z', { level: 1, binding: false, lastRefreshed: 1n }, 1n)) {
    throw new Error('restore z');
  }
  savePinStore(process.argv[4], store);
} else {
  throw new Error('bad mode');
}
EOF

cat > "$WORK/py.py" <<EOF
import sys
sys.path.insert(0, '$ROOT/impl/picr-py')
import picr

def policy():
    result = picr.PinPolicy()
    result.capacity = 100_000
    return result

def seed():
    store = picr.PinStore(policy())
    now = (1 << 64) - 1
    records = [
        ('', picr.Pin(level=3, binding=False, last_refreshed=0, last_suite=0x11ec)),
        ('12D3KooWabc', picr.Pin(level=5, binding=True, last_refreshed=1000, last_suite=None)),
        ('é', picr.Pin(level=0, binding=True, last_refreshed=1 << 63, last_suite=0xffff)),
        ('\uff5e', picr.Pin(level=2, binding=False, last_refreshed=now, last_suite=0)),
        ('😀', picr.Pin(level=4, binding=True, last_refreshed=42, last_suite=0x11eb)),
        ('Z', picr.Pin(level=1, binding=False, last_refreshed=7, last_suite=None)),
        ('a', picr.Pin(level=1, binding=True, last_refreshed=7, last_suite=1)),
    ]
    for peer, pin in records:
        if not store.restore(peer, pin, now):
            raise AssertionError(peer)
    return store

if sys.argv[1] == 'write':
    picr.save_pin_store(sys.argv[2], seed())
elif sys.argv[1] in ('copy', 'extend'):
    store = picr.load_pin_store(sys.argv[2], policy(), (1 << 64) - 1)
    if sys.argv[1] == 'extend' and not store.restore('z', picr.Pin(1, False, 1), 1):
        raise RuntimeError('restore z')
    picr.save_pin_store(sys.argv[3], store)
else:
    raise SystemExit('bad mode')
EOF

echo "building Rust and Go parity helpers"
(
  cd "$WORK/rust"
  CARGO_TARGET_DIR="$WORK/target" cargo build --quiet --offline
)
cp "$WORK/target/debug/picr-pin-parity" "$WORK/bin/rust-parity"
(
  cd "$WORK/go"
  GOWORK=off go build -o "$WORK/bin/go-parity" .
)

rust_write() { "$WORK/bin/rust-parity" write "$1"; }
rust_copy() { "$WORK/bin/rust-parity" copy "$1" "$2"; }
go_write() { "$WORK/bin/go-parity" write "$1"; }
go_copy() { "$WORK/bin/go-parity" copy "$1" "$2"; }
js_write() { node "$WORK/js.mjs" write "$1"; }
js_copy() { node "$WORK/js.mjs" copy "$1" "$2"; }
py_write() { python3 "$WORK/py.py" write "$1"; }
py_copy() { python3 "$WORK/py.py" copy "$1" "$2"; }

languages=(rust go js py)
for language in "${languages[@]}"; do
  "${language}_write" "$WORK/out/$language.bin"
done

for reader in "${languages[@]}"; do
  for writer in "${languages[@]}"; do
    "${reader}_copy" "$WORK/out/$writer.bin" "$WORK/out/$reader-from-$writer.bin"
  done
done

reference=$(sha256sum "$WORK/out/rust.bin" | awk '{print $1}')
vector_reference=$(python3 - "$ROOT/tests/vectors/pin_snapshot.json" <<'PY'
import hashlib
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    vectors = json.load(file)
case = next(
    entry for entry in vectors["positive"] if entry["name"] == "seven-record-mixed"
)
print(hashlib.sha256(bytes.fromhex(case["hex"])).hexdigest())
PY
)
if [[ "$reference" != "$vector_reference" ]]; then
  echo "fixture mismatch: generated sha256=$reference vector sha256=$vector_reference" >&2
  exit 1
fi
failures=0
count=0
for file in "$WORK"/out/*.bin; do
  count=$((count + 1))
  hash=$(sha256sum "$file" | awk '{print $1}')
  if [[ "$hash" != "$reference" ]]; then
    echo "mismatch: $(basename "$file") sha256=$hash expected=$reference" >&2
    failures=$((failures + 1))
  fi
done

if [[ $count -ne 20 ]]; then
  echo "expected 20 parity outputs (4 writers + 16 reader/writer copies), got $count" >&2
  exit 1
fi
if [[ $failures -ne 0 ]]; then
  echo "pin snapshot parity failed: $failures mismatches" >&2
  exit 1
fi

echo "pin snapshot parity: 20/20 outputs identical"
echo "sha256: $reference (matches seven-record-mixed vector)"

python3 "$ROOT/tools/check_pin_snapshot_files.py" "$WORK"
