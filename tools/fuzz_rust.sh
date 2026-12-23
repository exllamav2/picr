#!/usr/bin/env bash
set -euo pipefail

if (($# < 1)); then
    echo "usage: $0 <offer|pin_snapshot|bp_t_noise> [libfuzzer arguments]" >&2
    exit 2
fi

target=$1
shift

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
case "$target" in
    offer|pin_snapshot|bp_t_noise) ;;
    *)
        echo "unknown Rust fuzz target $target" >&2
        exit 2
        ;;
esac

src="$root/fuzz/rust/$target/fuzz.rs"
if [[ ! -f "$src" ]]; then
    echo "missing Rust fuzz target source $src" >&2
    exit 1
fi

work=${PICR_FUZZ_BUILD_DIR:-${TMPDIR:-/tmp}/picr-rust-fuzz-build}
run_root=${PICR_FUZZ_RUN_ROOT:-$work/run}
mkdir -p "$work" "$run_root"

rustflags=(
    --edition=2024
    -C opt-level=2
    -C debug-assertions
    -C overflow-checks
    -C embed-bitcode=no
    -C passes=sancov-module
    -C llvm-args=-sanitizer-coverage-level=4
    -C llvm-args=-sanitizer-coverage-inline-8bit-counters=1
    -C llvm-args=-sanitizer-coverage-pc-table=1
)

rustc "${rustflags[@]}" --crate-type rlib --crate-name picr_core \
    "$root/impl/picr-core/src/lib.rs" -o "$work/libpicr_core.rlib"
rustc "${rustflags[@]}" --crate-type staticlib --crate-name "picr_fuzz_$target" \
    "$src" --extern picr_core="$work/libpicr_core.rlib" \
    -o "$work/libpicr_fuzz_$target.a"

runtime_dir=$(clang++ -print-runtime-dir)
runtime="$runtime_dir/libclang_rt.fuzzer.a"
if [[ ! -f "$runtime" ]]; then
    echo "libFuzzer runtime not found at $runtime" >&2
    exit 1
fi

binary="$work/picr-fuzz-$target"
clang++ -o "$binary" "$runtime" "$work/libpicr_fuzz_$target.a" \
    -lpthread -ldl -lm -lrt -lutil

corpus="$run_root/corpus/$target"
artifacts="$run_root/artifacts/$target"
mkdir -p "$corpus" "$artifacts"
if [[ -d "$root/fuzz/rust/corpus/$target" ]]; then
    cp "$root/fuzz/rust/corpus/$target"/* "$corpus"/ 2>/dev/null || true
fi

exec "$binary" "$corpus" "-artifact_prefix=$artifacts/" \
    "-rss_limit_mb=${PICR_FUZZ_RSS_LIMIT_MB:-2048}" "$@"
