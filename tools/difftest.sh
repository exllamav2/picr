#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "usage: $0 [seed-count] [cases-per-seed] [first-seed] [steps-per-random-case]" >&2
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    usage
    exit 0
fi
if (($# > 4)); then
    usage
    exit 2
fi

seed_count=${1:-50}
cases_per_seed=${2:-200}
first_seed=${3:-0}
step_args=()
if (($# == 4)); then
    step_args=(--steps "$4")
fi

if ! [[ "$seed_count" =~ ^[0-9]+$ ]] || ((seed_count == 0)); then
    echo "seed-count must be a positive integer" >&2
    usage
    exit 2
fi
if ! [[ "$cases_per_seed" =~ ^[0-9]+$ ]] || ((cases_per_seed == 0)); then
    echo "cases-per-seed must be a positive integer" >&2
    usage
    exit 2
fi
if ! [[ "$first_seed" =~ ^[0-9]+$ ]]; then
    echo "first-seed must be a nonnegative integer" >&2
    usage
    exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
impl="$root/impl"
pyroot="$impl/picr-py"
bin="${CARGO_TARGET_DIR:-$impl/target}/debug/examples/gen_traces"

echo "building gen_traces"
cargo build --manifest-path "$impl/Cargo.toml" -p picr-core --example gen_traces --quiet

if [[ ! -x "$bin" ]]; then
    echo "generator binary not found at $bin" >&2
    exit 1
fi

traces=$(mktemp -d "${TMPDIR:-/tmp}/picr-diff.XXXXXX")
cleanup() {
    status=$?
    if [[ $status -eq 0 && "${KEEP_DIFF_TRACES:-0}" != "1" ]]; then
        rm -rf "$traces"
    else
        echo "traces kept in $traces" >&2
    fi
}
trap cleanup EXIT

go_replay=0
gobin="$traces/picr-difftest"
if command -v go >/dev/null 2>&1; then
    echo "building picr-difftest"
    (cd "$root/impl/picr-go" && go build -o "$gobin" ./cmd/picr-difftest)
    go_replay=1
fi

# The JS port runs .ts files directly, which needs Node 26 or newer
# (see impl/picr-js/README.md). Older Node is skipped, not failed.
js_replay=0
if command -v node >/dev/null 2>&1; then
    node_major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
    if [[ "$node_major" =~ ^[0-9]+$ ]] && ((node_major >= 26)); then
        js_replay=1
    else
        echo "skipping js replay: node $node_major is older than 26" >&2
    fi
fi

# CI sets PICR_REQUIRE_ALL_REPLAYS=1 so a missing toolchain fails the
# run instead of silently dropping that port from the comparison.
if [[ "${PICR_REQUIRE_ALL_REPLAYS:-0}" == "1" ]] && ((go_replay == 0 || js_replay == 0)); then
    echo "PICR_REQUIRE_ALL_REPLAYS=1 but go replay=$go_replay js replay=$js_replay" >&2
    exit 1
fi

passing_seeds=0
failing_seeds=0
failed_seed_list=()
total_pin_cases=0
total_pin_steps=0
total_pin_ops=0
total_nego_expected=0
total_nego_verify=0
total_decode_cases=0
SECONDS=0

for ((offset = 0; offset < seed_count; offset++)); do
    seed=$((first_seed + offset))
    trace="$traces/seed-$seed.json"
    log="$traces/seed-$seed.log"

    "$bin" --seed "$seed" --cases "$cases_per_seed" --unobservable --properties "${step_args[@]}" >"$trace"
    counts=$(python3 "$root/tools/check_pin_trace.py" "$trace")
    read -r pin_cases pin_steps pin_ops nego_expected nego_verify decode_cases <<<"$counts"

    total_pin_cases=$((total_pin_cases + pin_cases))
    total_pin_steps=$((total_pin_steps + pin_steps))
    total_pin_ops=$((total_pin_ops + pin_ops))
    total_nego_expected=$((total_nego_expected + nego_expected))
    total_nego_verify=$((total_nego_verify + nego_verify))
    total_decode_cases=$((total_decode_cases + decode_cases))

    python_ok=0
    go_ok=1
    if (cd "$pyroot" && PICR_DIFF_TRACES="$trace" python3 tests/test_differential.py >"$log" 2>&1); then
        python_ok=1
    fi
    go_log="$traces/seed-$seed.go.log"
    if ((go_replay)); then
        go_ok=0
        if "$gobin" "$trace" >"$go_log" 2>&1; then
            go_ok=1
        fi
    fi
    js_ok=1
    js_log="$traces/seed-$seed.js.log"
    if ((js_replay)); then
        js_ok=0
        if node "$impl/picr-js/bin/difftest.ts" "$trace" >"$js_log" 2>&1; then
            js_ok=1
        fi
    fi

    if ((python_ok && go_ok && js_ok)); then
        echo "seed $seed: ok ($pin_cases cases, $pin_steps steps)"
        passing_seeds=$((passing_seeds + 1))
    else
        echo "seed $seed: FAILED" >&2
        if ((python_ok == 0)); then
            echo "python replay log:" >&2
            sed -n '1,120p' "$log" >&2
            echo "seed $seed: full python log is $log" >&2
        fi
        if ((go_replay && go_ok == 0)); then
            echo "go replay log:" >&2
            sed -n '1,120p' "$go_log" >&2
            echo "seed $seed: full go log is $go_log" >&2
        fi
        if ((js_replay && js_ok == 0)); then
            echo "js replay log:" >&2
            sed -n '1,120p' "$js_log" >&2
            echo "seed $seed: full js log is $js_log" >&2
        fi
        failing_seeds=$((failing_seeds + 1))
        failed_seed_list+=("$seed")
    fi
done

echo "summary"
echo "  seeds passed: $passing_seeds"
echo "  seeds failed: $failing_seeds"
echo "  pin cases: $total_pin_cases"
echo "  pin steps: $total_pin_steps"
echo "  pin operations excluding check_pins: $total_pin_ops"
echo "  nego expected cases: $total_nego_expected"
echo "  nego verify cases: $total_nego_verify"
echo "  offer decode cases: $total_decode_cases"
if ((go_replay)); then
    echo "  go replay: enabled"
fi
if ((js_replay)); then
    echo "  js replay: enabled"
fi
echo "  elapsed: ${SECONDS}s"

if ((failing_seeds > 0)); then
    echo "  failing seeds: ${failed_seed_list[*]}"
    exit 1
fi
