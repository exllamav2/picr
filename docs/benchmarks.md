# PICR core benchmarks

Microbenchmarks for `picr-core`, the pure logic crate behind PICR offers,
negotiation checks, and the per-peer pin store. The benchmark is a cargo
example with no dependencies beyond `std`.

## How to run

From the `impl/` workspace directory:

```text
cargo run --release -p picr-core --example bench
```

Source: [bench.rs](../impl/picr-core/examples/bench.rs)

Measured on 2026-12-10 on a single machine:

- CPU: AMD Ryzen 5 5600X 6-Core Processor
- rustc: 1.100.1 (20ddd0171 2026-11-25)
- Timer: `std::time::Instant`, 9 timed repetitions per measurement,
  reported value is the median nanoseconds per operation, after warmup.

These are historical measurements. The current store also tracks
`last_suite` and refuses learned weakening by default. Rerun the
benchmarks before using these figures to size a deployment.

## Results

### Offer encode and decode

| suites per offer | encode (ns/op) | decode (ns/op) |
|-----------------:|---------------:|---------------:|
| 1                |            17.0 |            16.3 |
| 4                |            19.1 |            20.7 |
| 16               |            76.4 |            83.7 |

Both `Offer::encode` and `Offer::decode` call `validate`. For each suite
it searches the preceding ids for duplicates, so the worst-case cost
is quadratic in the suite count. Encoding allocates a byte vector and
decoding allocates the suite list. The timings include validation.

### Negotiation check

| operation | ns/op |
|-----------|------:|
| `verify`, 3 suites per offer, `SuiteRegistry::standard()` | 19.6 |

`verify` validates both offers and scans the initiator's suite list for
the first mutual suite that meets both floors. `verify_as` does the same
work plus one branch on the local role.

### PinStore::observe

Store pre-filled with pins at PQ level 3 with binding set. Sessions are
authenticated and report a known suite.

| scenario | 1k peers (ns/op) | 100k peers (ns/op) |
|----------|-----------------:|-------------------:|
| new peer (insert + Raised/BindingPinned events) | 117.8 | 109.1 |
| known peer, live pin (accept, no events) | 62.0 | 61.6 |
| known peer, SuiteWeakened + BindingLost events | 38.5 | 38.1 |

Each repetition inserts 2,000 new peers. Timings include the lookup,
insertion, audit events and any map growth.

### Capacity edge (default capacity 100,000)

Each sample is a single `observe`, not a batch. When the store is full,
`learn` runs `purge` before deciding whether the new peer can be
pinned. The store keeps a conservative lower bound on the earliest
time any record can go stale and skips the O(n) scan before that time.
The bound is not raised when a record is refreshed, so a scan can still
run and find nothing. Each scan recomputes the bound exactly from the
records that remain, so after a scan that finds nothing, the next one
cannot run before the earliest real expiry.

| store state | ns per observe |
|-------------|---------------:|
| full, all records stale (purge removes all, then insert) | 2,116,600 |
| full, none stale (no scan, StoreFull event) | 360 |

A purge visits the store and appends one `Expired` event per removed
record. For 100,000 stale pins the Rust result holds 100,000 expiry
events in a vector. The table measures elapsed time, not allocation count.

Before the bound was added, the "none stale" row cost about 128,000 ns:
every handshake from a new peer rescanned the whole full store and
found nothing. A peer that could fill the store (see "Filling the
store" in `spec/draft-v0.2.md` section 9) could make every later new
peer pay that cost.

### Memory per stored pin

Key type used: `[u8; 32]` (a stand-in for a peer ID hash).

- `size_of::<Key>()` = 32, `size_of::<Pin>()` = 16,
  `size_of::<(Key, Pin)>()` = 48 bytes.
- Rough estimate: about 56 bytes per peer in the `HashMap` (control
  byte plus roughly 12.5% load factor slack). This is an estimate, not a
  measurement.
- Measured `VmRSS` growth filling 100k peers: about 65 bytes per peer
  (2,547,712 -> 9,097,216 bytes), read from `/proc/self/status` before
  and after. The measured figure includes allocator rounding and page
  granularity, so it is a little above the estimate.

## Scope of the measurements

The benchmarks time individual core operations. They exclude the
transport handshake, key exchange, snapshot I/O and application logging.

## Caveats

- Single machine, single run conditions; numbers will differ across
  CPUs, cores, and load. Treat them as order-of-magnitude guidance.
- `std::time::Instant` has finite resolution and the ops are short, so
  per-rep totals are divided by iteration count; sub-20 ns figures are
  close to timer noise.
- A capacity purge that does run is O(n) in the number of stored peers
  and runs inside `observe`. At the default 100k capacity with every
  record stale it costs about 2 ms, and it varied between runs here. A
  host that cannot tolerate that pause on one handshake should size
  `capacity` for its peer count.
- The "new peer" timing includes any `HashMap` growth in the timed loop.
- Memory figures are Linux `/proc` RSS on this machine; other platforms
  and allocators will differ.

## Go port

`impl/picr-go` is a Go port of `picr-core`. Its benchmarks are Go
tests in [bench_test.go](../impl/picr-go/bench_test.go) and mirror the
scenarios above. Two mechanical differences: Go benchmarks have no
fixed iteration count, so the new peer case `Reset`s each batch of
inserted keys outside the timed region to hold the store at its
starting size, and the "full, all stale" case reports the median of 9
timed reps like the Rust bench while "full, none stale" runs as a
normal benchmark because the store state never changes. Reported
values are medians of 5 `-count` runs.

### How to run

From the `impl/picr-go` directory:

```text
go test -run '^$' -bench . -benchmem -count 5
```

Source: [bench_test.go](../impl/picr-go/bench_test.go)

Measured on 2026-12-11 on the same machine with the load average
under 1, with the Rust numbers in each table rerun in the same session
(`cargo run --release -p picr-core --example bench`) so both columns
share conditions. An earlier Go run taken while other builds were
running read several times slower; these numbers replace it.

- CPU: AMD Ryzen 5 5600X 6-Core Processor
- go: go1.27.4 linux/amd64; rustc 1.100.1
- Timer: the `testing` package clock, `-benchmem` for allocations.

### Offer encode and decode

| suites per offer | encode (ns/op, Rust / Go) | decode (ns/op, Rust / Go) | Go allocs/op, encode and decode |
|-----------------:|--------------------------:|--------------------------:|--------------------------------:|
| 1                |               16.9 / 12.4 |               16.4 / 14.7 |                               1 |
| 4                |               18.9 / 19.4 |               21.8 / 23.8 |                               1 |
| 16               |               75.5 / 77.0 |               87.4 / 88.1 |                               1 |

### Negotiation check

| operation | ns/op (Rust / Go) | Go allocs/op |
|-----------|------------------:|-------------:|
| `Verify`, 3 suites per offer, `StandardRegistry()` | 19.0 / 16.1 | 0 |

### PinStore.Observe

Same store setup as the Rust bench: pins at PQ level 3 with binding
set, sessions authenticated and reporting a known suite.

| scenario | 1k peers (ns/op, Rust / Go) | 100k peers (ns/op, Rust / Go) | Go allocs/op |
|----------|-----------------------------:|-------------------------------:|-------------:|
| new peer (insert + Raised/BindingPinned events) | 115.2 / 196.6 | 107.6 / 235.0 | 5 |
| known peer, live pin (accept, no events) | 60.6 / 60.5 | 59.5 / 61.3 | 0 |
| known peer, SuiteWeakened + BindingLost events | 39.4 / 156.5 | 38.3 / 144.6 | 7 |

### Capacity edge (default capacity 100,000)

| store state | ns per observe (Rust / Go) | Go allocs/op |
|-------------|---------------------------:|-------------:|
| full, all records stale (purge removes all, then insert) | 1,516,655 / 10,988,551 | 100,032 |
| full, none stale (no scan, StoreFull event) | 381 / 61 | 2 |

The Rust columns in this section are from the 2026-12-11 rerun, so they
differ slightly from the 2026-12-10 tables earlier in this file (for
example, the all stale row is 1,516,655 ns here and 2,116,600 ns in the
Capacity edge section). The Rust figure for the none stale row times one
observe per rep with `Instant`, so it includes the timer's own cost; the
Go figure is an amortized benchmark loop. Both runs used a full store whose
expiry bound allowed it to skip the scan.

### Memory per stored pin

Rust reports VmRSS growth of about 65 bytes per peer over 100k pins.
The Go benchmark reports `runtime.MemStats` HeapAlloc growth after a
GC on each side, which measures live heap rather than resident pages.

- Go heap growth filling 100k peers: about 73.5 bytes per peer.
