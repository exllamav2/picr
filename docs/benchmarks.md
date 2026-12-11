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

## Results

### Offer encode and decode

| suites per offer | encode (ns/op) | decode (ns/op) |
|-----------------:|---------------:|---------------:|
| 1                |            17.0 |            16.3 |
| 4                |            19.1 |            20.7 |
| 16               |            76.4 |            83.7 |

Encoding allocates one `Vec` and writes fixed width fields; decoding
allocates one `Vec` for the suite list and runs a quadratic duplicate
check, which is why 16 suites costs noticeably more than 4. Real offers
carry a handful of suites, so expect the 4 suite row to be typical.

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

The new peer row is slower than a plain lookup because it inserts a
record and allocates the audit events. At 1k peers it is slightly slower
than at 100k because each rep adds 2000 fresh peers to a small map,
triggering HashMap growth inside the timed region; at 100k the map is
already large enough that the inserts do not resize it. Treat both
numbers as "insert plus lookup", roughly 50 to 70 ns above the accept
path.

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

The stale case is slow because the scan visits every record and builds
one `Expired` audit event per removed record, so 100k stale pins means
100k event allocations in one call. It happens at most once per expiry
wave, not on every handshake.

Before the bound was added, the "none stale" row cost about 128,000 ns:
every handshake from a new peer rescanned the whole full store and
found nothing. A peer that could fill the store (see spec section 9 on
store filling) could make every later new peer pay that cost.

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

## What this means for a libp2p host

The entire PICR check per handshake (offer decode, `verify`, one
`observe`) is on the order of 100 ns of CPU, which is negligible next to
the key exchange itself: an X25519 or ML-KEM operation costs orders of
magnitude more (roughly tens to hundreds of microseconds depending on
the primitive and implementation). Per peer, the pin store costs on the
order of 60 bytes, so 100k pinned peers is about 6 MB, again small
beside the rest of a libp2p host's per-peer state.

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
- The "new peer" timing includes occasional `HashMap` growth; steady
  state after warmup is closer to the accept path plus an insert.
- Memory figures are Linux `/proc` RSS on this machine; other platforms
  and allocators will differ.
