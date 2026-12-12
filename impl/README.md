# impl/

Reference implementation of `spec/draft-v0.2.md`. Rust, no dependencies
in the core.

## picr-core

Pure logic: no cryptography, no I/O, time passed in by the caller. The
host transport carries the offers inside its authenticated handshake
(a binding profile, spec §6) and does the key exchange. The crate
answers two questions before the first application byte:

1. `verify(initiator_offer, responder_offer, actual_suite, &registry)`:
   did this handshake negotiate what both authenticated offers say it
   should have? This is the recompute-and-compare check from spec §5.
2. `PinStore::observe(&peer, &session, &registry)`: given the highest
   PQ level this authenticated peer has actually run with us, and whether
   it has bound its offer before, is this session weaker? Returns accept or refuse and the audit events
   to store. This is the pin store from spec §7 and docs/research/011.
   Before dialing, `required_pq_level` and `binding_expected` tell the
   dialer what to insist on.

Modules:

- `suite`: suite ids, which are IANA TLS Supported Groups codepoints,
  and the registry of their attributes (PQ level, hybrid or not).
  `SuiteRegistry::standard()` is the table to start from.
- `offer`: `Offer` with a strict, injective encoding and validation.
- `nego`: `expected`, `verify`, and `verify_as`, which takes this
  host's role and puts the two offers in the right order for it.
- `pin`: `PinStore`, `PinPolicy`, sessions, findings and audit events.

```
cargo test -p picr-core
```

Tests live in `picr-core/tests/`: `vectors.rs` (conformance cases from
the spec), `json_vectors.rs` (keeps `tests/vectors/*.json` in sync with
the code), `regressions.rs` (one test per bug found in review, so they
stay fixed), `properties.rs` (property tests with proptest) and
`model_check.rs` (bounded exhaustive check of the pin store against an
independent reference model).

## picr-demo

An in-process Noise handshake with a man in the middle, showing a
suite-stripping downgrade succeeding silently without PICR and being
caught with it. See `picr-demo/README.md`.

```
cargo run -p picr-demo
```

## picr-py

A Python port of `picr-core` (standard library only, Python 3.11 or
newer) for Python hosts such as py-libp2p. It runs the same JSON
vectors in `tests/vectors/` as the Rust crate. Rust stays the
reference: if the two disagree, Rust is right. See `picr-py/README.md`.

```
cd picr-py && python3 -m unittest discover -s tests
```

## picr-go

A Go port of `picr-core` (standard library only, Go 1.22 or newer) for
Go hosts such as go-libp2p, whose TLS already negotiates
X25519MLKEM768 by default. It runs the same JSON vectors, has a fuzz
test for offer decoding, and `tools/difftest.sh` replays the Rust
traces through it when `go` is on PATH. Rust stays the reference. See
`picr-go/README.md` and `docs/research/014-go-libp2p-integration.md`.

```
cd picr-go && go test ./...
```

## picr-js

A TypeScript port of `picr-core` with no dependencies, for js-libp2p
hosts. It uses erasable syntax only, so Node 26 or newer runs the
`.ts` files directly with no build step. Times are `bigint` with the
same saturating arithmetic as Rust. It runs the same JSON vectors, a
randomized decode test, and `tools/difftest.sh` replays the Rust traces
through it on Node 26 or newer. See `picr-js/README.md` and
`docs/research/015-js-libp2p-integration.md`.

```
cd picr-js && node --test
```

## picr-libp2p-go

A prototype go-libp2p security transport wrapper (its own Go module,
go-libp2p v0.52.0) built on `picr-go`. It reads the negotiated TLS
group from `crypto/tls` and feeds each Noise or TLS session to one
mutex guarded pin store keyed by peer ID. QUIC and WebTransport bypass
this wrapper, so a `ConnectionGater` observes them at
`InterceptUpgraded` instead. There is no per handshake binding yet; see
`picr-libp2p-go/README.md` and
`docs/research/014-go-libp2p-integration.md`.

## picr-libp2p-js

A prototype js-libp2p `ConnectionEncrypter` wrapper (js-libp2p 3.5.6)
built on `picr-js`. It wraps the stock Noise and TLS encrypters and
observes each authenticated session after the handshake and before the
muxer. Node 26 reports the TLS group only on the dialing side, so
inbound TLS sessions report no suite; see `picr-libp2p-js/README.md`
and `docs/research/015-js-libp2p-integration.md`.

```
cd picr-libp2p-js && npm ci && node --test
```

## picr-libp2p-py

A prototype downgrade guard for py-libp2p built on `picr-py`: it wraps
py-libp2p's security upgrade and feeds each authenticated session to a
pin store. Its README lists the hook points py-libp2p has today and
what is missing. See `picr-libp2p-py/README.md`.

## picr-libp2p-rs

A prototype rust-libp2p security upgrade wrapper (its own Cargo
workspace, libp2p 0.57.1) that feeds each Noise or TLS session to a pin
store keyed by `PeerId`. It reads the negotiated TLS group through
rustls. There is no per handshake binding yet; see
`picr-libp2p-rs/README.md` and `docs/research/012-rust-libp2p-integration.md`.
