# impl/

Reference implementation of `spec/draft-v0.2.md`. Rust, no dependencies
in the core.

## picr-core

The negotiation and pin logic takes time from the caller. Only the
optional snapshot helpers do file I/O. Run each command block below
from `impl/`. The
host transport carries the offers inside its authenticated handshake
(a binding profile, spec §6) and does the key exchange. The crate
answers two questions before the first application byte:

1. `verify_binding(initiator_offer, responder_offer, actual_suite,
   &registry)`: did this handshake negotiate what both authenticated
   offers say it should have? On success it returns a `VerifiedBinding`
   token. This is the recompute-and-compare check from spec §5. The
   caller MUST supply only offers authenticated by the handshake
   transcript (spec §5, R1); the binding check does not verify this.
2. `PinStore::observe(&authenticated_peer, &session, &registry)`: given
   the highest PQ level this authenticated peer has actually run with us,
   and whether it has bound its offer before, is this session weaker?
   Returns accept or refuse and the audit events to store. This is the
   pin store from spec §7 and docs/research/011. Before dialing,
   `required_pq_level` and `binding_expected` tell the dialer what to
   insist on.

Modules:

- `suite`: suite ids, which are IANA TLS Supported Groups codepoints,
  and the registry of their attributes (PQ level, hybrid or not).
  `SuiteRegistry::standard()` is the table to start from.
- `offer`: `Offer` with a strict, injective encoding and validation.
- `nego`: `expected`, `verify`, and `verify_as`, plus `verify_binding`
  and `verify_binding_as`. The `verify_binding` forms return the token
  used as pin store evidence.
- `pin`: `PinStore`, `PinPolicy`, typed session evidence, findings and
  audit events.
- `persist`: atomic PICRPINS v1 snapshots for `PinStore<String>`.

### Typed session evidence

`verify` and `verify_as` keep their old suite return type for callers
that only need the negotiation check. When the result will be fed to a
pin store, call `verify_binding` or `verify_binding_as` instead. These
are the only public producers of `VerifiedBinding`. `Session::bound`
requires that token, and the token carries the verified suite. A session
with a claimed binding but no suite, or with a suite the verifying
registry does not know, cannot be constructed when verification and
observation use the same registry. The pin store still checks its own
registry, so a token verified under a different registry is ineffective
when its suite is unknown there. Use `Session::unbound` for an allowed handshake without offers.
Abort on verification failure. Use `Session::unobservable` when the
transport class cannot report a suite.

Peer identity is typed separately. Transport adapter code calls
`AuthenticatedPeer::authenticate_with(&key, check)`, where `check` is the
transport's identity verification. The constructor borrows the key, so
the caller still has it when authentication fails. `PinStore::observe`
requires the resulting token. If the transport did not authenticate the
identity, call `PinStore::observe_unauthenticated` with the peer label.
That path applies global findings and neither reads nor writes per-peer
state, exactly as the old unauthenticated session path did. Neither token
carries connection freshness: use the `AuthenticatedPeer` and
`VerifiedBinding` values produced for the connection being observed.

Migration breakage is deliberate:

- old `Session` struct literals do not compile; use `Session::bound` or
  `Session::unbound`, or `Session::unobservable`
- `observe` no longer accepts a bare peer key; use an
  `AuthenticatedPeer` or `observe_unauthenticated`
- a legacy `binding_verified = true` input with no known suite has no
  typed migration, because `verify` could never produce it; treating it
  as unbound matches how the old logic decided findings and pin state

See `picr-core/MIGRATION.md` for the old-to-new call pairs.

```
cargo test -p picr-core
```

Tests live in `picr-core/tests/`: `picr-core/tests/vectors.rs`
(conformance cases from the spec), `picr-core/tests/json_vectors.rs`
(keeps `tests/vectors/*.json` in sync with the code),
`picr-core/tests/regressions.rs` (one test per bug found in review, so
they stay fixed), `picr-core/tests/properties.rs` (property tests with
proptest), `picr-core/tests/pin_adversarial.rs` and
`picr-core/tests/pin_fuzz.rs` (adversarial vectors and generative pin
store invariants), and `picr-core/tests/model_check.rs` (bounded
exhaustive check of the pin store against an independent reference
model).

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
`InterceptUpgraded` instead. Only the experimental `BindNoiseConstructor`
adds offer binding. See
`picr-libp2p-go/README.md` and
`docs/research/014-go-libp2p-integration.md`.

## picr-libp2p-js

An experimental js-libp2p `ConnectionEncrypter` wrapper (js-libp2p 3.5.6)
built on `picr-js`. It wraps the stock Noise and TLS encrypters and
observes each authenticated session after the handshake and before the
muxer. Node 26 reports the TLS group only on the dialing side, so
inbound TLS sessions are unobservable; see `picr-libp2p-js/README.md`
and `docs/research/015-js-libp2p-integration.md`.

```
cd picr-libp2p-js && npm ci --ignore-scripts && node --test
```

## picr-libp2p-py

An experimental downgrade guard for py-libp2p built on `picr-py`: it wraps
py-libp2p's security upgrade and feeds each authenticated session to a
pin store. Its README lists the hook points py-libp2p has today and
what is missing. See `picr-libp2p-py/README.md`.

## picr-libp2p-rs

A prototype rust-libp2p security upgrade wrapper (its own Cargo
workspace, libp2p 0.57.1) that feeds each Noise or TLS session to a pin
store keyed by `PeerId`. It reads the negotiated TLS group through
rustls. The experimental Noise codec has no transport hook. See
`picr-libp2p-rs/README.md` and `docs/research/012-rust-libp2p-integration.md`.
