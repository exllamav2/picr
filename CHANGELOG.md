# Changelog

## Unreleased

Nothing on this branch has been released. The entries below describe what
`night-2026-12-11` adds on top of `main`; rehearsal-only integrations are
tracked in `docs/design/merge-plan.md` rather than in these release notes.

### Implementations

- Rust core: pin store keeps a lower bound on the earliest possible expiry and skips the stale record scan when nothing can be stale; benchmark example and `docs/benchmarks.md` record the numbers (58d0e9f)
- Rust core: `PinStore` derives `Clone` so the model check can backtrack without going through `restore()` (83a14ec)
- All four ports: `Pin.last_suite` records the suite that last vouched for the pin's level, and a `SuiteChanged { from }` audit event fires when a refreshing session brings a different known suite; a pin exported in the old shape without the field is still accepted and adopts one silently, with spec sections 7.3 and 7.5 documenting the event and restore shape (b0d6a86, 294ae0d, 5b6be13, 6786464)
- Python port: `impl/picr-py`, standard library only, Python 3.11 or newer; runs every JSON vector plus the Rust regression tests (a47420a)
- Python port: input validation matching Rust's types, then stricter role, bool, and bytes checks from review (9ba4301, 9ae3f82)
- Python port: same `no_stale_before` purge bound as the Rust store, with regression tests (f422d46)
- Go port: `impl/picr-go`, standard library only, Go 1.22 or newer; runs every shared JSON vector, has regression and fuzz tests, and replays the Rust differential traces (9fb0368)
- Go port: quadratic duplicate check in `Offer.Validate` instead of a map, plus benchmarks (250f9d8)
- TypeScript port: `impl/picr-js`, no dependencies, erasable syntax so Node 26 runs the `.ts` files directly; bigint times with Rust saturating arithmetic; every shared vector, regressions, validation, and 6000 random decode inputs (0aebe99)

### libp2p prototypes

- All four guards: protocol and TLS group mappings are checked both ways against the shared `tests/vectors/guard_mapping.json` oracle; the unsettled `/noise-mlkem768-hfs/0.2.0` and `/noise-mlkem768-hfs/0.3.0` ids now receive unknown suite credit instead of hybrid credit, while still authenticating peer identity where the transport does so (1ba78a0)
- Rust: `PicrHandle::with_observe_unguarded_transports` and `PicrHandle::observe_unknown_suite` add an opt in, default off QUIC observation path. libp2p-quic does not expose quinn's negotiated key exchange group, so Rust QUIC can only report unknown: it can enforce a floor or static pin but can never record hybrid evidence, and `tests/quic.rs` proves that refusal behaviour by construction rather than proving PQ detection (15dda6e)
- Rust: `impl/picr-libp2p-rs`, a prototype learned floor guard for rust-libp2p 0.57.1; maps the negotiated protocol id and, only for TLS over TCP, the rustls key exchange group to a suite, and calls `PinStore::observe` keyed by the authenticated `PeerId` before the muxer runs. QUIC is outside this entry and can only report unknown through the later opt in path (ddef88c)
- Go: `impl/picr-libp2p-go`, a prototype `sec.SecureTransport` wrapper for go-libp2p TLS and Noise; the TLS suite comes from `crypto/tls` `ConnectionState.CurveID`, a refusal fails the upgrade before the muxer, and audit events go to a bounded channel (22f58e6)
- Go: `NewGater` observes QUIC and WebTransport sessions at `InterceptUpgraded` from the quic-go negotiated group, refuses when the pin store refuses, and composes with one application gater; tests pin 0x11ec over real QUIC and WebTransport and refuse a forced X25519 QUIC reconnect (85c4e42)
- JavaScript: `impl/picr-libp2p-js`, a prototype `ConnectionEncrypter` wrapper for js-libp2p 3.5.6 Noise and TLS; a real TLS dial pins 0x11ec at level 3 and a later Noise session is refused with `SuiteWeakened` before the muxer; inbound TLS reports no suite on Node 26 (2268c72)
- Python: `impl/picr-libp2p-py`, a prototype py-libp2p downgrade guard with a `DowngradeGuard` pin store and a `GuardedUpgrader` that checks each upgraded connection before the muxer runs (020d5ae)
- Python: the guard adapter fails closed on malformed offers and TLS identity, and verifies the TLS `SignedKey` and cross checks the peer ID (00c54d2, 5485f88)
- Python: the guard observes py-libp2p QUIC sessions before stream dispatch, reading the group aioquic selected from its private key exchange methods; real hosts pin 0x11ec and refuse a server forced to X25519 (0b61a90)
- Interop harness: `tools/interop` connects the Go and Rust guards to each other over real TLS in both directions; stock Go and Rust TLS agree on X25519MLKEM768 and a later Noise only session is refused with `SuiteWeakened` (04b1a5d)

### Testing and verification

- Vectors: `tests/vectors/pin.json` (later 36 cases with audit metadata and multi record purges) and `standard_registry.json` covering every 16 bit suite id, plus two new negotiation vectors (55ed1e2, 7784fb8)
- Model check: a bounded exhaustive check of the pin store against an independent reference model from spec section 7; extended with restore, a backwards clock, a third peer, full audit event comparison, and exact dialer query comparison (83a14ec, e0d3a30, 9261e09)
- Differential: `gen_traces` generates random pin store, negotiation, and `Offer::decode` cases that the Python, Go, and TypeScript ports replay; compares full audit events, multi expiry purges, and times near `u64::MAX` with frequent backwards clock steps (1ac43d4, f422d46, f12a377)
- Fuzz: Go offer decoding fuzz test (12.5M executions, no panic) and 6000 random JS decode inputs that must round trip or raise `OfferError` (9fb0368, 0aebe99)
- CI: new jobs for the Python port, the Rust and Go libp2p prototypes, the Go port, the interop harness, and Node 26; `PICR_REQUIRE_ALL_REPLAYS=1` makes a skipped Go or JS replay fail the run (a47420a, ddef88c, 9fb0368, 22f58e6, 0aebe99, 04b1a5d, bd27178)

### Documentation and research notes

- Explainer: a five minute `docs/explainer.md` for readers coming from libp2p/specs#727, linked from the README (f958b75, cc7f7e8)
- Integration guide: `docs/integration-guide.md` with Rust and Python examples, common mistakes, a host checklist, and per stack rows for py-libp2p, go-libp2p, and js-libp2p (c1c2bb2, f1ae8b8, d21c6b1)
- Research notes: 012 rust-libp2p integration sketch (2860e7c), 013 open questions as proposals (a3a2423), 014 go-libp2p integration (2550bf8), 015 js-libp2p integration (05e9907), 016 py-libp2p QUIC (0b61a90)
- Spec: section 10 points at the JSON vectors and both ports (8642baf); section 9 gains a SHOULD for skipping the stale scan (58d0e9f); ports listed in section 10 (9fb0368, 0aebe99)
- Benchmarks: `docs/benchmarks.md` records Rust numbers (58d0e9f) and Go numbers beside a same session Rust rerun (66289fe)

### Fixes from reviews

- Go port: clone `LastSuite` at the pin-store boundary so mutating a `Restore` input or a `Pin`/`Pins` export cannot rewrite live state through `*SuiteID` aliasing
- Rust and Python cores/libp2p guards: regression coverage proves pin restore, getter, and export boundaries expose no mutable store state
- JavaScript core/libp2p guard: regression coverage proves pin restore, getter, and export boundaries copy records before callers can mutate them
- Documentation errors found in review: explainer multistream-select and `verify_as` description, conservative purge bound wording, `u16::from` for `NamedGroup`, stale test and vector lists, `DialAdvice` return type, and the v0.1 vector mapping (25f4815, b057462)
- Python guard: fail closed on TLS identity and malformed offers instead of coercing them into a verified binding (00c54d2)
- Python port: validate inputs the way Rust's types do, then reject invalid roles, non bool `is_hybrid`, and non bytes offers (9ba4301, 9ae3f82)
- Review 4: differential test compares full audit events and u64 edge times, model check compares audit events and exact dialer queries, `pin.json` gains audit metadata and multi record purge cases, note 013 corrects BP-C-TLS1 and Q1, and the BP-C-TLS1 responder needs a combined listener (f12a377, 9261e09, 7784fb8, 627e451, fd1b038)
- Review 5: Go `NewPinStore` rejects float and complex keys, Python replays require all fields, `clear_static_pin` is tested in all three ports, and the model check compares `pin()`, `len()`, and `is_empty()` exactly (710b89e)
- Review 6: JS trace parser uses null prototype objects, CI must run every replay, Go replay fails on missing input fields, and JS rejects `-0`, checks offers before `actual`, and reads each caller field once (bd27178, 3faa8e2)
