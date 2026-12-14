# Changelog

## Unreleased

Nothing on this branch has been released. The entries below describe the
content on this branch: `night-2026-12-11`, the rehearsal-only branches
integrated into `merge-rehearsal`, and subsequent release-readiness and
differential-test hardening. `docs/design/merge-plan.md` records the exact
rehearsal branch topology and merge order. Parenthesized hashes are
development provenance; for content that entered through the rewritten
rehearsal line, they identify the original commits rather than ancestors
of this branch. Where the implementation is ahead of the spec draft, the
entry says so explicitly.

### Implementations

- All four cores: the reference pin policy now defaults `on_weakened` to
  `Refuse` for a live learned pin, while unknown-suite and binding-loss
  findings remain log-only by default; each core has regression coverage
  for both the strict default and the explicit `Log` measurement opt-out
- Rust core: typed session evidence hardens the pin-store API ahead of the
  spec draft: `verify_binding`/`verify_binding_as` mint the only
  `VerifiedBinding` tokens, `AuthenticatedPeer` is the only way into the
  authenticated `PinStore::observe` path, and sessions are constructed as
  `Session::bound` or `Session::unbound` rather than by writing bare
  authentication/binding flags. Python, Go and TypeScript still expose the
  legacy fields; `impl/picr-core/MIGRATION.md` documents the translation
  (9c5b0f9, 2dde923, 7424add)
- Rust core: `Session::unobservable` and the `TransportUnobserved` audit
  event represent a transport class that cannot report what ran. Global
  floors and static pins still apply, but the learned record is neither
  read nor written, so unobservable evidence cannot mint `SuiteWeakened`,
  refresh a pin, or trigger lazy expiry. This is implementation/API
  hardening ahead of the spec draft, not yet normative spec language
  (16b01b0, 4a6b3ab, e96adb2, 66b98d3, a9510f1)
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
- Guard mapping oracle: TLS group rows now cover the TLS 1.3 brainpool groups and the remaining draft hybrid ids 0x11ea/0x11ef, include exact rustls-style secp-hybrid capitalization, pin near-miss protocol/group spellings as unknown, and add an honest WebTransport capability row; the JavaScript name table is conformance-checked against those rows. These rows improve audit precision only: suites absent from the standard registry still receive no PQ credit
- Rust: `PicrHandle::with_observe_unguarded_transports` and `PicrHandle::observe_unknown_suite` add an opt in, default off QUIC observation path. libp2p-quic does not expose quinn's negotiated key exchange group, so the path observes each QUIC session as `Session::unobservable`: a floor or static pin can still refuse it, the audit trail carries `SuiteUnknown` plus `TransportUnobserved`, and the learned record is neither read nor written. `impl/picr-libp2p-rs/tests/quic.rs` proves that refusal and non-evidence behaviour by construction rather than claiming PQ detection (15dda6e, 8f7c620)
- Rust: `impl/picr-libp2p-rs`, a prototype learned floor guard for rust-libp2p 0.57.1; maps the negotiated protocol id and, only for TLS over TCP, the rustls key exchange group to a suite, and calls `PinStore::observe` keyed by the authenticated `PeerId` before the muxer runs. QUIC is outside this entry and uses the later opt in unobservable path (ddef88c)
- Go: `impl/picr-libp2p-go`, a prototype `sec.SecureTransport` wrapper for go-libp2p TLS and Noise; the TLS suite comes from `crypto/tls` `ConnectionState.CurveID`, a refusal fails the upgrade before the muxer, and audit events go to a bounded channel (22f58e6)
- Go: `NewGater` observes QUIC and WebTransport sessions at `InterceptUpgraded` from the quic-go negotiated group, refuses when the pin store refuses, and composes with one application gater; tests pin 0x11ec over real QUIC and WebTransport and refuse a forced X25519 QUIC reconnect (85c4e42)
- JavaScript: `impl/picr-libp2p-js`, a prototype `ConnectionEncrypter` wrapper for js-libp2p 3.5.6 Noise and TLS; a real TLS dial pins 0x11ec at level 3 and a later Noise session is refused with `SuiteWeakened` before the muxer; inbound TLS reports no suite on Node 26 (2268c72)
- Python: `impl/picr-libp2p-py`, a prototype py-libp2p downgrade guard with a `DowngradeGuard` pin store and a `GuardedUpgrader` that checks each upgraded connection before the muxer runs (020d5ae)
- Python: the guard adapter fails closed on malformed offers and TLS identity, and verifies the TLS `SignedKey` and cross checks the peer ID (00c54d2, 5485f88)
- Python: the guard observes py-libp2p QUIC sessions before stream dispatch, reading the group aioquic selected from its private key exchange methods; real hosts pin 0x11ec and refuse a server forced to X25519 (0b61a90)
- Interop harness: `tools/interop` connects the Go and Rust guards to each other over real TLS in both directions; stock Go and Rust TLS agree on X25519MLKEM768 and a later Noise only session is refused with `SuiteWeakened` (04b1a5d)
- Interop helpers: `auto`/`both` mode registers TLS preferred with Noise fallback, records completed-session suite evidence even when level 0 produces no audit event, and uses exit 2 as the documented PICR refusal result
- Active MITM demonstration: `tools/mitm` terminates outer multistream-select independently on both loopback sides, rejects TLS with `na`, forces end-to-end Noise fallback, and proves that restored level-3 TLS pins produce `SuiteWeakened{pinned:3,actual:0}` plus refusal before muxer use in both Rust/Go directions; a TLS ClientHello rewrite ships only as a negative transcript-integrity proof, while first-contact Noise and a classical-only control document the TOFU/false-positive boundary

### Testing and verification

- MITM reproduction: the root README and adoption quickstart now have an exact active-downgrade reproduction section, and `tools/mitm/reproduce.sh` is the canonical no-argument one-command entry point for the same 68-case acceptance matrix run by CI. The strip matrix explicitly contrasts enforcement off (`on_weakened=log`, downgrade accepted with the finding logged) with enforcement on (`on_weakened=refuse`, downgrade refused), and machine-readable `guard_contrast` assertions check that contrast in both directions
- Interop harness: successful TLS helper shutdown is synchronized by a listener-written registration marker. The dialer keeps the connection open until the marker appears, so a fast dialer cannot race the listener's registration even on a loaded CI runner; manual helper use without the marker retains the older close wait fallback
- MITM harness: `tools/mitm/run.sh` runs 20 direct controls per direction, both proxied strip directions, TLS tamper negative proofs, first-contact-under-MITM checks, and 20 classical-only controls with machine-readable assertions in `tools/mitm/out/results.json`; CI runs it immediately after the existing interop harness
- MITM decode hardening: TLS ClientHello and multistream frame parsing now fail closed with typed, machine-readable errors; 67 fixed vectors plus deterministic truncation/mutation fuzzing cover malformed, truncated, oversized, and hybrid key-share boundary inputs, and CI runs the oracle before the interop/MITM harnesses
- Decoder vectors: the offer decoder gains exact negative cases for version zero, a missing count byte, a missing subsequent suite, and non-adjacent duplicates; the MITM decoders now reject non-minimal multistream varints, duplicate TLS supported groups, and key shares that violate supported-group preference order, while preserving an empty `client_shares` HelloRetryRequest signal instead of deleting it
- Vectors: negotiation verification gains a hybrid-offer/X25519-actual mismatch oracle, and pin-store vectors gain strict refusal preserving level/`last_suite`/`last_refreshed` plus a same-level `SuiteChanged` audit-only oracle, all replayed by the four cores
- Vectors: pin-store known answers add equal-level pinned-suite migration, nonzero lower-PQ weakening with strict refusal, truncated evidence that cannot satisfy binding or refresh, idempotent replayed evidence, and same-timestamp reordered evidence; all are replayed by the Rust and Go ports and by the existing Python/TypeScript runners
- Vectors: pin-store known answers add complete ordered audit when multiple strict refusals coincide, repeated refused-evidence replay without mutation, binding-order-dependent strict outcomes, and equal-time same-level suite-trail ties
- Vectors: `tests/vectors/pin.json` gained audit metadata, multi-record purge cases, and later `last_suite`/`SuiteChanged` cases; `tests/vectors/standard_registry.json` covers every 16 bit suite id, plus two negotiation vector files (55ed1e2, 7784fb8)
- Adversarial vectors: `tests/vectors/pin_adversarial.json` adds 18 cross-port cases for restore trust boundaries, forged or missing `last_suite`, stale occupants, capacity, expiry/reset suite-trail erasure, ordering, backwards time, and refused sessions (e8201b8, 6e36761, c1454ac, 644e72d, 973950e)
- Rust pin fuzz: `impl/picr-core/tests/pin_fuzz.rs` generates 512 pin-store operation sequences per run and checks capacity, audit-field integrity, exact event counts, floor monotonicity, restore effects, round trips, and deletion effects; refused and unauthenticated observations must leave the pin map byte-identical (9d00f6b, 2451748, 2a8ce33)
- Mutation testing: a 150-mutant pass over `impl/picr-core/src/pin.rs` and `impl/picr-core/src/nego.rs` found three killable coverage gaps, now pinned by regression tests for diagnostic strings and the policy accessor; two remaining mutants are documented as behaviorally equivalent (e7424fb)
- Model check: a bounded exhaustive check of the pin store against an independent reference model from spec section 7; extended with restore, a backwards clock, a third peer, full audit event comparison, exact dialer query comparison, and unobservable evidence coverage (83a14ec, e0d3a30, 9261e09, e96adb2)
- Differential: `gen_traces` generates random pin store, negotiation, and `Offer::decode` cases that the Python, Go, and TypeScript ports replay; compares full audit events, multi expiry purges, and times near `u64::MAX` with frequent backwards clock steps (1ac43d4, f422d46, f12a377)
- Differential: generated pin cases now include export-restore migrations that compare the exact export, per-record restore results, post-migration probe verdict/events, and final store contents across all ports; hostile imports cover registry-unknown `last_suite`, level-inconsistent suite trails, already-stale records, and capacity overflow (fbe22d7)
- Differential: offer decode cases now carry byte-level mutation labels and cover multi-bit corruption, header truncation, suite-count inflation/deflation, valid non-numeric suite ordering, the exact 64-suite boundary, and both count-only and fully materialized 65/255-entry oversized inputs; Python, Go, and TypeScript compare exact accept/error results and decoded suite order
- Differential: every fifth generated pin and negotiation case is a scripted edge-value case. Pin edges compare exact constructor rejection for zero `max_age`/`capacity`, expiry one second before and exactly at the boundary across 0/1, u32, u53 (including lossy JavaScript Number territory above 2^53), and u64 endpoints, backwards clocks, one-record capacity behavior, floor levels 0/5, duplicate restore entries, empty and multi-kilobyte peer ids, and restore trust boundaries. Negotiation edges cover floor equality at levels 0/5, unknown 0x0000/0xffff suite ids, exact 64/65 suite counts, minimum PQ levels 6/255, duplicate boundary suites, and a verify-time mismatch at 0xffff
- Fuzz: Go offer decoding fuzz test (12.5M executions, no panic) and 6000 random JS decode inputs that must round trip or raise `OfferError` (9fb0368, 0aebe99)
- Guard hardening: all four guards pin unknown-suite floor, static-pin, policy-refusal, evidence, and expired-pin consumption/retention edges; Rust also proves an unreported TLS group is unknown rather than hybrid evidence (adf49f8, 546d9d5, 4a44969, f56129a, f6244d3, a7e63f7, 0f69de0, 4cf0e17, d58b639, 6f7255d, 5b201c9, 08d47b3, 2d05c4a)
- CI: new jobs for the Python port, the Rust and Go libp2p prototypes, the Go port, the interop harness, and Node 26; `PICR_REQUIRE_ALL_REPLAYS=1` makes a skipped Go or JS replay fail the run (a47420a, ddef88c, 9fb0368, 22f58e6, 0aebe99, 04b1a5d, bd27178)
- Documentation CI: `tools/check_docs.sh` validates relative Markdown links and anchors across the repository, and the `docs` CI job runs it (4535fb5)

### Documentation and research notes

- Default-enforcement decision: `docs/design/learned-pin-default-enforcement.md`
  records the narrow fail-closed default for live learned pins, its
  rationale, exact per-implementation refusal behavior, and the explicit
  log-only measurement opt-out
- Security documentation: `docs/threat-model.md` states the
  implementation-current attacker model, detection and non-detection
  claims, per-guard transport coverage, and security-critical host
  obligations; `SECURITY.md` records status, reporting guidance, and scope.
  The threat model now names the deployed guard semantics explicitly as
  detect-on-change/TOFU rather than first-contact downgrade detection
- Explainer: a five minute `docs/explainer.md` for readers coming from libp2p/specs#727, linked from the README (f958b75, cc7f7e8)
- Integration guide: `docs/integration-guide.md` with Rust, Python, and Go examples, common mistakes, a host checklist, and per stack rows for rust-libp2p, py-libp2p, go-libp2p, and js-libp2p (c1c2bb2, f1ae8b8, d21c6b1)
- Adoption quickstart: `docs/ADOPTION.md` gives libp2p and CometBFT-style persistent-peer systems a conservative integration and rollout path, including transport inventory, explicit enforcement-versus-measurement posture selection, persistence/clock obligations, and the current detection/non-detection boundary
- Research notes: 012 rust-libp2p integration sketch (2860e7c), 013 open questions as proposals (a3a2423), 014 go-libp2p integration (2550bf8), 015 js-libp2p integration (05e9907), 016 py-libp2p QUIC (0b61a90), 018 adversarial pin import review (e8201b8), 019 guard hardening audit (aff6d1b), 020 pin-store generative fuzzing (9d00f6b), and 021 core mutation testing (e7424fb)
- Design notes: `docs/design/typed-evidence-spec-draft.md` and `docs/design/typed-evidence-decision-packet.md` record the typed-evidence candidate semantics and open chair questions; `docs/design/merge-plan.md` records the integration rehearsal itself (a72b3b8, b0c0c6e)
- Spec: section 10 points at the JSON vectors and both ports (8642baf); section 9 gains a SHOULD for skipping the stale scan (58d0e9f); ports listed in section 10 (9fb0368, 0aebe99)
- Spec: pin-store restore and audit wording is pinned down: `restore` never purges stale records, stale occupants count toward a new-peer capacity check, same-peer replacement is allowed because occupancy does not increase, and a forged `last_suite` can mint or suppress audit but never a verdict (fc402c3)
- Benchmarks: `docs/benchmarks.md` records Rust numbers (58d0e9f) and Go numbers beside a same session Rust rerun (66289fe)

### Fixes from reviews

- Go port: clone `LastSuite` at the pin-store boundary so mutating a `Restore` input or a `Pin`/`Pins` export cannot rewrite live state through `*SuiteID` aliasing (2cd776f)
- Rust and Python cores/libp2p guards: regression coverage proves pin restore, getter, and export boundaries expose no mutable store state (7a53597)
- JavaScript core/libp2p guard: regression coverage proves pin restore, getter, and export boundaries copy records before callers can mutate them (7a53597)
- Documentation errors found in review: explainer multistream-select and `verify_as` description, conservative purge bound wording, `u16::from` for `NamedGroup`, stale test and vector lists, `DialAdvice` return type, and the v0.1 vector mapping (25f4815, b057462)
- Python guard: fail closed on TLS identity and malformed offers instead of coercing them into a verified binding (00c54d2)
- Python port: validate inputs the way Rust's types do, then reject invalid roles, non bool `is_hybrid`, and non bytes offers (9ba4301, 9ae3f82)
- Review 4: differential test compares full audit events and u64 edge times, model check compares audit events and exact dialer queries, `tests/vectors/pin.json` gains audit metadata and multi record purge cases, note 013 corrects BP-C-TLS1 and Q1, and the BP-C-TLS1 responder needs a combined listener (f12a377, 9261e09, 7784fb8, 627e451, fd1b038)
- Review 5: Go `NewPinStore` rejects float and complex keys, Python replays require all fields, `clear_static_pin` is tested in all three ports, and the model check compares `pin()`, `len()`, and `is_empty()` exactly (710b89e)
- Review 6: JS trace parser uses null prototype objects, CI must run every replay, Go replay fails on missing input fields, and JS rejects `-0`, checks offers before `actual`, and reads each caller field once (bd27178, 3faa8e2)
