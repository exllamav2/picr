# Verification and adversarial testing

Status: public guide to the verification layers in this repository. The
machine-readable formats are documented in
[../tests/vectors/README.md](../tests/vectors/README.md); this note
explains the security invariants those formats protect and records the
non-obvious edge cases maintainers should preserve when changing the
implementations.

PICR's assurance comes from layering several independent checks:

| Layer | What it proves |
|---|---|
| Fixed conformance vectors | Exact cross-port behavior for offer encoding/decoding, negotiation, pin-store operations, audit events, persistence, and edge inputs. |
| Adversarial pin vectors | Hostile or unusual persistence/evidence sequences stay inside the documented trusted-storage and learned-pin semantics. |
| Guard-mapping vectors | Protocol ids, transport capability rows, TLS group names, and unknown inputs receive the same honest suite evidence in every guard. |
| Randomized differential traces | Python, Go, and TypeScript reproduce Rust behavior over generated pin-store, negotiation, and decode cases, including migrations, hostile imports, and transport-unobservable evidence. |
| Generative and model checking | Random or bounded-exhaustive operation sequences preserve state-machine invariants independent of any fixed vector list. |
| Negotiation check model | A separate Python model of the experimental check agrees with the shared vectors, and no tampering with the plaintext negotiation gives a wrong result for any combination of short protocol lists. |
| Live transport and MITM tests | Refusal happens at the documented integration point on real libp2p sessions, and the active downgrade demonstration distinguishes guard-off acceptance from guard-on refusal. |

A green implementation is not one that merely accepts the expected
sessions. Refusals, audit ordering, exact event metadata, deletion
effects, and persistence effects are all part of the oracle.

## Quick checks from the repository root

- `tools/check_docs.sh` checks local documentation links and the
  JavaScript guard's dependency table. Add `--examples` to compile or run
  the four [integration examples](integration-guide.md) with Rust, Go,
  Python and Node 26.
- `python3 tools/check_registry_parity.py` compares all four source
  registries with the shared table. `python3 tools/gen_iana_snapshot.py
  --check` checks MLKEM coverage against the saved IANA snapshot offline.
- `tools/check_pin_snapshot_parity.sh` compares the four writers and all
  sixteen writer/reader pairs with the same snapshot fixture.
- `tools/small_disk.sh <command>` runs a command with a full-disk playground
  of 64 KiB. The test that fills a disk during a save needs it, for example
  `../../tools/small_disk.sh go test -run FullDisk .` in
  `impl/picr-libp2p-go`. [Pin files](design/pin-files.md#tests) lists what
  each guard tests with its pin file.
- `tools/difftest.sh` replays Rust traces. Set `PICR_REQUIRE_ALL_REPLAYS=1`
  to require Go and Node as well as Python.
- `python3 -m unittest tools/test_negotiation_check.py` runs the model of the
  negotiation check. `tools/interop/run.sh` runs the check between the real
  libp2p stacks, with and without an attacker.
- `tools/mitm/run.sh` puts an attacker between real Go and Rust nodes. The
  JavaScript guard also has a check
  [in a browser](../tools/interop/README.md#browser-check).

## Pin-store persistence invariants

The fixed adversarial vectors and the generative harness pin these
rules across the cores:

- Capacity is never exceeded. `restore` never purges stale records;
  stale occupants count toward a new-peer capacity check, while
  same-peer replacement is allowed because occupancy does not increase.
  The insertion path in `observe` is the path that may purge stale
  occupants when full.
- `restore` is registry-free trusted storage. It validates the record
  shape and structural bounds it can check, but it cannot know whether
  `last_suite` is a real suite, whether it is consistent with the
  record level, or whether the record was written honestly. Forged
  `last_suite` data can mint or suppress audit, never a verdict.
- `restore` and the file readers keep `last_refreshed` as stored, also
  when it is ahead of the clock. Each core has a test that starts once in
  1970, saves, gets the right time and still refuses the weaker session.
- Old export shapes without `last_suite` remain acceptable. A missing
  suite trail is adopted silently by later qualifying evidence; an
  export/import round trip preserves a present suite trail exactly.
- Expiry and reset erase the whole record, including `last_suite`.
  After either deletion point the next accepted session starts a fresh
  trail rather than reporting continuity with the deleted suite.
- Audit order is observable. When one accepted session raises the
  level, newly pins the binding, and changes the suite, the order is
  `Raised`, `BindingPinned`, `SuiteChanged`.
- Audit emission and deletion are separate effects. A lazy `Expired`
  event on a refused session does not consume the stale record. An
  accepted session that consumes a stale record must replace it with
  exactly the fresh record implied by the state machine. Capacity-purge
  victims must actually be gone, and a record disappearing without an
  authorized deletion is a failure even if some audit event was
  emitted.
- Refused and unauthenticated observations leave per-peer pin state
  untouched. In particular, a refused downgrade cannot rewrite
  `last_suite`, refresh `last_refreshed`, consume expiry, or insert a
  new record.
- A record's level is monotone for its lifetime. It can decrease only
  after an authorized deletion or overwrite point: accepted stale
  replacement, capacity purge, reset, or restore overwrite.
- Expiry is inclusive: a session exactly `max_age` after
  `last_refreshed` expires the record. Backwards clocks are outside the
  host-obligation boundary, but tests still exercise skew so only
  invariants not dependent on monotonicity are asserted.
- Equal-timestamp same-level suite evidence is arrival ordered. The
  store does not invent a tie-breaker the spec does not define.
- Restoration, getters, and exports must not expose mutable aliases to
  live store state. This is especially important for languages with
  pointer or reference values: mutating caller input or exported state
  must not rewrite the stored suite trail without an audit event.

## Guard evidence invariants

Unknown, unobservable, and absent evidence must not be upgraded into
positive evidence:

- A protocol id or TLS group outside the registry is unknown evidence,
  not hybrid evidence. Unsettled hybrid Noise draft ids are therefore
  unknown until the specification and implementation ids settle.
- A reported but unknown or unmappable TLS key-exchange group is
  unknown evidence; it must not fall back to a common hybrid suite such
  as X25519MLKEM768. A runtime or transport class that cannot report the
  group is unobservable instead, with the learned-record boundary below.
- Nonzero global floors, static pins, and `on_unknown_suite=Refuse`
  each independently refuse unknown-suite evidence where they apply.
- An accepted unknown-suite session can consume an expired record. A
  refused unknown-suite session may report the expiry finding but must
  retain the stale record because refused evidence is non-mutating.
- Rust QUIC's default unobservable path (with an explicit opt-out) is not
  measured suite evidence.
  Global floors, static pins, and the unknown-suite action still apply,
  but learned-pin state is neither read nor written and unobservable
  evidence cannot mint `SuiteWeakened`, refresh a pin, or trigger lazy
  expiry.
- Transport capability rows are honest inventory. An `unguarded` row
  means the transport bypasses the guard, and an `unobservable` row means
  that the guard judges the session without knowing its suite. Neither is
  permission to guess a suite. Such transports must stay visible as
  coverage limits until they report the group that ran.

The highest-value failure mode is overstating unknown evidence as
hybrid evidence. It defeats floor and static-pin refusal and also
poisons learned-pin state with positive evidence the transport never
measured.

## Negotiation check invariants

The check of [spec/bp-c-libp2p.md](../spec/bp-c-libp2p.md) has the same shared
vectors in all four guards. Keep these properties when you change it:

- A refused check never reaches the pin store. It makes no pin, and the
  store's counters do not move.
- A verified check is not binding evidence. The learned floor still refuses a
  peer that truthfully dropped TLS.
- A peer that does not run the check is counted as absent. An error in the
  exchange is never counted as absent, and a connection that ends is never
  counted as a refusal.
- The listener answers before it checks, so that both peers can report the
  same reason.
- With an absent peer, the local muxer negotiation gets every byte that the
  exchange read, and the TLS state and the binding evidence of the session
  stay readable.
- The result does not depend on how the received bytes are split into reads.
- Each peer ends an exchange that stalls, at every point of it.

## Generative pin-store checking

`impl/picr-core/tests/pin_fuzz.rs` drives randomized sequences of
`observe`, `restore`, `reset`, and export/restore round trips. It
generates peer sets, known and unknown suites, absent suites, policy
fields, static pins, operation order, small capacities, and a clock
that can move backwards. The important invariant is that the model is
computed from the pre-operation store snapshot: audit omissions,
minted events, suppressed events, and state mutations are independent
failures.

The harness asserts exact event counts and fields for `Raised`,
`BindingPinned`, `SuiteChanged`, lazy `Expired`, purge `Expired`, and
`StoreFull`; capacity and floor monotonicity; exact restore acceptance
and effect; byte-identical non-mutation for refused or unauthenticated
observations; and lossless export/restore round trips. Counterexamples
should be minimized and then pinned as fixed vectors so every port can
replay them.

The Rust generative harness still uses observable sessions. Typed
unobservable evidence is covered by the Rust typed-vector runner, the
exhaustive model check, Rust guard tests, fixed cross-port pin vectors,
and the randomized differential corpus: `tools/difftest.sh` generates a
share of unobservable sessions and the Python, Go, and TypeScript
replayers all preserve the marker and exact `TransportUnobserved` audit
event.

## Mutation-testing lessons

Mutation testing is a supplement, not a release gate, but its survivor
analysis is useful when reviewing coverage:

- Shared vectors are strong at catching semantic mutations in
  observe/learn/restore and negotiation ordering. They have caught
  action-selection swaps, watermark direction mistakes, refresh-time
  inversion, expiry-boundary operand swaps, refresh/last-suite gate
  tightening, post-expiry policy changes, incorrect `Raised.from`
  values, floor-combination inversion, and inverted binding predicates.
- User-facing diagnostics and simple accessors need direct tests. Empty
  error `Display` bodies and a default-returning `PinStore::policy`
  accessor survived until explicit regression tests were added.
- Some syntactic mutants are behaviorally equivalent. For example,
  losing the purge watermark only makes the stale scan do more work
  because the scan re-evaluates each record; changing the purge removal
  count is currently dead arithmetic because no caller consumes it.
  Equivalent mutants should be documented rather than used to weaken
  assertions.
- Hand-written faults found gaps in the tests of the negotiation check. A Go
  version that lost the binding evidence of an absent peer, and one that left
  its own deadline on the connection, passed every test at first.
- Mutation coverage is scoped. A pin-store/negotiation mutation pass
  does not prove guard wiring, live transports, or non-Rust ports.
  Compile-killed mutants in a typed API are type-system evidence, not
  test evidence.


## 2026-12-14 coverage-hardening audit

The following counts and mutation results are historical. The checks ran at
`d0a3db5c53b9fde8ed2eb409f2950b16556f2fa8`. The audit compared the
claims in `docs/threat-model.md`, this document, and the libp2p adapter
documentation with the tests then present in Rust, Go, Python,
TypeScript, and the libp2p guards. Three concrete gaps were closed.

### Gap 1: unobservable evidence and the binding latch

The threat model says an unobservable session neither reads nor writes
the learned record. Existing shared cases covered level-only pins,
creation, static pins, global floors, unauthenticated input, and lazy
expiry, but no unobservable case pinned the `binding=true` latch or
queried `binding_expected` afterwards. The randomized cross-port
differential corpus also contained only observable sessions; its Go and
TypeScript replayers did not carry the optional typed marker through to
their pin stores.

Coverage added:

- `tests/vectors/pin.json` case
  `unobservable_preserves_binding_pin_and_query`: after a bound level 3
  pin, an unobservable session under strict weakening/binding-loss
  policy must be accepted with exactly `SuiteUnknown` then
  `TransportUnobserved`, while `required_pq_level=3`,
  `binding_expected=true`, and the complete pin record remain unchanged.
- `tools/difftest.sh` now generates with `--unobservable`; the Go and
  TypeScript replayers preserve `session.unobservable`, and the Go
  replay serializes `TransportUnobserved` exactly. Case zero of every
  generated seed is the deterministic differential edge case
  `unobservable_binding_boundary`, which replays the same strict bound-pin
  scenario through the shared operation format.

Mutation proof: `impl/picr-py/picr/pin.py` was temporarily changed from
`if s.unobservable:` to `if False:`, treating unobservable evidence as
measured input. Exact check:

```sh
(cd impl/picr-py && python3 -m unittest tests.test_pin_vectors.PinVectors.test_cases -v)
```

Result: exit 1. The new case failed at the unobservable observe step
with `Refuse != Accept`; other unobservable cases also failed. The exact
original file bytes were restored before the matrix run.

### Gap 2: failed offer verification must precede pin evaluation

The specification says the pin-store question is asked after `verify`
passes. The py-libp2p adapter had a mismatch test that asserted closure,
but no test proved that a well-formed adversarial mismatch aborts before
`PinStore.observe` is evaluated. That distinction matters for a victim
with an existing strict pin: evaluating the pin store first would emit
or act on `SuiteWeakened`/`BindingLost` even though verification had
already failed.

Coverage added:
`impl/picr-libp2p-py/tests/test_adapter.py` now installs a recording
guard, restores a strict bound level 3 victim pin, presents well-formed
offers that imply hybrid Noise while the transport reports classical
Noise, and asserts `OfferVerificationFailed`, connection close, zero
`after_handshake` calls, and an unchanged pin.

Mutation proof: `impl/picr-libp2p-py/picr_libp2p/adapter.py` was
temporarily changed to swallow `OfferVerificationFailed` and continue as
unbound. Exact check:

```sh
(cd impl/picr-libp2p-py && python3 -m unittest tests.test_adapter.AdapterTest.test_picr_offers_mismatch_aborts_before_pin_store -v)
```

Result: exit 1. The mutated adapter raised `DowngradeRefused` with
`SuiteWeakened` and `BindingLost` instead of the required verification
failure. The exact original file bytes were restored before the matrix
run.

### Gap 3: refusal must not reach an application handler

The threat model claims TCP-style refusal happens before muxer or
application use. Existing live tests asserted dial failure, audit
events, pin preservation, and eventual connection close, but no test in
any guard registered an application protocol handler and attempted to
use that handler after the downgrade.

Coverage added:
`impl/picr-libp2p-js/test/integration.test.ts` now performs a real TLS
hybrid first contact, replaces the peer with a Noise-only listener,
registers `/picr-refusal-probe/1.0.0`, and attempts `dialProtocol`. The
test requires the PICR `EncryptionFailedError`, zero handler calls, a
preserved level 3 pin, and no remaining connection on either side.

Mutation proof: `impl/picr-libp2p-js/src/encrypter.ts` was temporarily
changed so the `Verdict.Refuse` branch was ignored and the secured
connection was returned. Exact check:

```sh
(cd impl/picr-libp2p-js && node --test --test-name-pattern='never reaches an application protocol handler' test/integration.test.ts)
```

Result: exit 1. The application protocol was opened and the handler was
called once. The exact original file bytes were restored before the
matrix run.

### CI-equivalent verification at the input head

The full local workflow equivalent ran in an independent `--no-hardlinks`
detached clone at `d0a3db5c53b9fde8ed2eb409f2950b16556f2fa8`. It mirrored
every `run` step in `.github/workflows/ci.yml`, in the workflow's working
directories. Result: **28/28 workflow `run` steps passed, 0 failures**.

- Documentation: `../tools/check_docs.sh` from `impl` passed with 35
  relative links across 50 files.
- Rust core: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and `cargo run -p picr-demo` passed. Key Rust
  results included 33/33 regressions and 58/58 vector tests. `cargo test
  -p picr-core -- --ignored --list` passed.
- Differential test: `PICR_REQUIRE_ALL_REPLAYS=1 ../tools/difftest.sh 20
  200` passed 20/20 seeds, 4,000 pin cases, 60,932 pin steps, 4,000
  negotiation-expected cases, 4,000 negotiation-verify cases, and 4,000
  offer-decode case groups, with Go and JavaScript replay enabled. The
  deterministic generated corpus contained 1,640 unobservable input
  sessions out of 32,649 input sessions, including the scripted boundary
  case in each of the 20 seeds.
- Python: in both the 3.11 and 3.x lanes, core
  `python -m unittest discover -s tests -v` ran 124 tests with `OK
  (skipped=1)`; guard `python -m unittest discover -s tests -v` ran 61
  tests with `OK (skipped=7)`. The skips are the known optional
  dependency fixtures in these limited lanes.
- Go core: `test -z "$(gofmt -l .)"`, `go vet ./...`, and `go test
  ./...` passed. `go test -run='^$' -fuzz=FuzzDecodeOffer
  -fuzztime=30s` completed 6,329,250 executions in 30 seconds with no
  failure.
- JavaScript core: `node --test` passed 531/531.
- Go libp2p guard: `test -z "$(gofmt -l .)"`, `go vet ./...`, and `go
  test -race ./...` passed.
- JavaScript libp2p guard: `npm ci --ignore-scripts`,
  `npx tsc -p tsconfig.json --noEmit`, and `node --test` passed; the
  test run was 25/25.
- Interop job: `python3 -m unittest tools/mitm/test_decode_robustness.py
  -v` passed 10/10; `tools/interop/run.sh` ended with `all interop
  checks passed`; `tools/mitm/run.sh` passed 68/68 cases, including both
  guard-off acceptance versus guard-on refusal contrasts.
- rust-libp2p guard: `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, and `cargo test` passed;
  test groups included 14/14 library tests, 4/4 QUIC tests, and 4/4 TCP
  tests.

## Maintenance rule

Do not fix a failing implementation by deleting or weakening its
negative case, unknown-input case, exact audit expectation, or exact
state expectation. If behavior intentionally changes, first update the
spec or design decision, then update the shared oracle and every
runner in the same change. For guard behavior, preserve the distinction
between measured evidence, unknown evidence, unobservable evidence, and
transports with no guard coverage.
