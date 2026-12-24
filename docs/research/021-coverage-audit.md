# 021. Coverage audit of 14 December 2026

This audit compared the claims in the threat model, the testing page and the
libp2p adapters with the tests of that day. It found three gaps and closed
them. The numbers are historical: the checks ran at
`d0a3db5c53b9fde8ed2eb409f2950b16556f2fa8`. The [testing page](../testing.md)
describes the tests of today. Names of functions and errors are the current
ones.

## Gap 1: unobservable evidence and the binding latch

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

## Gap 2: failed offer verification must precede pin evaluation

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
Noise, and asserts `OfferVerificationError`, connection close, zero
`after_handshake` calls, and an unchanged pin.

Mutation proof: `impl/picr-libp2p-py/picr_libp2p/adapter.py` was
temporarily changed to swallow `OfferVerificationError` and continue as
unbound. Exact check:

```sh
(cd impl/picr-libp2p-py && python3 -m unittest tests.test_adapter.AdapterTest.test_picr_offers_mismatch_aborts_before_pin_store -v)
```

Result: exit 1. The mutated adapter raised `RefusedError` with
`SuiteWeakened` and `BindingLost` instead of the required verification
failure. The exact original file bytes were restored before the matrix
run.

## Gap 3: refusal must not reach an application handler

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

## CI-equivalent verification at the input head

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
