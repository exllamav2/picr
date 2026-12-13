# Pin-store generative harness (proptest)

Date: 2026-12-12. Branch: `research/pin-fuzz`, based on
`research/pin-adversarial` at `973950e`.

`impl/picr-core/tests/pin_fuzz.rs` is a proptest harness (512 cases per
run, ~0.4s) that drives `PinStore` through randomized sequences of
`observe`, `restore`, `reset` and export/restore round-trips. Peers,
suites, policy fields, per-peer static pins, operation order and a
clock random walk that may move backwards are all generated. Suite
choices cover level 0/1/3/5, hybrid and PQ-only, unknown ids (0xffff,
0x9999) and `None`. Capacity is drawn from 1..=4 (the peer count) so a
full store — and therefore the capacity purge and `StoreFull` paths —
is reachable in every run.

Typed-evidence merge note: the harness now mints `Session::bound` through
`verify_binding` when the generated binding flag accompanies a known
suite. A binding flag with a missing or unknown suite is not representable
in the typed API and becomes `Session::unbound`, exactly like the shared
JSON-vector translation. The generated sessions remain observable;
`Session::unobservable` is covered by the exhaustive model check, the
typed JSON-vector runner, and the Rust guard tests rather than by this
legacy operation shape.

## Invariants asserted

1. **Capacity**: `iter().count() <= policy.capacity` after every op.
2. **Audit-field integrity**: every event for the observed peer carries
   the session's `time`/`suite`/`binding_verified`; every event for any
   other peer is a purge maintenance event carrying none.
3. **`learn()` event contract**: `Raised`, `BindingPinned` and
   `SuiteChanged` are emitted exactly when a model computed from the
   pre-observe store snapshot implies them — correct counts, `from`
   levels equal to the stored record's level, `SuiteChanged.from`
   equal to the stored `last_suite`. This is the check that would catch
   a forged-`last_suite` audit suppression or a minted event.
4. **Maintenance-event counts and deletion effects** (added after
   swe-2-1's review): the model also predicts the events
   `learn()`/`purge()` emit outside the level events, and each is
   counted exactly —
   - one lazy `Expired` for the observed peer iff its record was stale
     and the session was authenticated (its `level`/`binding` fields
     must equal the expired record's);
   - exactly `stale_others` purge `Expired` events iff the insert path
     ran the capacity purge (`learn()` reached, evidence present,
     peer absent, store full at insert time), else zero;
   - one `StoreFull` iff the post-purge store was still full.
   Audit emission is not treated as proof of deletion. Refused and
   unauthenticated observations must leave the pin map byte-identical;
   an accepted stale record must become exactly the fresh record implied
   by the learn model or stay absent; purge victims must be gone; and
   `reset` must remove exactly its target record with the matching
   event. A record that disappears without an authorized deletion fails
   the run, so silently deleted records cannot hide behind a missing or
   premature event.
5. **Level floor**: a record's `level` never decreases during its
   lifetime. Floors are cleared only at deletion points authorized by
   the state machine — accepted stale deletion, capacity purge, `reset`,
   or a successful `restore` overwrite — and re-raised from the stored
   record. A lazy `Expired` emitted on a refused session does not clear
   the floor, because the record is reported but deliberately retained.
6. **`restore` acceptance and effect**: `restore` returns true exactly
   for the records spec 7.5 says it must accept (level <= 5, level 0
   requires binding, `last_refreshed <= now`, capacity-or-existing-
   peer); a successful restore leaves the store holding exactly the
   `Pin` passed in, and a rejected restore leaves the pin map
   byte-identical.
7. **Round-trip**: `iter()` -> `restore()` into a fresh store with the
   same policy reproduces the pin map exactly, and never refuses a
   record the store itself produced.

Clock skew is deliberate: spec 7.6 makes a non-decreasing clock a host
obligation, so only skew-robust invariants are asserted.

## Results

512 generated cases per run pass on the unmodified
`impl/picr-core/src/pin.rs` in this branch.
Bite checks (each planted, observed failing, then reverted):

- suppressing the `SuiteChanged` emission -> `SuiteChanged count`
  counterexample;
- letting `learn()` lower `pin.level` (`level != pin.level` instead of
  `level > pin.level`) -> `Raised count` / floor counterexample;
- deleting the `StoreFull` event push while still refusing insertion
  -> `StoreFull count` counterexample (swe-2-1's plant);
- deleting the purge maintenance `Expired` push while still deleting
  the record -> `purge Expired count` counterexample (swe-2-1's plant);
- making `restore` return `true` without overwriting an existing
  record whose level is >= the incoming one -> `restore reported ok
  but stored a different record` counterexample (swe-2-1's plant);
- deleting the stale record anyway on a refused observation ->
  `refused observe changed the pin map` counterexample (swe-2-1's
  plant; before the fix it triggered 248 times in one passing run).

During harness development three model bugs (not store bugs) were
found and fixed: `observe` early-returns for unauthenticated sessions
before `learn()`, `prop_assert!` format strings cannot capture
variables, and a lazy `Expired` was incorrectly treated as a record
death even when its session was refused and deletion therefore did not
happen.
The proptest regression file `pin_fuzz.proptest-regressions` keeps the
seeds.

No store counterexamples were found; no new vectors were needed beyond
`tests/vectors/pin_adversarial.json`.
