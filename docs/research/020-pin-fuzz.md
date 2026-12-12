# Pin-store generative harness (proptest)

Date: 2026-12-12. Branch: `research/pin-fuzz`, based on
`research/pin-adversarial` at `973950e`.

`impl/picr-core/tests/pin_fuzz.rs` is a proptest harness (512 cases per
run, ~0.3s) that drives `PinStore` through randomized sequences of
`observe`, `restore`, `reset` and export/restore round-trips. Peers,
suites, policy fields, operation order and a clock random walk that may
move backwards are all generated. Suite choices cover level 0/1/3/5,
hybrid and PQ-only, unknown ids (0xffff, 0x9999) and `None`.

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
4. **Level floor**: a record's `level` never decreases during its
   lifetime. Floors are cleared only on record-death signals the harness
   can see (`Expired`/`Reset` events for that peer, its own `reset`, or
   a successful `restore` overwrite) and re-raised from the stored
   record.
5. **`restore` acceptance**: `restore` returns true exactly for the
   records spec 7.5 says it must accept (level <= 5, level 0 requires
   binding, `last_refreshed <= now`, capacity-or-existing-peer).
6. **Round-trip**: `iter()` -> `restore()` into a fresh store with the
   same policy reproduces the pin map exactly, and never refuses a
   record the store itself produced.

Clock skew is deliberate: spec 7.6 makes a non-decreasing clock a host
obligation, so only skew-robust invariants are asserted.

## Results

512 generated cases per run pass on `pin.rs` at `973950e`. Two bite
checks were run by planting bugs in `learn()` (both detected
immediately, then reverted):

- suppressing the `SuiteChanged` emission -> `SuiteChanged count`
  counterexample;
- letting `learn()` lower `pin.level` (`level != pin.level` instead of
  `level > pin.level`) -> `Raised count` / floor counterexample.

During harness development two model bugs (not store bugs) were found
and fixed: `observe` early-returns for unauthenticated sessions before
`learn()`, and `prop_assert!` format strings cannot capture variables.
The proptest regression file `pin_fuzz.proptest-regressions` keeps the
seeds.

No store counterexamples were found; no new vectors were needed beyond
`pin_adversarial.json`.
