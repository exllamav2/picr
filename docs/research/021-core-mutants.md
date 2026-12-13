# 021 — Mutation testing pass on picr-core

Branch `research/core-mutants`, off `night-typed-evidence-v3`. Scope per
Track B dispatch: observe/learn/restore paths in `impl/picr-core/src/pin.rs`
and `impl/picr-core/src/nego.rs`. No production behavior changed; this
branch only adds tests and this note.

## Method

- `cargo-mutants` 27.1.0, `--in-place` (the crate copy sandbox breaks
  the relative `tests/vectors` path), scoped `-f pin.rs -f nego.rs`.
- First pass ran the fast suite (`-- --skip exhaustive_pin_store`),
  150 mutants in 78s.
- Every survivor was re-tested under the full suite including the
  exhaustive `model_check` run, because model_check asserts invariants
  (for example `is_empty` at model_check.rs:1218) that the fast suite
  does not exercise.
- A second pass applied ten hand written mutants that cargo-mutants
  cannot express (field swaps, min/max swaps, operand swaps, statement
  reordering), each run against the fast suite and reverted.

## Automated pass results

150 mutants: 108 caught, 36 unviable (type level replacements that do
not compile), 6 survived the fast suite. Under the full suite
`is_empty() -> true` was killed by `exhaustive_pin_store_default_depths`
(model_check.rs:1218), leaving five true survivors:

| Mutant | Site | Verdict |
| --- | --- | --- |
| `ConfigError::fmt` -> `Ok(())` | pin.rs:113 | Killed by `error_display_messages_stay_informative` |
| `NegoError::fmt` -> `Ok(())` | nego.rs:128 | Killed by `error_display_messages_stay_informative` |
| `PinStore::policy` -> default | pin.rs:450 | Killed by `store_policy_accessor_returns_the_configured_policy` |
| `stale_at` -> `0` | pin.rs:407 | Equivalent, see below |
| `purge`: `before - len` -> `before + len` | pin.rs:680 | Equivalent, see below |

The three killable survivors were real coverage gaps: two user facing
diagnostic strings and a public accessor that was previously unexercised
in the Rust tests. Both new tests live in regressions.rs.

## Equivalent mutants

- `stale_at -> 0` (pin.rs:407): `stale_at` only feeds the
  `no_stale_before` watermark that lets `purge` skip its O(n) scan
  (pin.rs:660-679). A watermark of 0 makes the skip condition
  `now < no_stale_before` never true, so purge scans every call. The
  scan re-evaluates `is_stale` per record, so events, deletions, and
  pin state are identical; only wasted work differs. Equivalent for
  observable behavior.
- `before - self.pins.len()` -> `+` (pin.rs:680): `purge` returns a
  removal count that no caller consumes. Its only call site
  (pin.rs:617 in `learn`) discards the value, so the arithmetic is
  dead. Equivalent; noting the wart that `purge` could return `()`.

## Manual pass results

Ten mutants, all killed by the fast suite; the shared vectors in
`json_pin_store_cases` were the killer in nine of ten:

| Mutant | Killer |
| --- | --- |
| `SuiteWeakened` uses `on_binding_lost` action (pin.rs:592) | json_pin_store_cases |
| learn watermark `.min(stale_at)` -> `.max` (pin.rs:629) | json_pin_store_cases |
| restore watermark `.min(stale_at)` -> `.max` (pin.rs:748) | regressions: `purge_bound_covers_restored_stale_record` |
| `last_refreshed.max(now)` -> `.min` (pin.rs:654) | json_pin_store_cases |
| `is_stale` operand swap (pin.rs:400) | json_pin_store_cases |
| refresh/last_suite gate `>=` -> `>` (pin.rs:644) | json_pin_store_cases |
| `PostExpiryBelowPrior` action `Log` -> `on_weakened` (pin.rs:569) | json_pin_store_cases |
| `Raised{from}` read after the level assignment (pin.rs:634-635) | json_pin_store_cases |
| `required_pq_level` `.max` chain -> `.min` (pin.rs:710) | json_pin_store_cases |
| `binding_expected` predicate `p.binding` -> `!p.binding` (pin.rs:717) | json_pin_store_cases |

## Honest limits

- 36 unviable mutants reflect the type system doing its job on the
  typed evidence API; they are compile kills, not test kills.
- cargo-mutants covers syntactic operators only; the manual pass adds
  swaps but cannot prove the absence of higher order mutants (for
  example reordering whole finding blocks).
- The mutation surface was `impl/picr-core/src/pin.rs` and
  `impl/picr-core/src/nego.rs`; `impl/picr-libp2p-rs/src/handle.rs`
  guard wiring and the other ports were out of scope this pass.
