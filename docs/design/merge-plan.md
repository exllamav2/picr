# Merge-readiness rehearsal

Date: 2026-12-12  
Branch: `merge-rehearsal`  
Base: `night-2026-12-11` at `1a9d054`  
Scope: `feat/guard-unguarded-transports`, `feat/guard-hardening`,
`feat/spec-pin-wording`, and `research/pin-adversarial`.
`night-typed-evidence-v3` was intentionally excluded.

## Verdict

The content of `feat/guard-hardening`, `feat/spec-pin-wording`, and
`research/pin-adversarial` composes cleanly and the merged tree passes the
full local acceptance, including all four core ports, all four libp2p guard
ports, Go/Rust interop, and the 20-seed differential run.

A literal merge of `feat/guard-unguarded-transports` is a content no-op but
is not the recommended integration action. It exists only to prove the
rewrite equivalence in this rehearsal. The branch is an ancestor of the
pre-rewrite integrated head `9e9f6e4`, and `git diff 9e9f6e4
night-2026-12-11` is empty. Importing its parallel pre-rewrite history adds
60 legacy commits without changing the tree. Two of those commits use the
old incomplete author email (`1a781c6`, `1401d7b`) and two carry legacy
co-authorship trailers (`05d6144`, `1a781c6`). The recommended plan is
therefore to treat `feat/guard-unguarded-transports` as already integrated
and not merge it again.

## Order rehearsed

The rehearsal used the historical/logical order requested for the four
inputs:

| # | Input | Input head | Rehearsal commit | Result |
|---|---|---:|---:|---|
| 1 | `feat/guard-unguarded-transports` | `79abc52` | `42a72ab` | 26 add/add conflicts from rewritten parallel history; all resolved to the `night` side; final tree identical to pre-merge `night` |
| 2 | `feat/guard-hardening` | `157ab88` | `5e37ecb` | clean merge |
| 3 | `feat/spec-pin-wording` | `fc402c3` | `cde4268` | clean merge |
| 4 | `research/pin-adversarial` | `973950e` | `06d03bc` | clean merge |
| 5 | semantic integration fix | n/a | `2e7d430` | synchronized stale vector/note wording and indexed note 018 |

The first-parent commits created in this rehearsal are authored by
`exllamav2 <224149905+exllamav2@users.noreply.github.com>` and carry
`gpgsig`. Their commit messages have no co-authorship or generation
trailers.

## Exact conflicts

Only step 1 conflicted. The conflict type was add/add in every case, caused
by the rewritten history rather than by competing current content:

- `CHANGELOG.md`
- `impl/picr-core/examples/bench.rs`
- `impl/picr-core/examples/gen_traces.rs`
- `impl/picr-core/src/pin.rs`
- `impl/picr-core/tests/json_vectors.rs`
- `impl/picr-core/tests/model_check.rs`
- `impl/picr-core/tests/regressions.rs`
- `impl/picr-core/tests/vectors.rs`
- `impl/picr-demo/src/main.rs`
- `impl/picr-go/cmd/picr-difftest/main.go`
- `impl/picr-go/pin.go`
- `impl/picr-go/regressions_test.go`
- `impl/picr-go/vectors_test.go`
- `impl/picr-js/bin/difftest.ts`
- `impl/picr-js/src/json_replay.ts`
- `impl/picr-js/src/pin.ts`
- `impl/picr-js/test/vector_helpers.ts`
- `impl/picr-libp2p-rs/examples/interop.rs`
- `impl/picr-py/picr/__init__.py`
- `impl/picr-py/picr/pin.py`
- `impl/picr-py/tests/common.py`
- `impl/picr-py/tests/test_pin_vectors.py`
- `impl/picr-py/tests/test_regressions.py`
- `spec/draft-v0.2.md`
- `tests/vectors/README.md`
- `tests/vectors/pin.json`

Resolution rule: keep the `night` side. That is not a semantic loss:
`feat/guard-unguarded-transports` is an ancestor of `9e9f6e4`, and the tree
at `9e9f6e4` is byte-identical to current `night-2026-12-11`. After the
resolution, `git diff --cached HEAD` was empty before committing step 1.

Steps 2-4 had no textual conflicts.

## Semantic integration fix

The adversarial branch was written before the spec wording branch landed.
The merged tree therefore initially contained correct test expectations but
stale comments saying the spec had not pinned the behavior. Commit `2e7d430`
made three narrow documentation corrections:

- `tests/vectors/pin_adversarial.json` now says the forged-`last_suite`
  suppression case is audit suppression, never a verdict, matching spec
  sections 7.5 and 9.
- `tests/vectors/pin_adversarial.json` now says restore-at-capacity refusal
  is normative: `restore` never purges, while `observe`'s insertion path
  owns the capacity purge.
- `docs/research/018-pin-import-adversarial.md` was synchronized with those
  statements, and `docs/research/README.md` now indexes note 018.

No test expectation or implementation behavior changed.

## Fresh bite checks on the merged tree

Two targeted plants were run after the merges and then reverted:

1. Core restore/capacity bite: a temporary pre-capacity
   `self.purge(now, &mut ignored_events)` in `PinStore::restore` made
   `cargo test -p picr-core --test pin_adversarial` fail with exit 101.
   The failure was exactly
   `adv_restore_at_capacity_with_stale_occupant step 1 restore`:
   left `true`, right `false`. After revert, the same command passed.
2. Rust guard unknown-suite bite: temporarily mapping
   `ProtocolSuite::Unknown` to `Some(0x11ec)` in
   `impl/picr-libp2p-rs/src/handle.rs` made
   `cargo test unknown_suite_action_refuses_session` fail with exit 101.
   The assertion at `src/handle.rs:659` saw left `Accept`, right `Refuse`.
   After revert, the same test passed.

These are merge-tree checks in addition to the more extensive bite checks
already documented in notes 018 and 019.

## Acceptance results

All commands were run on the final merged content before this document was
added.

| Area | Command/scope | Result |
|---|---|---|
| Rust core formatting | `cd impl && cargo fmt --all --check` | pass |
| Rust core lint | `cd impl && cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Rust core tests | `cd impl && cargo test --workspace` | pass: json vectors 7/7; model check 1 passed + 1 ignored deep run in 20.96s; pin adversarial 1/1; properties 12/12; regressions 27/27; vectors 54/54; doctest 1/1 |
| Rust guard | `cd impl/picr-libp2p-rs && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` | pass: 12/12 lib, 4/4 QUIC, 4/4 TCP |
| Go core | `cd impl/picr-go && go test -race ./...` | pass |
| Go guard | `cd impl/picr-libp2p-go && go test -race ./...` | pass |
| JS core | `cd impl/picr-js && npm test` | pass: 423/423 |
| JS guard | `cd impl/picr-libp2p-js && npm ci && npx tsc --noEmit && npm test` | pass: 18/18 |
| Python core | `cd impl/picr-py && python3 -m unittest discover -s tests -v` | pass: 119 ran; the generated-trace fixture is skipped outside difftest because `PICR_DIFF_TRACES` is unset |
| Python guard | QUIC-capable Python 3.12 venv, `python -m unittest discover -s tests -v` | pass: 57/57 |
| Interop | `tools/interop/run.sh` | pass: scenarios a-d passed; final line `all interop checks passed` |
| Differential | `PICR_REQUIRE_ALL_REPLAYS=1 tools/difftest.sh 20 200` | pass: 20/20 seeds, 4000 pin cases, 69,291 pin steps, 4000 expected/verify/decode cases each, Go and JS replay enabled, 12s |

The Go adversarial runner explicitly reported 18 cases and 75 steps passed.
The same runner still contains the intentionally skipped
`TestPinLastSuiteAlias`; see the approval item below.

## Recommended integration order

Recommended content order, assuming merge commits are acceptable:

1. Treat `feat/guard-unguarded-transports` as already integrated. Do not
   merge its pre-rewrite parallel history again.
2. Merge `feat/guard-hardening` at `157ab88`.
3. Merge `feat/spec-pin-wording` at `fc402c3`.
4. Merge `research/pin-adversarial` at `973950e`.
5. Apply the small synchronization commit equivalent to rehearsal commit
   `2e7d430`, or have the researcher split the equivalent comment cleanup
   onto `research/pin-adversarial` before step 4. During this rehearsal,
   `research/pin-fuzz` advanced to `2451748` with an equivalent wording
   cleanup nested inside the fuzz-harness commit; that branch is not an
   input here and its harness changes must not be pulled in accidentally.

If linear history is required instead, cherry-pick or rebase the same
content in the same order. This rehearsal used merge commits because its
purpose was to test merge behavior, not to prescribe the graph shape.

## What Reddux must approve

1. **No second import of `feat/guard-unguarded-transports`.** The rehearsal
   proves it is content-complete in rewritten `night`, but a literal merge
   imports 60 legacy parallel-history commits for no tree change. Approve
   skipping it, or explicitly accept that history cost.
2. **Graph shape.** Approve merge commits, or require the rebase/cherry-pick
   linear version of the order above.
3. **Normative persistence wording.** `feat/spec-pin-wording` makes current
   behavior normative: `restore` never purges stale records, counts stale
   occupants in the new-peer capacity check, permits same-peer replacement,
   and treats `last_suite` as audit-only even when forged.
4. **The known Go aliasing divergence.** `research/pin-adversarial` merges a
   real low-severity Go finding as a skipped test:
   `impl/picr-go/pin_adversarial_test.go:56-113`. `Restore`, `Pin`, and
   `Pins` currently alias `*SuiteID`; the skipped arms document the safe
   expected behavior and fail if unskipped before the port fix. Reddux must
   either accept merging the vectors with that known skip or require the Go
   cloning fix first.
5. **The integration synchronization commit.** Approve the narrow comment
   and index cleanup in `2e7d430`, or ask for it to be moved onto the
   research branch before merge.
6. **Typed evidence remains separate.** This rehearsal says nothing about
   `night-typed-evidence-v3`; it needs its own approval decision.

## Remaining non-blockers

- `research/pin-fuzz` is not part of this rehearsal. Its F1/F2 fixes are
  claimed at `2451748`, but that new head was not re-reviewed here.
- Python's generated-trace unit fixture is naturally skipped outside the
  differential harness; the differential harness itself passed with all
  replays enabled.
- The Python QUIC integration tests depend on the local QUIC-capable venv
  and prototype aioquic monkeypatching already documented in the guard
  README; they passed here, but that dependency remains prototype-grade.
