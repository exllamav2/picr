# Merge-readiness rehearsal

Date: 2026-12-12  
Branch: `merge-rehearsal`  
Base: `night-2026-12-11` at `1a9d054`  
Rehearsal head at acceptance: `8f7c620`

## Verdict

The refreshed rehearsal is green. The tree now composes:

- the guard-hardening/spec-wording/pin-adversarial stack from the first
  rehearsal;
- the pin-fuzz harness and its refused-session expiry fix;
- the typed-evidence line and the core mutation-test/documentation branch,
  which are inseparable in the supplied branch topology; and
- one narrow integration commit that ports the adversarial/fuzz Rust
  harnesses to the typed API and reconciles Rust QUIC's new unobservable
  semantics with the older unknown-suite guard hardening.

Full acceptance passes across all four core ports, all four libp2p guard
ports, Go/Rust interop, and the 20-seed differential run.

`feat/core-suite-changed` at `9e9f6e4` was tried last, exactly as an
optional legacy-content merge. It does **not** merge cleanly: 14 conflict
hunks in 5 files. Per instruction, the merge was aborted and the branch is
not part of the rehearsed tree. Its content is already byte-identical to
`night-2026-12-11` (`git diff 9e9f6e4 night-2026-12-11` is empty), so the
recommendation remains to treat it as already integrated rather than import
rewritten parallel history.

## Inputs and exact rehearsed order

| # | Step | Input head | Rehearsal commit | Result |
|---|---|---:|---:|---|
| 1 | merge `feat/guard-unguarded-transports` | `79abc52` | `42a72ab` | 26 add/add rewrite conflicts; all resolved to the `night` side; content no-op |
| 2 | merge `feat/guard-hardening` | `157ab88` | `5e37ecb` | clean |
| 3 | merge `feat/spec-pin-wording` | `fc402c3` | `cde4268` | clean |
| 4 | merge `research/pin-adversarial` | `973950e` | `06d03bc` | clean |
| 5 | semantic synchronization | n/a | `2e7d430` | stale vector/note wording synchronized with the pinned spec |
| 6 | initial merge-plan documentation | n/a | `985afdf`, `7f42b4a`, `ea5b762` | documentation only |
| 7 | merge `fix/pin-fuzz-refused-expiry` | `2a8ce33` | `2091bb9` | 5 conflict hunks in 2 comment/documentation files; resolved to the pin-fuzz branch wording |
| 8 | merge `fix/core-mutants-docs` | `ab8ced2` | `872f5ef` | textually clean, but semantically imports all of typed evidence; follow-up repair required |
| 9 | typed-evidence integration repair | n/a | `8f7c620` | harnesses/docs/guard tests reconciled; acceptance head |
| 10 | try `feat/core-suite-changed` | `9e9f6e4` | none | 14 conflict hunks in 5 files; merge aborted and branch excluded |

Merge-commit parents, for auditability:

- `42a72ab`: `1a9d054` + `79abc52`
- `5e37ecb`: `42a72ab` + `157ab88`
- `cde4268`: `5e37ecb` + `fc402c3`
- `06d03bc`: `cde4268` + `973950e`
- `2091bb9`: `ea5b762` + `2a8ce33`
- `872f5ef`: `2091bb9` + `ab8ced2`

## Branch-topology consequences

These two points are not optional details; they determine what a real merge
would import.

1. `fix/pin-fuzz-refused-expiry` is based on `research/pin-fuzz`, which is
   based on `research/pin-adversarial`. Because `research/pin-adversarial`
   was already merged, step 7 added exactly three new commits:
   `9d00f6b` (generative harness), `2451748` (maintenance/restore effect
   checks), and `2a8ce33` (refused-expiry death separation). This appears
   intended: the fix cannot meaningfully be separated from the harness it
   fixes.
2. `fix/core-mutants-docs` is based on `research/core-mutants`, which is
   based on `night-typed-evidence-v3`. A literal merge therefore imports
   the typed-evidence line as well as the mutation pass. Step 8 imported 12
   commits in total:
   `9c5b0f9`, `2dde923`, `a72b3b8`, `7424add`, `16b01b0`, `b0c0c6e`,
   `4a6b3ab`, `e96adb2`, `66b98d3`, `a9510f1`, `e7424fb`, and `ab8ced2`.
   Unlike the first rehearsal, typed evidence is therefore **in scope** for
   this refreshed tree. If Reddux still wants typed evidence excluded, the
   core-mutants documentation cannot simply be merged as a branch; someone
   would have to rebase or reconstruct those documentation fixes elsewhere.

## Exact conflicts

### Step 1: `feat/guard-unguarded-transports`

The original first rehearsal had 26 add/add conflicts caused by rewritten
parallel history, not competing current content:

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

Resolution rule: keep the `night` side. That was not a semantic loss because
the branch is an ancestor of `9e9f6e4`, whose tree is byte-identical to
`night-2026-12-11`. The merge nevertheless imported 60 legacy parallel
commits for zero tree change, including the old incomplete-author-email
commits `1a781c6` and `1401d7b` and the legacy co-authorship-trailer commits
`05d6144` and `1a781c6`.

### Step 7: `fix/pin-fuzz-refused-expiry`

Five content conflict hunks in two files:

- `docs/research/018-pin-import-adversarial.md` (3 hunks)
- `tests/vectors/pin_adversarial.json` (2 hunks)

Both sides were making the same semantic correction: the earlier rehearsal
sync commit `2e7d430` and the pin-fuzz branch's nested wording cleanup both
said that forged `last_suite` can mint or suppress audit but never a
verdict, and that the capacity purge belongs to `observe` rather than
`restore`. Resolution kept the pin-fuzz branch wording because it is the
researcher-owned newer text and already cites the spec-pin-wording branch.
No test expectation changed.

### Step 8: `fix/core-mutants-docs`

There were no textual git conflicts. The semantic integration breakage was
larger than the textual merge suggested:

- `impl/picr-core/tests/pin_adversarial.rs` and
  `impl/picr-core/tests/pin_fuzz.rs` still used the pre-typed `Session`
  fields and did not compile.
- Rust guard-hardening's expiry tests used `observe_unknown_suite` as if it
  were a measured unknown-suite session. Under typed evidence that API is
  unobservable evidence, so the tests failed: an unobservable session must
  not emit lazy expiry or consume the record.
- User-facing Rust QUIC documentation still described the pre-typed
  measured-unknown behavior.
- Both parallel research branches had independently used note number 020.

These were repaired in `8f7c620`; see the next section.

### Step 10: `feat/core-suite-changed`, attempted and aborted

Command shape: `git merge --no-ff --no-commit feat/core-suite-changed`,
followed by `git merge --abort` after conflicts appeared. No conflict was
resolved or forced into the tree.

Exact result: 14 conflict hunks in 5 files.

- `impl/picr-core/src/pin.rs` — 3 hunks. Typed `s.suite()` accessor in the
  current tree versus legacy `s.suite` field in the old branch, at fresh-pin
  construction and the two `last_suite` update points.
- `impl/picr-core/tests/model_check.rs` — 7 hunks. Typed `EvidenceChoice`
  universe and exact branching counts (135 operations) versus the legacy
  boolean-session universe (147 operations); typed capacity-reduced evidence
  construction versus `(suite, binding_verified)` pairs; typed
  `session.suite()` versus legacy `session.suite` in the reference model;
  and the expected branching constant.
- `impl/picr-core/tests/regressions.rs` — 1 hunk. Typed
  `auth_peer(...)`/`session(&reg, ...)` construction versus legacy
  `&"peer"`/boolean-session construction in the suite-change regression.
- `impl/picr-libp2p-rs/examples/interop.rs` — 1 hunk. Current tree's
  `EventKind::TransportUnobserved` serializer arm is absent from the legacy
  branch.
- `spec/draft-v0.2.md` — 2 hunks. The pinned normative wording (restore
  never purges, stale occupants count for new-peer capacity, forged
  `last_suite` can mint or suppress audit but never a verdict) conflicts
  with the older pre-pin wording (restore simply rejects over capacity and
  forged `last_suite` can only mint audit).

In this rehearsal graph the merge base was `79abc52`, so a successful merge
would have imported only the 7 post-`79abc52` legacy commits. In the real
recommended graph where `feat/guard-unguarded-transports` is not merged,
the corresponding legacy import would be 67 commits from merge base
`e9abfc3`. Either way the content is already present in rewritten `night`;
importing that history is not recommended.

## Integration repair `8f7c620`

The repair commit did the following:

- Ported `impl/picr-core/tests/pin_adversarial.rs` to typed sessions:
  identity authentication is represented by `AuthenticatedPeer` or the
  explicit unauthenticated path; verified bindings are minted only through
  `verify_binding`; unrepresentable legacy binding claims are translated to
  unbound sessions with expected audit metadata rewritten exactly as in the
  main JSON runner; `TransportUnobserved` serializes correctly.
- Ported `impl/picr-core/tests/pin_fuzz.rs` to the same typed API. The
  generated binding flag becomes a real verified binding only when the
  generated suite is registry-known. The harness deliberately remains an
  observable-session harness; unobservable evidence is covered by the
  exhaustive model check, typed JSON runner tests, and Rust guard tests.
  This coverage split is documented in `docs/research/020-pin-fuzz.md`.
- Preserved the guard-hardening expiry tests by making them drive an actual
  unknown security protocol (`/future-security/1.0`) through the normal
  guarded-transport path. Those tests still pin measured unknown-suite
  expiry behavior.
- Added `unobservable_session_neither_consumes_nor_refreshes_expired_pin`
  in `impl/picr-libp2p-rs/src/handle.rs`: an unobservable session emits
  `SuiteUnknown` and `TransportUnobserved`, emits no lazy `Expired`, and
  leaves the expired record byte-identical.
- Corrected Rust QUIC documentation in `impl/picr-libp2p-rs/README.md` and
  `docs/integration-guide.md`: optional QUIC observation is unobservable
  evidence, not measured unknown evidence; floors/static pins still apply,
  but the learned record is neither read nor written.
- Updated `tests/vectors/guard_mapping.json` Rust QUIC support from
  `opt-in-unknown` to `opt-in-unobservable` and adjusted the Rust
  conformance assertion.
- Added a merge-rehearsal caveat to `docs/research/019` rather than
  rewriting its historical bite-check table.
- Renamed `docs/research/020-core-mutants.md` to
  `docs/research/021-core-mutants.md`, because pin-fuzz was written first
  (`020`) and the research index numbers notes in order of writing. Indexed
  both notes in `docs/research/README.md`.
- Replaced the stale changelog sentence saying typed evidence was not part
  of the branch with a pointer to this rehearsal plan.

## Fresh bite checks on the refreshed tree

All plants were reverted immediately after the failing run, and the targeted
tests were rerun green.

1. **Restore must not purge at capacity.** A temporary pre-capacity
   `self.purge(now, &mut events)` in `PinStore::restore` made
   `cargo test -p picr-core --test pin_adversarial` fail with exit 101:
   `adv_restore_at_capacity_with_stale_occupant step 1 restore`, left
   `true`, right `false`.
2. **A refused stale session must not delete.** Temporarily removing the
   peer when `stale && verdict == Refuse` made
   `cargo test -p picr-core --test pin_fuzz` fail with exit 101:
   `refused observe changed the pin map` at `pin_fuzz.rs:432`. The minimal
   counterexample restored peer 3 at level 1/time 0, then observed peer 3
   with no suite at time 1 under `max_age = 1`.
3. **Unknown protocols must not receive hybrid credit.** Temporarily
   mapping `ProtocolSuite::Unknown` to `Some(0x11ec)` in the Rust guard made
   `cargo test --lib unknown_suite_action_refuses_session` fail with exit
   101: left `Accept`, right `Refuse`.
4. **Unobservable must not collapse to measured unknown.** Temporarily
   changing `observe_unknown_suite` from `Session::unobservable` to
   `Session::unbound(..., None)` made
   `cargo test --lib unobservable_session_neither_consumes_nor_refreshes_expired_pin`
   fail with exit 101 because no `TransportUnobserved` event was emitted.

## Acceptance results

These commands ran on `8f7c620`, before this documentation update.

| Area | Command/scope | Result |
|---|---|---|
| Rust core formatting | `cd impl && cargo fmt --all --check` | pass |
| Rust core lint | `cd impl && cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Rust core tests | `cd impl && cargo test --workspace` | pass: json vectors 11/11; model check 1 passed + 1 ignored deep run in 21.53s; pin adversarial 1/1; pin fuzz 1/1 in 0.38s; properties 12/12; regressions 31/31; vectors 56/56; normal doctest 1/1; compile-fail doctests 2/2 |
| Rust guard formatting/lint/tests | `cd impl/picr-libp2p-rs && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` | pass: 13/13 lib, 4/4 QUIC, 4/4 TCP |
| Go core | `cd impl/picr-go && go test -race ./...` | pass |
| Go guard | `cd impl/picr-libp2p-go && go test -race ./...` | pass |
| JS core | `cd impl/picr-js && npm test` | pass: 423/423 |
| JS guard | `cd impl/picr-libp2p-js && npm ci && npx tsc --noEmit && npm test` | pass: 18/18; TypeScript check clean |
| Python core | `cd impl/picr-py && python3 -m unittest discover -s tests -v` | pass: 119 ran, `OK (skipped=1)`; the skipped fixture is the generated-trace replay outside difftest |
| Python guard | QUIC-capable Python 3.12 venv, `python -m unittest discover -s tests -v` | pass: 57/57 |
| Interop | `tools/interop/run.sh` | pass: scenarios a-d passed; final line `all interop checks passed` |
| Differential | `PICR_REQUIRE_ALL_REPLAYS=1 tools/difftest.sh 20 200` | pass: 20/20 seeds, 4000 pin cases, 69,291 pin steps, 4000 each nego expected/verify/decode cases, Go and JS replay enabled, 13s |

## Recommended integration order

This is the order actually tested. Deviating from it may be fine, but then
the exact conflict evidence above no longer applies verbatim.

1. Treat `feat/guard-unguarded-transports` and
   `feat/core-suite-changed` as already integrated in rewritten `night`.
   Do not merge either legacy parallel-history branch again.
2. Merge `feat/guard-hardening` at `157ab88`.
3. Merge `feat/spec-pin-wording` at `fc402c3`.
4. Merge `research/pin-adversarial` at `973950e`.
5. Merge `fix/pin-fuzz-refused-expiry` at `2a8ce33`, understanding that
   this also brings in the pin-fuzz harness commits `9d00f6b` and `2451748`.
6. If typed evidence is approved, merge `fix/core-mutants-docs` at
   `ab8ced2`, understanding that this also brings in
   `night-typed-evidence-v3` and `research/core-mutants`. If typed evidence
   is not approved, do not merge this branch as-is.
7. Apply the integration reconciliation equivalent to `8f7c620`.

If linear history is required, the same content order should be recreated
by rebase/cherry-pick. That graph was not what this rehearsal tested.

## What Reddux must approve, in plain English

1. **Whether typed evidence is really in this integration.** The supplied
   core-mutants branch cannot be merged without typed evidence. Approving
   this rehearsal means approving typed evidence in the same integration
   unit. If that was not the intent, the correct action is not to merge
   `fix/core-mutants-docs`; instead, rebase or reconstruct the mutation
   documentation fixes somewhere else.
2. **The new meaning of Rust QUIC observation.** With observation enabled,
   Rust QUIC sessions are authenticated but unobservable. They still obey
   global floors and static pins, and they still produce audit events, but
   they do not read, refresh, weaken, expire, or consume learned pins.
   Reddux should approve that behavioral choice explicitly because it
   replaces the older “unknown measured at level 0” interpretation.
3. **The shared guard-oracle wording.** The rehearsal changes Rust QUIC's
   support cell in `tests/vectors/guard_mapping.json` from
   `opt-in-unknown` to `opt-in-unobservable`. This is a shared conformance
   vocabulary change, even though only Rust currently implements the typed
   distinction.
4. **Rust-only typed evidence as a temporary port split.** Rust now uses
   typed evidence while Go, JavaScript and Python still use the legacy
   boolean session shape. Existing shared vectors remain green through the
   documented translation rule, but shared unobservable vector cases are
   deferred until the other ports implement the same model.
5. **Whether to keep or rename `observe_unknown_suite`.** The method name
   is historical. It now creates unobservable evidence, not a measured
   unknown-suite session. The rehearsal keeps the name for API continuity
   and documents the distinction; Reddux may prefer an explicit rename
   before release.
6. **Skipping both content-complete legacy branches.** Do not merge
   `feat/guard-unguarded-transports` or `feat/core-suite-changed` again.
   Their content is already in rewritten `night`; literal merges either did
   or would import dozens of legacy parallel commits and, for
   `feat/core-suite-changed`, now conflict with typed evidence and the
   pinned spec wording.
7. **Normative persistence wording.** `restore` never purges stale records,
   counts stale occupants for a new-peer capacity check, permits same-peer
   replacement because occupancy does not increase, and treats `last_suite`
   as audit-only even when forged.
8. **The known Go aliasing divergence.** `research/pin-adversarial` still
   carries intentionally skipped arms in
   `impl/picr-go/pin_adversarial_test.go`: `Restore`, `Pin`, and `Pins`
   alias `*SuiteID` today. Reddux must either accept merging with that
   documented low-severity skip or require the Go cloning fix first.
9. **Graph shape.** Approve merge commits matching this rehearsal, or ask
   for a separate linear-history reconstruction and a fresh acceptance run.
10. **The research-note renumbering.** Pin-fuzz keeps note 020 because it
    was written first; the core-mutants note becomes 021 in the merged
    tree. This is trivial but visible to reviewers who saw the parallel
    branch name first.

## Remaining non-blockers

- The pin-fuzz harness does not generate `Session::unobservable`; that
  evidence kind is covered exhaustively in `model_check`, in typed JSON
  runner marker tests, and at the Rust guard layer. Extending the fuzz
  operation shape is possible but was deliberately not folded into this
  merge repair.
- Python's generated-trace unit fixture is skipped outside the differential
  harness; the differential harness itself passed with all replays enabled.
- The Python QUIC integration tests depend on the local QUIC-capable venv
  and prototype aioquic monkeypatching already documented in the guard
  README; they passed here, but that dependency remains prototype-grade.
- The full mutation-analysis details are in `docs/research/021`, not here.
  This plan records integration consequences, not a second review of the
  mutation pass.
