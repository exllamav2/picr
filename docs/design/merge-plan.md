# Merge-readiness rehearsal

- Date: 2026-12-13
- Branch: `merge-rehearsal`
- Base: `night-2026-12-11` at `1a9d054`
- Rehearsal head at acceptance: `436d16f`

## Verdict

The refreshed rehearsal is green. All eleven requested branch tips are
ancestors of `436d16f`, and the final rehearsal tree is byte-identical to
`fix/cross-port-aliasing` at `7a53597` (`git diff 436d16f 7a53597` is
empty). No additional integration repair commit was needed in the refresh.

The tree now composes:

- the rewritten `night-2026-12-11` content, including the four core ports
  and four libp2p guard prototypes;
- the pinned pin-store restore/audit wording;
- guard hardening for unknown suites, unreported TLS groups, and expiry
  edges;
- adversarial pin vectors, the Rust generative pin-store harness, and the
  core mutation-test documentation;
- the typed-evidence line imported with the core-mutants branch topology,
  including `Session::unobservable` and the inherited integration repair
  `8f7c620`; and
- the Go pin aliasing fix plus cross-port aliasing regression coverage.

`feat/core-suite-changed` at `9e9f6e4` was merged first. Its tree is
byte-identical to `night-2026-12-11`, so the merge is a tree no-op, but it
imports the legacy parallel-history ancestry. Because
`feat/guard-unguarded-transports` at `79abc52` is an ancestor of
`9e9f6e4`, the later unguarded-transports step was already up to date.

## Inputs and exact rehearsed order

| # | Step | Input head | Rehearsal commit | Result |
|---|---|---:|---:|---|
| 1 | merge `feat/core-suite-changed` | `9e9f6e4` | `ab72991` | clean; zero tree change, imports legacy parallel ancestry |
| 2 | merge `feat/spec-pin-wording` | `fc402c3` | `0ef6460` | clean |
| 3 | merge `feat/guard-hardening` | `157ab88` | `4847762` | clean |
| 4 | merge `feat/guard-unguarded-transports` | `79abc52` | none | already up to date as an ancestor of `feat/core-suite-changed` |
| 5 | merge `research/pin-adversarial` | `973950e` | `5496d9c` | clean |
| 6 | merge `research/pin-fuzz` | `2451748` | `30ad391` | clean |
| 7 | merge `fix/pin-fuzz-refused-expiry` | `2a8ce33` | `bb980ff` | clean |
| 8 | merge `research/core-mutants` | `e7424fb` | `d1860b2` | clean after normal ort auto-merges |
| 9 | merge `fix/core-mutants-docs` | `ab8ced2` | `6b90382` | clean |
| 10 | merge `fix/go-pin-aliasing` | `2cd776f` | `1144129` | **two content conflicts**; see below |
| 11 | merge `fix/cross-port-aliasing` | `7a53597` | `436d16f` | clean; acceptance head |

Ancestry spot check: each input ref above is an ancestor of `436d16f`.

## Branch-topology consequences

These details matter when comparing the rehearsal graph with its tree.

1. `feat/core-suite-changed` is content-complete relative to
   `night-2026-12-11`: `git diff 9e9f6e4 1a9d054` is empty. Merging it
   first is therefore safe tree-wise, but it imports dozens of legacy
   parallel commits. Do not merge it a second time.
2. `feat/guard-unguarded-transports` is already inside that legacy
   ancestry. There is no separate merge commit for it in this refresh.
3. `fix/core-mutants-docs` is based on `research/core-mutants`, which is
   based on `night-typed-evidence-v3`. Merging the requested mutation-doc
   branch necessarily imports typed evidence. That is why typed evidence
   is in scope for this tree even though there is no separate
   `night-typed-evidence-v3` merge step.
4. `fix/go-pin-aliasing` and `fix/cross-port-aliasing` were themselves
   based on the previous rehearsal head `6df9105`. Their merges therefore
   import the first rehearsal chain (`42a72ab` through `6df9105`),
   including the typed-evidence integration repair `8f7c620` and the
   earlier version of this document. That ancestry is why the final tree
   needs no new repair commit and ends up byte-identical to
   `fix/cross-port-aliasing`.
5. The previous first-rehearsal acceptance head `8f7c620` and documented
   head `6df9105` remain ancestors of the refreshed branch. This document
   describes the refreshed `436d16f` rehearsal; conflict details from the
   first rehearsal are historical, not the current merge instructions.

## Exact conflicts in the refresh

Only step 10, `fix/go-pin-aliasing`, conflicted.

### `CHANGELOG.md`

Conflict hunks started at lines 6, 11, and 14 in the in-progress merge.
The rehearsal side still said typed evidence was not part of the branch;
the `fix/go-pin-aliasing` side correctly said rehearsal-only integrations
were tracked in `docs/design/merge-plan.md`. Resolution kept the latter
meaning because typed evidence is demonstrably in the integrated tree.
All changelog entries outside the introductory wording hunk were kept.

### `docs/research/README.md`

Conflict hunks started at lines 21, 23, and 28. One side had only the
019 index entry; the other already had 018, 019, 020, and 021. Resolution
kept the complete union:

- 018 `docs/research/018-pin-import-adversarial.md`
- 019 `docs/research/019-guard-hardening-audit.md`
- 020 `docs/research/020-pin-fuzz.md`
- 021 `docs/research/021-core-mutants.md`

No other file conflicted, and no conflict-resolution commit beyond the
merge commit `1144129` was needed.

## Inherited typed-evidence integration repair

The first rehearsal needed one semantic repair after the textual merges:
`8f7c620`. It remains part of the refreshed ancestry and is still the
correct repair. In short, it:

- ported `impl/picr-core/tests/pin_adversarial.rs` and
  `impl/picr-core/tests/pin_fuzz.rs` to the typed session API;
- kept unknown-suite expiry tests measurable by driving an unknown
  security protocol through the normal guarded-transport path;
- added the Rust guard regression proving unobservable sessions neither
  consume nor refresh expired pins;
- corrected Rust QUIC documentation and the shared guard oracle from
  measured-unknown wording to `opt-in-unobservable`; and
- renumbered the core-mutants note from 020 to 021 after pin-fuzz took
  note 020.

A fresh bite check in the first rehearsal showed that changing
`observe_unknown_suite` from `Session::unobservable` to measured-unbound
evidence made the new Rust guard regression fail. That plant was reverted
immediately.

## Acceptance results on `436d16f`

| Area | Command/scope | Result |
|---|---|---|
| Rust core formatting | `cd impl && cargo fmt --all --check` | pass |
| Rust core lint | `cd impl && cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Rust core tests | `cd impl && cargo test --workspace` | pass: json vectors 11/11; model check 1 passed + 1 ignored deep run in 41.30s; pin adversarial 1/1; pin fuzz 1/1; properties 12/12; regressions 32/32; vectors 56/56; normal doctest 1/1; compile-fail doctests 2/2 |
| Rust guard formatting/lint/tests | `cd impl/picr-libp2p-rs && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` | pass: 14/14 lib, 4/4 QUIC, 4/4 TCP |
| Python core | `cd impl/picr-py && python3 -m unittest discover -s tests -v` | pass: 120 ran, `OK (skipped=1)`; the skipped fixture is the generated-trace replay outside difftest |
| Python guard | QUIC-capable Python 3.12 venv, `python -m unittest discover -s tests -v` | pass: 58/58 |
| JavaScript core | `cd impl/picr-js && npm test` | pass: 424/424; `npx tsc --noEmit` clean |
| JavaScript guard | `cd impl/picr-libp2p-js && npm ci && npx tsc --noEmit && npm test` | pass: 19/19; TypeScript check clean |
| Go core | `cd impl/picr-go && gofmt -l . && go vet ./... && go test -race ./...` | pass; gofmt and vet clean, JSON-counted 438 test pass events across 18 top-level tests |
| Go guard | `cd impl/picr-libp2p-go && gofmt -l . && go vet ./... && go test -race ./...` | pass; gofmt and vet clean, 31/31 top-level tests |
| Interop | `tools/interop/run.sh` | pass: scenarios a-d passed; one earlier run hit a listener-exit timeout without a dialer summary and an immediate no-code-change rerun passed, so it was treated as harness flakiness |
| Differential | `PICR_REQUIRE_ALL_REPLAYS=1 tools/difftest.sh 20 200` | pass: 20/20 seeds, 4000 pin cases, 69,291 pin steps, 4000 each negotiation expected/verify/decode cases, Go and JS replay enabled, 29s |

## Integration facts Reddux should understand

1. **Typed evidence is in the integration.** The core-mutants branch
   topology makes it inseparable. Rust now uses typed evidence while Go,
   JavaScript and Python still use the legacy boolean session shape.
   Shared vectors remain green through the documented translation rule;
   shared unobservable vector cases are deferred until the other ports
   implement the same model.
2. **Typed evidence is implementation/API hardening, not normative spec
   yet.** `spec/draft-v0.2.md` still describes the legacy session fields.
   The candidate language lives in
   `docs/design/typed-evidence-spec-draft.md`, and migration guidance lives
   in `impl/picr-core/MIGRATION.md`.
3. **Rust QUIC observation means unobservable evidence.** With observation
   enabled, Rust QUIC sessions are authenticated but unobservable. Global
   floors and static pins still refuse them, and the audit trail records
   `SuiteUnknown` plus `TransportUnobserved`, but learned pins are neither
   read nor written. There is no `SuiteWeakened`, refresh, or lazy expiry
   from QUIC evidence.
4. **`observe_unknown_suite` is a historical method name.** It now creates
   `Session::unobservable`, not a measured unknown-suite session. Renaming
   it is an API decision, not a semantic one.
5. **The Go aliasing divergence is fixed.** `Restore`, `Pin`, and `Pins`
   clone `LastSuite`; the three-arm regression is active. Rust, Python and
   JavaScript have regression coverage proving their pin boundaries do not
   expose mutable store state.
6. **Legacy parallel history is in the graph once.** Because
   `feat/core-suite-changed` is tree-identical to `night-2026-12-11`, this
   is an ancestry choice rather than new content. A future reconstruction
   that wants a cleaner graph can omit both content-complete legacy
   branches, but then it is not the exact rehearsal tested here.
7. **Normative persistence wording is pinned.** `restore` never purges
   stale records, counts stale occupants for a new-peer capacity check,
   permits same-peer replacement because occupancy does not increase, and
   treats `last_suite` as audit-only even when forged.

## Remaining non-blockers

- The pin-fuzz harness does not generate `Session::unobservable`; that
  evidence kind is covered exhaustively in `model_check`, in typed JSON
  runner marker tests, and at the Rust guard layer.
- Python's generated-trace unit fixture is skipped outside the
  differential harness; the differential harness itself passed with all
  replays enabled.
- The Python QUIC integration tests depend on prototype aioquic
  monkeypatching documented in `impl/picr-libp2p-py/README.md`. They pass
  with the documented libp2p 0.8.3/aioquic 1.9.3 environment, but that
  dependency remains prototype-grade.
- Browser WebTransport/WebRTC remain unguarded in the JavaScript prototype.
  This is honestly marked in `tests/vectors/guard_mapping.json`, not hidden
  as partial support.
