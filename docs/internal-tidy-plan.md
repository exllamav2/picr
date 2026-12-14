# Internal-note tidy plan

Date: 2026-12-14  
Status: current inventory and disposition plan. This document does not
rewrite Git history and does not by itself delete or move anything.

## Purpose

This plan separates durable public documentation from notes written for
the local development, review, or release process. "Removed" below means
removed from the current public tree only; the content remains in normal
Git history. The scan covered `docs/research/`, `docs/design/`, root
Markdown files, implementation documentation, and status-like filenames.

## Process notes already replaced or removed from the current tree

| Former path | Disposition in current history |
|---|---|
| `docs/design/merge-plan.md` | Removed from the current tree in `bacdd4f` after the integrated content was represented in normal project documentation. |
| `docs/design/typed-evidence-decision-packet.md` and `docs/design/typed-evidence-spec-draft.md` | Replaced in `7ccb4d7` by the neutral implementation design note `docs/design/typed-evidence.md`. |
| `docs/research/log.md` | Removed in `754c3f`; `docs/research/README.md` is now a curated reading guide rather than a process journal index. |
| `docs/research/018-pin-import-adversarial.md`, `019-guard-hardening-audit.md`, `020-pin-fuzz.md`, and `021-core-mutants.md` | Replaced in `6969095` by the neutral verification/invariant documentation in `docs/testing.md`, with inbound references updated. |
| `docs/design/public-tree-tidy-plan.md` | Retired in `ff3e81a` after the above dispositions were completed. |

## Current inventory

High-confidence internal-only research or design notes remaining in the
tracked tree: **none found**.

STATUS-, PROGRESS-, TODO-, NOTES-, or meeting-style tracked files: **none
found**. `CHANGELOG.md` is present, but it is ordinary public release
documentation rather than a local status file.

Release-process documents intentionally present for the local alpha
preparation are:

- `docs/release-checklist.md`
- `docs/alpha-decisions-for-owner.md`
- `docs/internal-tidy-plan.md`

These are not protocol design notes. They are retained because the alpha
is still local and the owner needs an exact record of remaining release
decisions and evidence. If a public source snapshot or registry release is
prepared later, review whether they should remain in the published tree or
be moved to release records outside the repository.

## Research and design notes intentionally kept

The remaining files under `docs/research/` are public design history or
implementation evidence, not internal process artifacts:

- `003` through `010`: literature, protocol, and integration analysis
  behind the design space;
- `011` and `013`: v0.2 design rationale and open design questions;
- `012`, `014`, `015`, and `016`: upstream rust/go/js/py libp2p evidence
  cited by integration and guard documentation;
- `gap-analysis.md`: public landscape analysis;
- `README.md`: curated reading guide.

The remaining files under `docs/design/` are neutral current design
notes: `typed-evidence.md` and `learned-pin-default-enforcement.md`.

## Residual cleanup applied in this inventory

One residual provenance reference in `docs/research/015` said a probe
script was in a local scratchpad without providing that script to readers.
The sentence now describes the loopback probe directly. No technical
content or result was changed.

The protected-branch name in `docs/release-checklist.md` is intentional
release-process information, not an accidental internal note.

## Scan non-findings

Apart from the intentional release-process documents listed above, the
current tracked tree has no operational references to external status or
meeting-context files, no absolute home-directory or tool-state paths, no
ephemeral merge-rehearsal instructions, and no agent/model attribution
labels. Generated output directories, dependency directories, build
directories, and Git metadata are not public documentation and are outside
this inventory.

## Remaining actions

1. Keep new process journals, review correspondence, local status notes,
   and ephemeral branch instructions outside the public tree.
2. If release-process documents are not meant to be part of an eventual
   public source artifact, move them to release records at that point;
   do not rewrite existing Git history.
3. After any future move or deletion, run `tools/check_docs.sh` and the
   full verification matrix.
