# Public-tree tidy plan

Date: 2026-12-14  
Status: inventory only; this plan does not delete or move anything

## Purpose and method

The public tree still contains several notes written for the local
development/review process rather than for a reader who encounters PICR as
a public research repository. This document lists those candidates so a
later cleanup can be deliberate. Nothing here is a deletion instruction by
itself.

The scan covered tracked Markdown, source comments, scripts, and specs for
local paths, `STATUS`/meeting-context references, `.t3` paths, ephemeral
branch names, chair/ruling language, and agent/model labels. It found **no
operational references** to local home-directory paths, tool-state paths,
the external upstream status file, or the external meeting-context files.
The only occurrences of those names are the scan-pattern mentions in this
inventory itself, not references used by the documentation. The internal
material is instead mostly branch-topology history, review-process language,
and raw research process logs.

## High-confidence internal process artifacts

These files are internal-only in their current form. They are candidates
for removal, relocation outside the public tree, or replacement by a
curated public summary in a later milestone.

| Path | Why it is internal | Suggested later disposition |
|---|---|---|
| `docs/design/merge-plan.md` | A merge rehearsal record tied to ephemeral branches (`merge-rehearsal`, `night-2026-12-11`, multiple `feat/`/`research/`/`fix/` names), local acceptance runs, and integration instructions. Useful during that rehearsal, not public design documentation. | Remove from the public tree after confirming the integrated content is represented in the changelog/spec. If topology matters, keep it in development records outside the repository. |
| `docs/design/typed-evidence-decision-packet.md` | Explicit pre-merge decision packet framed around a chair decision and the rehearsal branch. It is review correspondence, not durable protocol documentation. | Extract any still-relevant typed-evidence rationale into neutral spec/design text, then remove or archive the packet. |
| `docs/design/typed-evidence-spec-draft.md` | Contains useful candidate semantics, but the current text is inseparable from chair/ruling questions and `merge-rehearsal` line references. It also describes a transitional implementation state rather than the current public contract. | Rewrite the reusable parts as a neutral typed-evidence design note or spec update; do not publish the chair/ruling version as-is. |
| `docs/research/log.md` | Raw chronological research log. It has provenance value, but it is a process journal rather than a curated public analysis. | Replace with a short curated bibliography or fold key source citations into the topical notes; then remove the raw log from the public tree if desired. |
| `docs/research/README.md` | Index of the research process. Its value depends on which research notes remain. | Reassess after the research-note cleanup. If only curated public analyses remain, rewrite it as a reading guide; otherwise remove it with the internal notes. |
| `docs/research/018-pin-import-adversarial.md` | Valuable adversarial-test history, but written as a branch/review audit with merge-rehearsal status updates and references to feature branches. | Prefer rewriting the durable cases into `tests/vectors/README.md` or a neutral adversarial-testing note. Remove the process version after that extraction. |
| `docs/research/019-guard-hardening-audit.md` | Branch-scoped hardening audit with pre/post merge-rehearsal status language. | Extract surviving guard-edge requirements into the guard READMEs or test documentation; then remove the process audit. |
| `docs/research/020-pin-fuzz.md` | Useful fuzzing rationale, but contains explicit agent/model review labels (`swe-2-1`) and branch provenance. | Rewrite as a neutral fuzzing/invariants document if the detail is worth keeping; otherwise remove with the process notes. |
| `docs/research/021-core-mutants.md` | Mutation-testing process report tied to a research branch. The survivor analysis may be useful, but the presentation is an internal audit artifact. | Convert the important survivor/kill analysis into a neutral testing note or keep only in development records. |

## Public-but-provenance-heavy files to clean rather than delete

| Path | Issue | Suggested later disposition |
|---|---|---|
| `CHANGELOG.md` | The unreleased entry explains content through `night-2026-12-11`, rehearsal-only branches, `merge-rehearsal`, and original development hashes. That is useful locally but not a release-facing changelog shape. | Before any release or publication, rewrite as user-visible changes grouped by topic. Keep precise provenance in development records, not in the public changelog. Do not flatten the current entry until the release line is actually being prepared. |
| `impl/picr-core/MIGRATION.md` | Public migration material, but it references the typed-evidence transition whose design documents are currently internal review artifacts. | Keep, but update it after the typed-evidence documentation is rewritten neutrally. |
| `tests/vectors/README.md` and implementation test comments | Some references point to research/audit notes as explanatory evidence. | After extraction, point them at neutral vector/testing documentation rather than branch-scoped audits. |

## Research notes that should not be classified as internal-only

Being in `docs/research/` does not by itself make a note internal. The
following are public design history or implementation evidence and should
be kept, though some need normal editorial maintenance:

- `docs/research/003-mls-negotiation.md` through
  `docs/research/009-prior-art-pinning.md`: literature and protocol
  analysis that explain the design space.
- `docs/research/010-libp2p-integration.md`,
  `docs/research/011-v0.2-redesign.md`, and
  `docs/research/013-open-questions-proposals.md`: design rationale and
  open design questions. Note 011 is cited by the spec and explainer.
  Its older operational claims should be reviewed as the design evolves,
  but that is ordinary documentation maintenance, not a reason to treat
  the note as an internal artifact.
- `docs/research/012-rust-libp2p-integration.md`,
  `docs/research/014-go-libp2p-integration.md`,
  `docs/research/015-js-libp2p-integration.md`, and
  `docs/research/016-py-libp2p-quic.md`: implementation evidence cited by
  the integration guide and guard READMEs. They are long, but they record
  upstream API facts that are otherwise easy to lose.
- `docs/research/gap-analysis.md`: public landscape analysis explicitly
  referenced by `CONTRIBUTING.md`.

Note 011 cites go-libp2p issue #142 as rollback-breakage evidence. That
citation is accurate in the narrow sense used there: the issue describes a
node remembering a newer application-protocol preference after the peer
rolls back, causing communication failure. The note nevertheless needed a
superseded-default banner because its original learned-pin `Log` default is
not the implemented v0.2 decision. That banner is now part of the note;
future editorial work should keep historical design rationale separate from
current operational documentation.

## Suggested later cleanup order

Do not perform these steps as part of this inventory milestone.

1. Decide the public home for typed-evidence semantics and rewrite that
   material neutrally in the spec or a design note.
2. Extract durable adversarial/fuzz/mutation requirements into neutral
   testing documentation.
3. Update inbound links in `impl/README.md`, implementation READMEs,
   `docs/explainer.md`, `docs/integration-guide.md`, `spec/README.md`,
   and test comments so they no longer depend on process artifacts.
4. Rewrite `CHANGELOG.md` only when preparing an actual release line.
5. Remove or relocate the high-confidence process artifacts in a separate
   reviewable change.
6. Run `tools/check_docs.sh` and the full test matrix after any move or
   deletion.

## Explicit non-findings

- Outside the scan-pattern mentions in this inventory, no tracked file in
  the public tree currently references the external meeting-context files
  or the upstream status file used by the local workflow.
- Outside the scan-pattern mentions in this inventory, no tracked file
  contains a local absolute home-directory path or a local tool-state path.
- Generated artifacts under `tools/mitm/out/`, dependency directories,
  target directories, and the `.git` worktree pointer are not public-tree
  documentation and are excluded from this inventory.
