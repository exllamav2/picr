# PICR Specification

**Status: draft v0, under active design. Nothing here is stable.**

The PICR specification defines a transport-agnostic mechanism for
cryptographic suite negotiation and migration, with downgrade-attack
resistance as a first-class requirement.

## Documents

| Doc | Contents | Status |
|---|---|---|
| [draft-v0.md](draft-v0.md) | Overview, negotiation record, binding patterns, migration state machine, threat model, open questions | skeleton |

## Reading order

1. `docs/research/gap-analysis.md`, why this exists
2. `docs/research/log.md`, what we surveyed and what we learned
3. `spec/draft-v0.md`, the current design

## How to review

- Spec review happens in `#spec` on Discord and via PRs.
- Attack the design, not the author. If a binding pattern is
  unsound, show the transcript.
- Formal-verification claims require machine-checked proofs; informal
  arguments are labelled as such.
