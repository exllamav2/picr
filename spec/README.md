# spec

The PICR specification.

- `draft-v0.md` — original skeleton, superseded, kept for history.
- `draft-v0.1.md` — current working draft. Design decisions backed by
  research notes in `../docs/research/` (003 MLS, 004 libp2p, 005 formal
  models, 006 DTN, 007 binding soundness, 008 migration state machine).

Key changes from v0 to v0.1:

- `PicrSelection` removed: selection is recomputed, never transmitted.
- P4 commitments dropped: no formal class beyond the other patterns.
- Three properties separated: no-confusion, no-substitution, no-regression.
- Migration state machine elevated to core protocol.
- Threat model expanded: control-flow attacks, withholding, Terrapin
  shape, KNOB shape, directionality.
- Conformance vectors grown from 6 to 16 numbered cases.
