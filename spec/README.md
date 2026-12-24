# spec

The PICR specification.

- `draft-v0.md`: original skeleton, superseded, kept for history.
- `draft-v0.2.md`: current working draft. Shared suite registry, a
  smaller offer, and a per-peer pin store in place of the v0.1 state
  machine. The reasons are in `../docs/research/011-v0.2-redesign.md`;
  the draft opens with a list of changes from v0.1.
- `draft-v0.1.md`: previous draft, superseded, kept for history. Backed
  by research notes 003 to 010 in `../docs/research/`.
- `bp-t-noise.md`: EXPERIMENTAL draft of a Noise carriage for the PICR offer (BP-T); not normative.
- `bp-c-libp2p.md`: EXPERIMENTAL check of the choice between TLS and Noise in
  libp2p (BP-C), the negotiation check of the guards; not normative.

Key changes from v0 to v0.1:

- `PicrSelection` removed: selection is recomputed, never transmitted.
- P4 commitments dropped: no formal class beyond the other patterns.
- Three properties separated: no-confusion, no-substitution, no-regression.
- Migration state machine elevated to core protocol, and framed as
  per-peer pinning: CLASSICAL state removed (weak observations carry no
  information), no clock-driven elevation, static vs learned floors,
  expiry, operator reset.
- Recompute-and-compare predicate now enforces both declared floors and
  requires offers sorted per their declared rank policy.
- Threat model expanded: control-flow attacks, withholding, Terrapin
  shape, KNOB shape, directionality.
- Conformance vectors grown from 6 to 21 numbered cases (V1 to V22, V2 retired).
