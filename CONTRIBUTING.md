# Contributing to PICR

PICR is early research, not a product. Contributions are welcome at every
stage: research, spec review, adversarial test cases, docs and
implementation.

## What is most useful right now

1. **Adversarial review of the gap analysis**:
   [`docs/research/gap-analysis.md`](docs/research/gap-analysis.md).
   Tell us where we're wrong about what exists.
2. **Downgrade-attack scenarios**: real or hypothetical handshake
   transcripts where suite negotiation can be stripped, forged, or
   rolled back. These become conformance vectors.
3. **Protocol implementer perspective**: if you maintain or integrate
   Noise, libp2p, QUIC, custom RPC, DTN/BPSec, or similar: what would
   this layer need to look like for you to adopt it?
4. **Formal methods**: ProVerif/Tamarin experience welcome; the
   security model will need machine-checked proofs eventually.

## Ground rules

- Research before claims. No "we solved X" without a demonstration.
- Specs get reviewed like code, expect serious pushback on the design.
- Everything is Apache-2.0. By contributing you agree your work is
  licensed the same way.
- Be excellent to each other. Critique ideas, not people.


## Test policy

New behaviour needs a test. Bug fixes should start from a failing
regression case when practical; cross-port behaviour should be pinned in
the shared vectors or differential traces; integration behaviour should
assert the security effect, not merely the absence of an exception. Do
not delete or weaken a failing test to make a change pass.

## Repo layout

- `docs/research/`: dated research notes and analyses
- `spec/`: the protocol specification (draft until tagged otherwise)
- `impl/`: reference implementation
- `tests/`: conformance vectors
