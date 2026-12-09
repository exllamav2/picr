# tests/

Conformance vectors and downgrade-attack scenarios, **not started**.

Each vector is a named scenario: inputs (handshake transcript fragments,
offers, selections, policy config) + expected verdict (accept /
reject / specific state-machine state). See `spec/draft-v0.md` §8 for
the planned vector list (V1-V6).

The suite is designed to be implementation-agnostic: any PICR
implementation should be able to run the same vectors.
