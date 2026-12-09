# tests/

Conformance vectors and downgrade-attack scenarios, **not started**.

Each vector is a named scenario: inputs (handshake transcript fragments,
offers, expected negotiated suite, policy config) + expected verdict
(accept / reject / specific state-machine state). See
`spec/draft-v0.1.md` §10 for the vector catalogue (V1..V22).

The suite is designed to be implementation-agnostic: any PICR
implementation should be able to run the same vectors.
