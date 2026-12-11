# tests/

The tests live next to the code in `impl/picr-core/tests/` and run with
`cargo test -p picr-core` from `impl/`.

- `vectors.rs`: conformance cases. Offer encodings and every decode
  error, `expected` and `verify`, and each pin store rule from spec
  draft v0.2 §7 (unauthenticated input, evidence, binding pins, expiry,
  capacity, reset, static pins, dialer queries, restore).
- `regressions.rs`: one test per bug found while reviewing v0.1,
  including the nine proof tests from the security review, ported to
  the v0.2 API so they stay fixed. Each test says what v0.1 got wrong.
- `properties.rs`: property tests with proptest. Round trip and
  injectivity of the encoding, decode never panics, both peers compute
  the same `expected`, unauthenticated and refused sessions never change
  state, the watermark only drops by expiry or reset, capacity is never
  exceeded.

The hex vectors in spec draft v0.2 §10 are checked against the code.
To check that the tests have teeth, we plant deliberate bugs in the
library (accept any suite, ignore the responder's floor, let
unauthenticated input write state, skip expiry, and so on) and confirm
each one makes at least one test fail.

`vectors/` holds language neutral JSON cases for the offer encoding,
negotiation (`expected` and `verify`), the pin store, and the standard
suite table, so other implementations can run them; the Python port
in `impl/picr-py`, the Go port in `impl/picr-go` and the TypeScript
port in `impl/picr-js` do. `json_vectors.rs` checks every case against the
Rust code so the files cannot drift. `model_check.rs` is a bounded
exhaustive check of the pin store against an independent reference
model; its deeper run is `#[ignore]`d and run by hand.
