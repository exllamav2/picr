# tests/

Each port keeps its tests beside its implementation. Run the Rust core
suite with `cargo test -p picr-core` from `impl/`.

- `impl/picr-core/tests/vectors.rs`: conformance cases. Offer
  encodings and every decode error, `expected` and `verify`, and each
  pin store rule from spec draft v0.2 §7 (unauthenticated input,
  evidence, binding pins, expiry, capacity, reset, static pins, dialer
  queries, restore).
- `impl/picr-core/tests/regressions.rs`: one test per bug found while
  reviewing v0.1 and later integration reviews, ported to the current
  API so they stay fixed. Each test says what regression it pins.
- `impl/picr-core/tests/properties.rs`: property tests with proptest.
  Round trip and injectivity of the encoding, decode never panics, both
  peers compute the same `expected`, unauthenticated and refused
  sessions never change state, the watermark only drops by expiry or
  reset, capacity is never exceeded.
- `impl/picr-core/tests/pin_adversarial.rs`: the shared adversarial
  `last_suite`/restore vectors.
- `impl/picr-core/tests/pin_fuzz.rs`: generative pin-store invariant
  testing over randomized observe/restore/reset sequences.

The hex vectors in spec draft v0.2 §10.1 and §10.2 are checked against
the code through `vectors/offer.json` (see `vectors/README.md`).
To check that the tests have teeth, plant a deliberate bug in the
library (accept any suite, ignore the responder's floor, let
unauthenticated input write state, skip expiry, and so on) and confirm
at least one test fails. This is a manual check: no script in the repo
plants bugs, and CI does not run one.

`vectors/` holds language neutral JSON cases for the offer encoding,
negotiation (`expected` and `verify`), the pin store, and the standard
suite table, so other implementations can run them; the Python port
in `impl/picr-py`, the Go port in `impl/picr-go` and the TypeScript
port in `impl/picr-js` do. `impl/picr-core/tests/json_vectors.rs`
checks the main tables. `pin_adversarial.rs` and `persist_vectors.rs`
run the adversarial pin and PICRPINS cases. All four guards check
`guard_mapping.json`. Go and Rust check the experimental Noise codec
against `bp_t_noise.json`.
The same directory also contains test-only MITM decoder oracles for
multistream frames and TLS ClientHello rewrite inputs; those are harness
contracts, not PICR core wire formats, and are run by
`tools/mitm/test_decode_robustness.py`.

`impl/picr-core/tests/model_check.rs` is a bounded exhaustive check of
the pin store against an independent reference model; its deeper run is
`#[ignore]`d and run by hand.
