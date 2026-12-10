# Conformance vectors

Language neutral test vectors for PICR, exported from spec draft v0.2
section 10. A second implementation (for example the planned Python
port) can run the same cases. `impl/picr-core/tests/json_vectors.rs`
checks every case here against the Rust reference code, so the JSON
cannot drift from `impl/picr-core/src`.

These vectors cover the offer record only: encoding, decode
rejections, and the `expected`/`verify` negotiation check. Pin store
vectors are not exported yet; that part of the spec is still under
security review.

## registry.json

The example suite registry used by the negotiation vectors: a JSON
array of `{"id", "pq_level", "hybrid"}` objects, matching the table in
spec section 10.1.

## offer.json

Two arrays.

- `encode`: cases for `Offer::encode`. Fields: `name`, `version`,
  `min_pq_level`, `suites` (suite ids in preference order), and
  either `hex` (the exact expected encoding, lowercase hex, no `0x`
  prefix) or `error` (the `OfferError` the reference code returns).
- `decode_reject`: cases for `Offer::decode`. Fields: `name`, `hex`
  (the input bytes as lowercase hex, no `0x` prefix), and `error`.

## nego.json

Two arrays, `expected` (for `expected`) and `verify` (for `verify`).
Each case has `name`, `initiator` and `responder` objects of
`{"min_pq_level", "suites"}`, and `verify` cases also have `actual`
(the suite id the transport claims to have negotiated). `result` is
either `{"ok": "<suite id>"}` or `{"error": {...}}`.

## Formats

- Suite ids are strings of the form `"0x"` followed by exactly 4
  lowercase hex digits, for example `"0x11ec"`.
- Byte strings (`hex` fields) are lowercase hex with no `0x` prefix.
- Errors use `{"kind": "<VariantName>"}` plus the variant's payload
  field when it has one: `version`, `level`, `count`, or `suite` for
  `OfferError`; `expected` and `actual` for `Mismatch`; and a nested
  `error` object for `InitiatorMalformed` and `ResponderMalformed`.
