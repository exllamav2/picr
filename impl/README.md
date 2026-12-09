# impl/

Reference implementation, **not started**. Blocked on spec stabilisation
(see `spec/draft-v0.1.md` open questions).

When built, this directory will contain a small, dependency-light
implementation sufficient to:

- parse/emit negotiation records,
- run the migration state machine,
- execute conformance vectors in `tests/`.

Language choice `[OPEN]`: Rust is the likely candidate (memory safety,
crypto ecosystem, easy FFI for bindings); final call after spec review.
