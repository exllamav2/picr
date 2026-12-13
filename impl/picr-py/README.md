# picr-py

Python port of the PICR reference core, `impl/picr-core` in Rust. Rust
is the reference implementation; this package mirrors it so the logic
is available to Python hosts and backs the prototype py-libp2p downgrade
guard in `impl/picr-libp2p-py`. Where the two ever disagree, the Rust code
is correct.

Standard library only, no dependencies, Python 3.11 or newer.

## Run the tests

```
cd impl/picr-py
python3 -m unittest discover -s tests -v
```

The tests replay every case in `tests/vectors/` at the repo root
(`tests/vectors/offer.json`, `tests/vectors/registry.json`,
`tests/vectors/nego.json`, `tests/vectors/pin.json`,
`tests/vectors/pin_adversarial.json`, and
`tests/vectors/standard_registry.json`, the same files the Rust crate
is checked against), plus handwritten ports of the important Rust
regression tests.

## Input validation

Python cannot rely on Rust's static types, so the port checks numeric,
boolean, and enum domains at runtime. Suite ids must be integers in
the u16 range, PQ levels in the u8 range, times in the u64 range, and
capacity in the usize range. `bool` is not accepted as an integer,
security flags must be real bools, and policy actions must be `Action`
members.

Well typed values that violate PICR rules keep the existing error types,
such as `MinPqLevelOutOfRange` and `LevelAboveMax`. Values Rust could
not represent raise `TypeError` or `ValueError`; for pin configuration
those exceptions are `ConfigError` subclasses that also inherit from the
builtin type. `PinStore` copies its policy on construction, and
`policy()` returns a copy, so later mutation of a caller owned policy
object cannot change store behavior.

## Layout

Module by module, mirroring `impl/picr-core/src`:

- `picr/suite.py` vs `impl/picr-core/src/suite.rs`: suite ids (IANA
  TLS Supported Groups codepoints), `SuiteInfo`, `SuiteRegistry`
  (`try_new`, `new`, `standard`, `standard_with`, `check_own_offer`),
  `RegistryError`, the `group` codepoint constants,
  `STANDARD_REGISTRY_VERSION`.
- `picr/offer.py` vs `impl/picr-core/src/offer.rs`: `Offer` with the
  canonical big-endian encoding (`encode`, `decode`, `validate`),
  `OfferError`, `PICR_VERSION`, `MAX_SUITES`.
- `picr/nego.py` vs `impl/picr-core/src/nego.rs`: `expected`,
  `verify`, `verify_as`, `Role`, `NegoError`.
- `picr/pin.py` vs `impl/picr-core/src/pin.rs`: `PinPolicy`,
  `Session`, `Finding`, `EventKind`, `AuditEvent`, `Outcome`, `Pin`,
  `PinStore` (`observe`, `reset`, `restore`, `pin`,
  `required_pq_level`, `binding_expected`, `set_static_pin`,
  `clear_static_pin`, `iter`), `Action`, `Verdict`, `ConfigError`.

## Mapping notes

- Rust `Result<T, E>` becomes a returned value or a raised exception.
  Error variants are exception subclasses of `OfferError`,
  `NegoError`, `RegistryError` and `ConfigError`, named after the Rust
  variants and carrying the same payloads (`err.suite`, `err.level`,
  `err.expected`, `err.actual`, `err.error`, ...). `check_own_offer`
  returns the first unknown suite id or None.
- Rust enums with data (`Finding`, `EventKind`) are frozen dataclasses
  sharing a base class. `EventKind::Finding` is spelled `FindingEvent`
  here because `Finding` is already the findings base class, and
  `Raised { from, to }` uses the fields `from_` and `to` because
  `from` is a Python keyword.
- `SuiteInfo.hybrid(level)` is the hybrid constructor; the field is
  `is_hybrid` so the two do not collide.
- `u64` saturating subtraction becomes `max(0, a - b)`; Python ints
  are unbounded so timestamps never wrap, matching the saturation
  semantics.
- Rust `HashMap` has unspecified iteration order. The Python store
  iterates in insertion order, which only changes audit event order
  for a capacity purge that expires several records at once. The
  vector and differential runners put each run of consecutive
  `Expired` events in a canonical order before comparing, so those
  cases still match.
