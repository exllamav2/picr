# picr-core

Rust reference implementation of the PICR v0.2 core. It is pure logic:
no cryptography, no network I/O, and no runtime dependencies. The host
transport authenticates the peer, performs the key exchange, carries the
offers inside its authenticated handshake, and passes time in explicitly.

The crate provides:

- the standard suite registry and strict suite/offer encoding;
- the recompute-and-compare negotiation check, including the typed
  `VerifiedBinding` evidence produced by `verify_binding` and
  `verify_binding_as`;
- the per-peer learned-pin store, its refusal policy, findings, audit
  events, capacity rules, expiry, persistence export, and restore checks;
- typed peer-authentication evidence so unauthenticated transport input
  cannot accidentally read or write per-peer pins.

This is research/prototype software prepared as part of the local
`0.2.0-alpha` line. It has not been tagged or published from this crate
manifest alone; see the repository changelog and release checklist for
the current release state.

## Use

The integration boundary is deliberately small:

1. Encode and transport local offers according to a binding profile.
2. After the authenticated handshake, verify the pair with
   `verify_binding` or `verify_binding_as`.
3. Construct `Session::bound` only from that verified token; otherwise
   use `Session::unbound`.
4. Authenticate the peer identity with `AuthenticatedPeer` and pass the
   session to `PinStore::observe` before application data.
5. Enforce the returned verdict and persist or emit the audit events.

See `MIGRATION.md` for the typed-evidence migration notes and the
repository `docs/integration-guide.md` for transport integration rules.

## Test

From the repository `impl/` workspace:

```sh
cargo test -p picr-core
```

The crate is checked against the shared JSON vectors in
`tests/vectors/`, regression tests, property tests, adversarial pin-store
vectors, generative invariants, compile-fail typed-evidence doctests,
and a bounded exhaustive model check.

## License

Apache-2.0. See `LICENSE`.
