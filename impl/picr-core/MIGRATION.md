# Migrating to the typed evidence API

This crate now represents two pin store security facts as values that
only the relevant check can produce. The design rationale and exact
evidence mapping are in
[the typed-evidence note](../../docs/design/typed-evidence.md).

## Negotiation check

Old:

```rust
let suite = verify(&initiator, &responder, actual, &registry)?;
let suite = verify_as(role, &local, &remote, actual, &registry)?;
```

New, when the result feeds a pin store:

```rust
let binding = verify_binding(&initiator, &responder, actual, &registry)?;
let binding = verify_binding_as(role, &local, &remote, actual, &registry)?;
let suite = binding.suite();
```

`verify` and `verify_as` still exist for callers that need only the
suite. They cannot produce evidence for `Session::bound`.

## Session construction

Old:

```rust
let session = Session {
    time,
    identity_authenticated,
    suite,
    binding_verified,
};
```

New:

```rust
let bound = Session::bound(time, binding);
let unbound = Session::unbound(time, suite);
```

A legacy `binding_verified = true` input with no known suite has no
typed equivalent because verification cannot succeed in that state.
The old store treated it as unbound for findings and pin state, so the
decision preserving migration is `Session::unbound(time, suite)`.

## Authenticated observation

Old:

```rust
pins.observe(&peer, &session, &registry);
```

New, when the transport authenticated the peer identity:

```rust
let authenticated =
    AuthenticatedPeer::authenticate_with(&peer, |key| transport_authenticated(key))
        .expect("the transport authenticated this peer");
pins.observe(&authenticated, &session, &registry);
```

The closure must run or report the transport's identity verification,
not the fact that the peer was dialed.

New, when the identity was not authenticated:

```rust
pins.observe_unauthenticated(&peer, &session, &registry);
```

The unauthenticated path applies global findings and neither reads nor
writes per-peer state.

Use the `AuthenticatedPeer` and `VerifiedBinding` values produced for
the connection being observed. The types prevent accidentally writing
the flags without running the checks; they do not prove freshness if a
host deliberately reuses a token across connections.

`PinStore::restore` and the snapshot loaders accept persisted
`Pin` records with `binding: true` without a live `VerifiedBinding`. That is deliberate, since
restore reloads state the store itself produced earlier, but it means
the typed guarantee covers live observations only. Restore only records
your own store exported, from storage you trust.

## Transports that cannot report a suite

Old:

```rust
let session = Session {
    time,
    identity_authenticated: true,
    suite: None,
    binding_verified: false,
};
pins.observe(&authenticated, &session, &registry);
```

`suite: None` reads as a measured level 0, so a live pin mints
`SuiteWeakened` or `BindingLost` against the peer and can refuse the
session outright under a `Refuse` action.

New, when the transport class can never report the suite:

```rust
let session = Session::unobservable(time);
pins.observe(&authenticated, &session, &registry);
```

An unobservable session still counts as level 0 for the global floor
and still cannot waive a static pin, but the learned record is neither
read nor written: no `SuiteWeakened`, `BindingLost`, or post expiry
finding is minted, no refresh happens, and a `TransportUnobserved`
event marks the observation as host provenance rather than peer
evidence.

Keep `Session::unbound(time, None)` for the different case where the
transport reports suites but this session had none to report, and
`Session::unbound(time, Some(id))` for a suite the registry does not
map. Both remain measurable peer evidence.

## Restoring pins

Old:

```rust
let accepted = pins.restore(peer, pin, now);
```

New:

```rust
let accepted = pins.restore(peer, pin);
```

`restore` used to reject a record dated after `now`. It now keeps such a
record as stored, so it does not need the time. A host that starts before
its clock is right keeps its pins this way.
