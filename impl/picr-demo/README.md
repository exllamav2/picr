# picr-demo

An in-process demonstration of a suite-stripping downgrade attack on a
real Noise handshake, and of PICR catching it. Written against the
picr-core v0.2 API.

## What it does

Two hosts negotiate a cipher suite and then run a Noise XX handshake.
The negotiation has the same shape as libp2p's multistream-select and
SSH's algorithm lists: the initiator announces an ordered list of
supported suites in plaintext, the responder picks the first one it
also supports, and both sides run that Noise pattern. The plaintext
list is covered by nothing, so a man in the middle can rewrite it.

Two suites are defined, as codepoints in one shared
`picr_core::SuiteRegistry` (the TLS named groups model). The demo
builds it with `SuiteRegistry::standard_with`, the standard table of
assigned TLS groups plus one private use entry:

- `0xfe00`: `Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s`, a real
  hybrid key exchange (x25519 plus the Kyber1024 KEM), registered as
  `SuiteInfo::hybrid(5)` because Kyber1024 is NIST category 5.
  `0xfe00` is the start of the TLS private use range: the assigned
  codepoint `0x11ec` names X25519MLKEM768, and this pattern runs
  round 3 Kyber1024 rather than FIPS 203 ML-KEM, so it must not
  claim that codepoint.
- `0x001d`: `Noise_XX_25519_ChaChaPoly_BLAKE2s`, X25519's assigned
  TLS codepoint, registered as `SuiteInfo::classical()` (pq_level 0).

A deployment also has a protocol version byte. `v1` is the current
protocol with PICR: each side's encoded `picr_core::Offer` (a version,
a `min_pq_level` floor, and the suites in preference order) rides
inside an encrypted Noise handshake payload, the responder's in
message 2 and the initiator's in message 3, where the Noise transcript
and the peer's static key cover it. This is binding profile BP-T from
spec section 6. `v0` is the old protocol: the same Noise XX, with no
offers.

The dialer checks right after message 2 arrives, before it sends
message 3 or any data; the responder checks after message 3. An offer
that is present but fails `Offer::decode` aborts the handshake with an
explicit reason; an absent offer is the distinct legacy path, where no
`VerifiedBinding` exists. `picr_core::verify_binding_as` recomputes the
negotiation from both authenticated offers (each side passes its own
role, so the argument order is always local then remote), returns the
binding token on success, and aborts on any mismatch.

Each completed session is then fed to the host's
`picr_core::PinStore`, keyed by a stable peer identity string that is
separate from the Noise static key concept. In libp2p this identity is
the peer ID; the demo keeps a pinned identity-to-key map per host and
builds an `AuthenticatedPeer` token only when the handshake completed
and the remote static key matches the key pinned for that peer. A pin
records the highest PQ level the peer has actually run with us, plus
whether it has ever completed a handshake with its offer bound and
verified; a later session below either is a finding. Before
connecting, the dialer prints `required_pq_level` and
`binding_expected` for the peer; it can put the former into its own
offer's `min_pq_level` so the handshake itself cannot settle below the
learned floor.

## Scenarios

1. **Clean hybrid run.** Hybrid is negotiated, `verify` passes on both
   sides, and each pin store raises the peer's watermark to pq_level 5
   and pins the binding (Raised and BindingPinned audit events).

2. **First contact, strip plus forced legacy.** The attacker rewrites
   the announcement to `v0` classical-only, so no offers are bound and
   there is no pin yet. The classical session is accepted and nothing
   is logged: a first-contact strip is indistinguishable from an
   honestly weak peer, and no handshake mechanism can catch it.

3. **Pinned peer, strip attack (explicit log-only measurement posture).**
   First the attacker strips only the plaintext announcement: the bound
   offers still let `verify` recompute the negotiation, and the dialer
   aborts after message 2 with a Mismatch. A real attacker must therefore
   also remove the binding by forcing `v0`. With `on_weakened = Log`
   explicitly selected, that session completes and the pin store logs
   SuiteWeakened and BindingLost for both sides.

4. **Same attack, default `on_weakened = Refuse`.** After a clean run
   establishes the pin, the strip is refused on both sides and the
   watermark stays at 5, because a refused session changes no state.

5. **Dialer prevention via `min_pq_level`.** The peer has rolled back
   to a classical-only build while keeping its identity and key, so
   its bound offer is truthful and `verify` passes. With the default
   floor of 0 the handshake completes, and then the pin store reports
   `SuiteWeakened`: a verified binding covers only the suites its offers
   list, so a bound session below the pin is compared with the level
   like an unbound one. Alice still runs the log-only posture of
   scenario 3, so the session is logged; the default policy refuses
   it. With the dialer's offer
   `min_pq_level` set from `required_pq_level`, the offers allow no
   mutually acceptable suite and the negotiation itself aborts after
   message 2: the handshake never settles below the floor.

6. **Tampering on the wire.** The attacker flips one bit of Noise
   message 2, which carries the responder's bound offer. The AEAD
   check fails and the handshake dies before `verify` runs. This is
   why a network attacker cannot edit a bound offer, only strip the
   plaintext announcement or force the legacy path.

7. **Inconsistent offer.** Not a network attack: a buggy or
   compromised responder whose bound offer disagrees with what its
   negotiation picked. The demo changes the payload before encryption,
   so it decodes, and `verify` aborts with a Mismatch.

8. **Malformed offer.** A peer sends its bound offer with a stray
   trailing byte. `Offer::decode` fails with TrailingBytes and the
   dialer aborts with the reason printed. A present but malformed
   offer is never treated as an absent one; the legacy path is only
   for a peer that sent no offer at all.

9. **Wrong static key.** An impostor serves the dialer's peer address
   with its own static key. Noise XX completes and the offers verify,
   but the remote static is not the key pinned for the expected peer,
   so no `AuthenticatedPeer` token exists. The unauthenticated pin
   store path emits Unauthenticated and reads and writes no per-peer
   state; the real peer's watermark is unchanged. The dialer closes the
   connection.

10. **Bound classical run, then forced legacy.** A pin is not only a
    PQ watermark: it also records whether the peer has ever bound its
    offer. Two peers whose only common suite is classical complete a
    bound handshake, so the pin learns level 0 plus BindingPinned.
    The attacker then forces the legacy path (no offers at all), and
    the pin store logs BindingLost even though the session is
    indistinguishable from an honestly older peer on the wire. This
    is the "a stripped extension looks like an older peer" case from
    py-libp2p PR #1310.

## How to run

From the repository root, with Rust 1.88 or newer, Cargo and a C compiler,

```sh
cd impl
cargo run -p picr-demo
```

Uses `snow` 0.10.3 with the `use-pqcrypto-kyber1024` feature (which
enables `hfs`). Building it requires a C compiler for the PQClean
Kyber1024 code.

## Honest limits

- First contact is not protected. If the very first observed session
  with a peer is weak, nothing distinguishes it from an honestly weak
  peer. Learned watermarks only work from the second contact onward,
  and an attacker who blocks a relationship longer than `max_age` can
  wait a pin out. Post-expiry audit is best effort. A capacity purge may already
  have removed the expired record.
- A live pinned-peer weakening is refused by default. Unknown-suite and
  binding-loss findings are logged unless their actions are tightened;
  additional pre-history enforcement comes from static pins or a dialer
  putting `required_pq_level` into its offer's `min_pq_level`.
- Identity is only as strong as the transport's authentication. The
  demo pins a peer name to an x25519 static key; libp2p peer IDs are
  classical signatures today, so a future quantum attacker could
  impersonate a peer. PICR protects key exchange against
  harvest-now-decrypt-later, not identity.
- Everything runs in one process. The attacker is a closure over wire
  bytes and plaintext payloads; there are no sockets, no timing
  behaviour, and no real network adversary.
- The suites are illustrative. Kyber1024 here is the PQClean
  implementation behind snow's hfs support, wired in to have a real
  hybrid pattern rather than a simulated one. It is round 3 Kyber, not
  FIPS 203 ML-KEM, and the two are not wire compatible. A real
  deployment would use X25519 plus ML-KEM-768 (as proposed for libp2p
  noiseHFS); snow 0.10.3 only ships a Kyber1024 KEM. PICR does not care
  which KEM sits behind a suite id, so the demo's point is unaffected.
- `Session` evidence is only as honest as the host and transport
  adapter that produce it. The demo reports the suite snow actually
  ran, builds the identity token only after the handshake completes
  and the static key matches, and never synthesizes an offer or a
  binding token for the legacy path. A host that lies to its own
  `PinStore` protects nobody.
