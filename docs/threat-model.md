# PICR threat model

This is the implementation-current threat model in plain terms, written
for the December 2026 prototype state. The normative design is
[spec draft v0.2](../spec/draft-v0.2.md); especially
[section 8](../spec/draft-v0.2.md#8-threat-model) and
[section 9](../spec/draft-v0.2.md#9-security-considerations). Where this
summary and the spec differ, treat the spec as the design intent and this
document as the statement of what the current code actually does.

## Attacker

The network attacker is an active person in the middle who can drop,
modify, reorder, replay, or inject packets. In particular, the attacker
can remove a strong security proposal before the security handshake, steer
multistream-select toward a weaker transport, or close a connection so a
peer tries another path. The attacker cannot break the cryptographic
primitives and does not control either endpoint.

PICR is directional. A pin on one host records what that host observed
about sessions with a peer; it does not prove what the peer observed in
return. Group membership manipulation, endpoint compromise, traffic
analysis, side channels, and bugs in cryptographic primitives are out of
scope.

## The two different mechanisms

PICR has two mechanisms that are easy to conflate:

1. **Per-handshake verification.** Both peers carry their offers inside
   an authenticated transcript, recompute the suite those offers imply,
   and abort before application data if the transport negotiated something
   else. This detects substitution during that handshake, but only when a
   binding profile actually carries and verifies the offers.
2. **Cross-session pinning.** Each host remembers what an authenticated
   peer has actually run before. A later session below the learned
   post-quantum level is a finding, bound or not. This detects regression over time, but
   it cannot protect first contact.

The four cores implement both checks. Stock libp2p transports carry
no PICR offers, and TLS has no PICR binding profile. The default guards
therefore use pinning without verified binding. Rust has a standalone
Noise codec. Only Go's experimental [BP-T Noise constructor](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile)
carries and verifies offers inside a real libp2p handshake.

**The scope of the offer matters.** Two Go peers can verify matching
classical Noise offers even after hybrid TLS was pinned. The offers
exclude the earlier TLS proposal, so the binding cannot show that
classical Noise was the peers' own choice. The store therefore compares
a bound session with the learned level like an unbound one, and the
default policy refuses it
(`TestRealTLSHybridPinMakesLaterBoundNoiseRefuse` in the Go guard).
Until 24 December 2026 a bound session was exempt, so turning BP-T on
made a host weaker than the stock wrapper.

**The negotiation check covers that choice.** It is EXPERIMENTAL and applies
the first mechanism to protocol ids instead of suites
([spec](../spec/bp-c-libp2p.md)). Two peers that both run it send each other
their lists of security protocols inside the secured channel, directly after
the handshake. If the lists select another protocol than the one that ran,
both close the connection. This needs no history. All four guards have the
check, and all four leave it off unless the host turns it on.

The accurate operational description of the default guards is therefore
**detect-on-change with trust on first use (TOFU)**, not first-contact
downgrade detection. In the
short form used by the milestone acceptance: **detect-on-change (TOFU), not
detect-downgrade**. PICR can compare later evidence with authenticated
evidence it has already pinned. It cannot know whether a weak first session
is the peer's honest maximum or an attacker's imposed minimum. Only the
negotiation check can tell these two apart, for the choice between TLS and
Noise and between two peers that run it.

This positioning matters because strict transport controls already exist in
some stacks. rust-libp2p's `require_post_quantum` mode
([libp2p/rust-libp2p#6854](https://github.com/libp2p/rust-libp2p/pull/6854))
offers and accepts only X25519MLKEM768 in TLS, so it refuses classical
TLS sessions outright. The mode is merged to rust-libp2p `main` but
unreleased (not in libp2p 0.57.1; see
[012](research/012-rust-libp2p-integration.md) §3). Deployments that can
require post-quantum cryptography should prefer that direct control. PICR
is for migration deployments that must retain classical fallback and need
evidence about regression.

The active loopback proof in `tools/mitm` is also not the first
multistream-select strip demonstration.
[`paschal533/pq-noise-artifacts/experiments/downgrade-demo-xlang`](https://github.com/paschal533/pq-noise-artifacts/tree/main/experiments/downgrade-demo-xlang)
previously demonstrated the attack between js-libp2p and py-libp2p with
transcript binding. PICR's distinct claim is narrower and complementary:
real TLS X25519MLKEM768 on stock rust-libp2p and go-libp2p endpoints, a
cross-implementation classical Noise fallback after a pin, application-layer
pin detection, and explicit false-positive/first-contact controls.

## Evidence and findings

The pin store is deliberately conservative about evidence:

- Only a session whose peer identity the transport authenticated can read
  or write per-peer state. Unauthenticated sessions receive global checks
  and audit labels, but cannot poison a victim's pin.
- The suite is the suite that actually ran, not the strongest suite that
  was configured or offered. An unreported or registry-unknown suite is
  level 0 and produces `SuiteUnknown`.
- A session is evidence only when it ran at PQ level 1 or above, or when
  its offer binding was verified. Refreshing an existing pin additionally
  requires evidence at or above the pin level. Stock classical Noise is level 0 and unbound. It cannot create a pin.
  Verified Go BP-T Noise can create a level-0 binding pin.
- If a live pin says the peer previously ran a higher level, a session
  below that level is `SuiteWeakened`, bound or not.
- If a live pin says the peer previously completed a verified binding, an
  unbound session is `BindingLost`. This is possible after a verified Go BP-T handshake or a restore.
- A verified binding does not exempt a session from that comparison,
  because it covers only the suites its offers list. Two honest peers
  whose offers list suites in different orders can therefore refuse each
  other below a learned pin. Offers should list the strongest suite first.
- Pins expire lazily after `max_age` without refreshing evidence. The
  reference default is 180 days. Post-expiry downgrade and binding-loss
  findings are best-effort audit signals and are always log-only.
- Records are bounded by `capacity` (100,000 by default). On insertion into a full store, the store purges stale records.
  If it is still full it emits `StoreFull` and leaves live pins intact.

The decided v0.2 default is narrow fail-closed behavior for live learned
pins: `on_weakened` is `Refuse` in all four core ports. A host can opt
out back to measurement-only behavior with `on_weakened = Log` (or the
equivalent field in each language). `on_binding_lost` and
`on_unknown_suite` remain `Log` by default. `BelowGlobalFloor` and
`BelowStaticPin` are different: those are explicit operator policy and
always refuse. Use a static pin for a peer that must be protected before
any history exists. The rationale and exact per-implementation behavior
are in [the enforcement decision](design/learned-pin-default-enforcement.md).

## What PICR detects today

| Case | Current result |
|---|---|
| A bound offer is altered and the checked result no longer matches what ran | The core verification API rejects the session, and a transport using it must abort. The demo and experimental Go BP-T Noise path check offers. Stock libp2p paths do not. |
| First contact is stripped from hybrid/PQ to classical | Not detectable as a downgrade by the pin store. A weak peer and a stripped peer are indistinguishable without prior state; the default policy accepts classical first contact without a static pin. |
| TLS is removed from the plaintext multistream-select negotiation, and both peers run the experimental negotiation check | Both peers refuse the connection, also on first contact, and before the pin store sees the session. `tools/mitm` demonstrates it with the attack that succeeds without the check. |
| The negotiation check finds a peer that does not run it | Accepted by default and counted as absent. An attacker cannot cause this state, because the peer's answer comes through the secured channel. Such a peer has the same protection as without the check. A host can refuse it. |
| A peer pinned at level 3 later completes an authenticated classical session on an observable transport, bound or not | `SuiteWeakened`; refused by default, or logged and accepted when the host explicitly sets `on_weakened = Log`. The guards demonstrate refusal with a level 3 TLS pin followed by plain Noise, and `tools/mitm` demonstrates both the log-only and refusing outcomes when an active loopback proxy forces the multistream-select fallback. |
| A session uses a suite the registry does not know, or the transport reports no suite for it | On a measurable path `SuiteUnknown` logs by default. The session counts as unbound at level 0. A live positive learned pin also produces `SuiteWeakened` and default refusal. Static pins, the global floor and unknown-suite policy can independently refuse. |
| The runtime or transport class cannot report what ran for this session (for example inbound TLS on Node 26) | `TransportUnobserved` plus `SuiteUnknown`. Global floors, static pins and the unknown-suite action still apply; the learned pin is neither read nor written. Unobservable is not a measured downgrade. |
| A peer that once bound its offer later stops binding | `BindingLost` on an observable, unbound session while the binding pin is live. Logs by default. |
| A live pin expires and a later session is below the old level | `Expired` plus best-effort `PostExpiryBelowPrior`, always logged rather than refused. |
| A peer moves between two suites at the same PQ level | Not a downgrade finding. A refreshing session can produce `SuiteChanged` as audit evidence, but it is not a verdict-changing signal. |

## What the current guards cover

“Covered” below means the session reaches `PinStore.observe`. It does not
mean the session provides positive evidence. Positive learned-floor
evidence requires a known suite at PQ level 1 or above, or a verified
binding.

| Stack | Covered paths in the prototype | Important gaps |
|---|---|---|
| rust-libp2p | TCP-style Noise/TLS through `PicrSecurity`; for TLS the rustls negotiated group is evidence. | QUIC does not use the security wrapper. With `quic_transport`, observation is on by default and unobservable. The explicit opt-out bypasses all checks. With observation on, global floors, static pins, and the unknown-suite action apply, but there is no positive suite evidence and the learned record is neither read nor written. WebRTC is unguarded unless the host wraps its transport with `self_securing_transport`, which observes it in the same way. |
| go-libp2p | TCP-style Noise/TLS through the wrapped `SecureTransport`; TLS uses the negotiated group from `crypto/tls`. When the host installs `NewGater`, QUIC v1 and WebTransport report the negotiated outer QUIC TLS group, and WebRTC and every other connection that no wrapper has seen are unobservable. | The default QUIC mapper needs `Conn.As` to measure the group; without it QUIC-family sessions are unobservable. WebRTC gives no positive suite evidence because go-libp2p does not expose its DTLS group. Without the gater, QUIC, WebTransport, WebRTC and unwrapped connections are unguarded. |
| js-libp2p | TCP-style Noise/TLS through the wrapped `ConnectionEncrypter`. WebRTC, WebTransport and QUIC when the host installs `guardedGater`; these sessions are unobservable. On Node 26 the outbound TLS side reports the negotiated group and can read X25519MLKEM768; a reported finite-field or non-ephemeral group is level 0, not unobservable. The inbound TLS side cannot report the group (Node 26 returns no ephemeral key info on server sockets), so it is unobservable: it emits `SuiteUnknown`/`TransportUnobserved` without reading or writing the learned pin. | Without `guardedGater`, WebRTC, WebTransport and QUIC are unguarded. With it they still give no suite evidence, so a learned pin does not refuse them. Setting unknown-suite refusal on Node 26 still refuses honest inbound TLS because unobservable sessions emit `SuiteUnknown`. |
| py-libp2p | Security sessions passing through `GuardedUpgrader`, and all other connections through the prototype `add_conn` hook. QUIC and WebTransport report their group through private aioquic group capture. TLS reports it from Python 3.15 on. | Before Python 3.15, TLS over the upgrader is unobservable and never positive evidence. WebRTC is always unobservable, so a learned pin does not refuse it. QUIC capture is prototype-grade and can disappear if private aioquic internals change; then QUIC sessions are unobservable. If capture is installed but a connection records no group, the session is unobservable by default (logged); with `require_group_capture=True` it is an unknown suite (level 0), refused under a live pin, and sessions without capture are refused. |

A transport that never reaches `observe` is unguarded. Floors, static
pins, learned pins, and audit findings do not apply there. Enabling a
covered TCP path does not protect a WebRTC, WebTransport, or QUIC path
unless that path is explicitly covered as described above.

## What refusal means

For the TCP-style wrappers, refusal happens after the transport has
authenticated the peer but before the connection is exposed to muxer or
application use. Early muxer negotiation can already have selected a muxer
inside the security handshake, but no muxer or application data is accepted
for use. That is the useful enforcement point: a refused downgrade does
not become a normal libp2p connection. The negotiation check refuses at the
same point.

QUIC-family transports are less clean. The Go gater, Python `add_conn`
hook, and optional Rust transport hook run before normal swarm
registration or stream dispatch, but QUIC packets and stream bytes can
already have reached the local transport. Refusal means the connection is
not exposed to normal application handlers; it does not erase bytes that
were already on the wire or inside the transport.

Logging is weaker still. With the explicit `on_weakened = Log` opt-out,
a downgrade can succeed while producing audit events. Go, Rust and JavaScript each default to 1,024 queued
events. They discard the oldest events on overflow and count the loss.
Python returns events to the caller and its adapter logs them at INFO.
All four guards count pin-store verdicts and findings independently of
audit delivery. These totals do not count failed handshakes that never
reach the store or guarantee that an accepted connection reached the
application. In every stack the
host must persist or otherwise process the audit trail itself if it wants
a durable security record.

## What PICR does not protect

These are not implementation accidents; they are explicit limits of the
current design or deployment state:

- **First contact.** The pin store is detect-on-change/TOFU, not a
  first-contact downgrade detector. An attacker present since the first
  connection is indistinguishable from a peer that never upgraded. Static
  pins, a nonzero global floor and the experimental negotiation check are the
  only current pre-history prevention. The check needs both peers. It covers
  the choice between security protocols on connections that use
  multistream-select for it, not QUIC, WebTransport or WebRTC, and not the
  choice between transports.
- **Honest weak peers.** PICR does not force the ecosystem to upgrade. It
  detects regression against evidence, not weakness that was always
  there.
- **Post-quantum identity.** libp2p peer identities are classical today.
  PICR protects key-exchange migration evidence; it does not make peer
  authentication post-quantum secure.
- **Within-level strength loss.** Floors are coarse NIST PQ levels. Moving
  between two suites at the same level, including hybrid to PQ-only at
  the same level, is not a downgrade finding. `SuiteChanged` is audit
  evidence only.
- **PICR version rollback.** A future v3 peer forced back to v2 looks
  like an honest v2 peer. No version watermark is implemented.
- **Persistence tampering.** Anyone who can write the host's pin storage can
  lower or forge pins, in a [pin file](design/pin-files.md) or through
  `restore`. The checksum of the file only finds damage, and an older copy
  of the file is valid too.
- **Clock attacks.** The store needs a clock that does not go backwards.
  A forward jump expires pins early; a far-future refresh keeps them
  alive too long; backwards movement is treated as no time passing. The
  default process-local clocks cannot prove monotonic time across
  restarts. A restart with a clock that is behind does not weaken stored
  pins, because they keep their stored time. A pin that is first learned
  then can expire as soon as the clock is corrected.
- **Decay.** An attacker who can keep strong evidence from completing
  for `max_age` lets the pin expire. While the pin is live, the default
  `on_weakened = Refuse` blocks a weakened session. After expiry,
  a session below the old level is only logged
  (`PostExpiryBelowPrior`) unless another check independently refuses the session.
- **Store exhaustion.** Identity creation is cheap. An accepted, authenticated session with positive evidence
  creates a record for a new identity if space remains. Capacity prevents unbounded memory use, but a full
  store cannot pin new peers. Existing live pins are not evicted.
- **Availability attacks under strict policy.** With learned-weakening
  refusal enabled, as it is by default, an attacker who can keep a peer
  weak can turn a detection event into a connection failure. That is an
  explicit policy trade-off, not a mistake the store can detect.
- **Unguarded transports and bad host evidence.** A transport that
  bypasses `observe`, an adapter that reports offered rather than
  negotiated suites, or a wrapper around a non-authenticating transport
  invalidates the evidence model. PICR cannot detect those integration
  errors by itself.

## Host obligations that are security-critical

A host using these prototypes must:

1. pass every enabled authenticated transport through an observation
   path, or treat uncovered transports as unguarded;
2. use the authenticated peer identity returned by the transport, never
   the address that was dialed;
3. report the suite that actually ran, never the configured or offered
   suite;
4. never wrap plaintext or other non-authenticating security transports;
5. serialize all calls on a shared store, including reads and saves;
6. use a monotone clock across process restarts when pins are persisted;
7. persist pins if protection must survive restart, protect that storage
   as security-sensitive state, and treat restore input as trusted host
   state. A guard that the host opens with a
   [pin file](design/pin-files.md) saves its pins by itself;
8. process events before acting on a verdict and monitor queue loss;
9. close the connection on `Refuse`; and
10. choose `Log` versus `Refuse` deliberately. The default blocks a live
    pinned-peer weakening; unknown-suite and binding-loss findings remain
    detection-only unless separately configured.

