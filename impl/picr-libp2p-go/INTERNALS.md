# How the Go guard works inside

For maintainers of `picr-libp2p-go`. The [README](README.md) is for users. The
guard implements [draft v0.2](../../spec/draft-v0.2.md) section 7 for go-libp2p.
[Research note 014](../../docs/research/014-go-libp2p-integration.md) has the
first analysis of go-libp2p.

Line numbers below refer to go-libp2p v0.55.0 and quic-go v0.67.0.

## Two places that judge a session

**`Transport`** wraps one `sec.SecureTransport`. It leaves the protocol id and the
handshake to the inner Noise or TLS transport. After the inner `SecureInbound` or
`SecureOutbound` returns, and before the muxer or any application data, it

1. takes the authenticated peer from `SecureConn.RemotePeer()`, never the address
   that was dialed;
2. maps the security protocol to a suite, for `/tls/1.0.0` from the group that ran;
3. gives the store an unbound session through `PinStore.Observe`;
4. puts the audit events on a bounded channel; and
5. closes the connection and returns a `RefusedError` when the verdict is
   `VerdictRefuse`.

**`Gater`** judges what never passes a wrapped transport: QUIC, WebTransport and
WebRTC, and every security protocol that the host has not wrapped. Its
`InterceptUpgraded`

1. lets a session pass that the wrapped transport has already judged;
2. takes the authenticated peer from `network.Conn.RemotePeer()`;
3. reads `ConnectionState().TLS.CurveID` of a direct QUIC or WebTransport
   connection, which `network.Conn.As` leads to;
4. takes Noise by its name as X25519, and WebRTC and TLS that is not wrapped as
   unobservable;
5. holds a session of any other protocol against the pins of the peer that it claims,
   as level 0 without a binding, and writes nothing. It can be plaintext, which does
   not prove who the peer is ([section 7.6](../../spec/draft-v0.2.md#76-host-obligations));
6. gives the other sessions to the same store; and
7. returns false when the verdict is `VerdictRefuse`. go-libp2p then closes the
   connection with `ConnGated`.

`ConnState().Security` names the protocol, except to the peer that has dialed through a
relay (`p2p/protocol/circuitv2/client/conn.go:160-164`). There a session without a guard
counts as one of an unknown protocol when the guard wraps TLS, and as unobservable
otherwise. So a host with only the gater loses no honest TLS connection to a peer that it
has pinned over QUIC. But that host does not hold a dial through a relay against the
learned pin, also when an attacker has removed TLS. To wrap TLS closes this path.

All judges share one store behind one mutex, because `picr.PinStore` is not safe
for concurrent use and go-libp2p upgrades many connections at the same time. When
two handshakes overlap, their order in the store is the order in which they get the
mutex. go-libp2p has no global order for them.

**No session is judged twice.** Every Noise and TLS handshake makes a new key object
for the peer, and the upgraded connection returns the same object. The wrapped
transport marks it, and the gater takes the mark. This also works for a relayed
connection: its remote address starts with the address of the relay, but its key
exchange is its own. A transport of your own may hand out one key object for sessions
that overlap. The marks of an object are counted, so each of these sessions has one.

`NewTransport` on a transport that already has this guard returns the existing
wrapper. A wrapper for another guard is rejected. `TLSConstructor` and
`NoiseConstructor` reject a protocol id that belongs to another known implementation,
such as stock Noise under a hybrid Noise id, because the mapping would then name a
suite that did not run. Unknown private ids are fine.

## How the group is read

**TLS.** `p2p/security/tls/conn.go` lines 12 to 13 define the secure connection as a
struct that embeds `*tls.Conn`, and `transport.go` lines 168 to 169 store that
connection in it. So the method `ConnectionState()` of the standard library is there
on the `sec.SecureConn`. `TLSGroupSuite` asserts that small interface and reads
`CurveID`. No reflection is needed. The same upstream file reads the ALPN protocol
in this way at `transport.go` line 158.

**QUIC and WebTransport.** The way in is the upstream method `Conn.As`:

- `core/connmgr/gater.go:81-88` defines the `InterceptUpgraded` hook.
- `core/network/conn.go:91-103` defines the experimental `Conn.As` method.
- `p2p/net/swarm/swarm_conn.go:43-45` delegates it to the transport
  connection.
- `p2p/transport/quic/conn.go:28-35` exposes the underlying `**quic.Conn`.
- `p2p/transport/webtransport/conn.go:93-102` exposes the underlying
  `**quic.Conn` as well.
- `p2p/net/upgrader/conn.go:26-28` delegates `As` on a TCP-style upgraded
  connection only to its muxer, and the bundled yamux connection at
  `p2p/muxer/yamux/conn.go:16-22` exposes only `**yamux.Session`.

In quic-go, `interface.go:228-231` defines `ConnectionState.TLS` as a
`tls.ConnectionState`, and `connection.go:770-777` copies the current state before it
returns it. When `Conn.As` leads to no quic-go connection, the session is
unobservable. The address of a connection names the transport, but never the group.

## Suite mapping

| go-libp2p security protocol or transport | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group, such as `0x11ec` for X25519MLKEM768 |
| QUIC v1 or WebTransport | the negotiated outer QUIC TLS group, such as `0x11ec` for X25519MLKEM768 |
| WebRTC, and `/tls/1.0.0` that is not wrapped | not observable at the gater |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

- Only `/noise-mlkem768-hfs/0.1.0` counts as hybrid, because the specification names
  that id. The ids 0.2.0 and 0.3.0 belong to implementation drafts and stay unknown
  until the draft settles. No go-libp2p release has any of them.
- A mapper returns a `SuiteReport`. `SuiteRan(id)` is a measured suite.
  `SuiteMissing()` is level 0 and can refuse below a learned pin; it is also the zero
  value. `SuiteUnobservable()` means that the transport can never tell, and leaves the
  learned record alone. To report it for a transport that can tell turns off its
  learned pins.
- A `CurveID` of 0 is the measured suite 0 on TCP, QUIC and WebTransport, so a pin
  refuses it.
- [`guard_mapping.json`](../../tests/vectors/guard_mapping.json) is the shared list. The
  tests compare it with the production mapping in both directions.

## The gater of the application

go-libp2p has one gater slot: `options.go:395-399` returns an error for a second
`ConnectionGater` option. `NewGater` therefore takes the gater of the application and
passes the first four hooks on. At `InterceptUpgraded` both must agree. PICR observes
first. If it refuses, the application is not asked.

The order matches the wrapped transport: the handshake really took place, and a later
refusal by the application does not undo that. If the application refuses at an
earlier hook such as `InterceptSecured`, the connection never reaches
`InterceptUpgraded` and the gater observes nothing. A host that needs the other order
has to write its own composition, and then a refusal by the application can hide a
session from PICR.

## One option for the whole host

`Protect` changes the `libp2p.Config` that the options before it have filled. It wraps
the constructors in `SecurityTransports` and sets `ConnectionGater`.

- **It calls the constructor of the host and wraps the result.** So a TLS transport
  with settings of your own stays as it is. What this guard has already wrapped is
  not wrapped again.
- **It knows constructors only by their type.** fx fills in the parameters of a
  constructor, whatever they are. `Protect` accepts the parameters of `tls.New`, and
  as a result a stock transport, a `Transport` or a `sec.SecureTransport`, together
  with an error. It returns an error for everything else.
- **A check at the end.** An option cannot see what the next one does. So `Protect`
  adds a check with `libp2p.WithFxOption`. fx calls it when every option has been
  applied. The check is in an `fx.Module`, because fx calls the functions of modules
  first, so no swarm exists yet when the start fails. It looks for a constructor that
  does not have the type `protectedConstructor`, and for another gater. When an option
  adds a protocol that is there already, fx reports that before the check.
- **AutoNAT** dials with hosts of its own. go-libp2p gives them the same constructors
  and the same gater, but another key.

## Bytes before the refusal

Can a remote peer open a stream and deliver application bytes before
`InterceptUpgraded` returns false? Research note 014 left this open as OQ-G3. At the
QUIC layer yes, through the normal streams of libp2p no.

`p2p/net/swarm/swarm.go:392-399` calls `InterceptUpgraded` before the connection is in
the swarm. Lines `419-448` add it and start to accept streams only after the gater has
allowed it. A refused QUIC connection is therefore never registered, and protocol
handlers never get its streams.

QUIC itself does not wait for that.
`TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns` blocks the gate of the
listener, waits until the swarm of the dialer has registered its half, opens a raw
stream and writes `picr-oqg3-application-bytes`. The underlying quic-go connection of
the listener can read these bytes while its gate is still blocked and
`listener.Network().ConnsToPeer` is still empty. So `InterceptUpgraded` is not a point
before all activity on the wire.

## Early choice of the muxer

TLS can choose the muxer through ALPN, and Noise through its early data. Both happen
inside the handshake, so the muxer may be chosen before the guard judges. No muxer or
application data has been accepted by then, and a refusal closes the connection before
go-libp2p sets the muxer up.

`NoiseConstructor` leaves the `EarlyDataHandler` of the Noise transport alone.
`BindNoiseConstructor` needs the handler for the offer and therefore handles the muxer
list too: it sends the same list and sets the result in `ConnState()`. Note 014 shows
that a replaced handler without this loses the early choice without a word. The
transports of `Security` have it turned off, because the negotiation check runs before
the muxer is chosen.

## No binding with the stock transports

go-libp2p's Noise has no field for a PICR offer, and neither has TLS over TCP or QUIC.
The negotiation check compares protocol ids, not offers. So every session from
`NoiseConstructor`, `TLSConstructor` and the gater is unbound:

- None of them can set the binding latch. `BindingExpected` stays false and
  `BindingLost` cannot occur, unless the store has a binding from BP-T or a restore.
- An attacker who removes only a future binding extension looks like today's network.

## BP-T

The offer rides in the Noise handshake payload as protobuf field 1561, written as an
unknown field. `EarlyDataHandler.Received` and the unknown fields that go-libp2p keeps
make this possible.

- A malformed offer fails with `ErrOfferCarrierMalformed`, and a failed check wraps
  `ErrBindingVerify`. If the session mapper disagrees with the suite of the handshake,
  `ErrBindingSuite` prevents the observation.
- Every offered suite must be in the registry of the guard. The constructor rejects an
  unknown one.
- A verified session makes a pin with a binding at level 0. That arms `BindingLost`,
  which refuses only when `OnBindingLost` is `ActionRefuse`. It raises no level.
- js-libp2p skips unknown fields and does not keep them ([note 015,
  section 3](../../docs/research/015-js-libp2p-integration.md)), so it sees no offer.
- The Rust guard has the codec and checks the same vectors. rust-libp2p has no hook to
  carry or verify the field at the right time.
- `guard.TransportEvents()` and `DrainTransportEvents()` have the events of BP-T and of
  the negotiation check. They are separate from the events of the pin store and use
  the same capacity. `DroppedTransportEvents` counts their losses.

## Audit events under load

The queue drops the oldest event, so a session with several events can be half there.
The guard gives no guarantee that every event is delivered, and after a loss it cannot
say that every event was processed before the refusal, as section 7.6 of the
specification asks. A host that needs every event has to read all the time and choose a
capacity for its bursts.

`guard.Stats()` is a copy made under the mutex, so its fields describe the same
sessions. Finding fields count findings, and one session can have several.

## TLS settings of Go

`crypto/tls` uses hybrid groups by default. `GODEBUG=tlsmlkem=0` turns all of them off,
and `GODEBUG=tlssecpmlkem=0` only SecP256r1MLKEM768 and SecP384r1MLKEM1024. Both affect
TCP and QUIC. The guard cannot see the setting, only the group that ran, so the same
binary can report different suites in different environments.

The order of `Config.CurvePreferences` does not decide the group in TLS 1.3 in the way
that the negotiation check of PICR expects. TLS needs a binding profile of its own.
go-libp2p's QUIC transport has no `CurvePreferences` option at all.

## The module

This is a Go module of its own, so that `picr-go` needs no libp2p. Its `require` names
the released version of `picr-go`. A `replace` line points to `../picr-go` for work in
this repository. The Go tool ignores `replace` in dependencies, so a user gets the
released version.

## Tests

| Test | What is real | What is simulated |
|---|---|---|
| `TestDefaultSuiteMapper` and `TestTLSGroupSuiteReadsPromotedConnectionState` | Protocol mapping and TLS state extraction logic | A fake secure connection, no network |
| `TestLearnedFloorAndRefuseDecision`, `TestPlainNoiseIsNotEvidence`, `TestStaticPinRefusesBelowFloor`, `TestExportRestoreRoundTrip`, `TestBindingExpectedPassthrough`, `TestCustomSuiteMapperIsUsed`, `TestUnknownProtocolReportsUnknownSuite`, `TestResetQueuesAuditEvent`, `TestAuditChannelFullDropsOldestEvents`, `TestAuditDrainDoesNotResetDroppedCount`, `TestAuditQueueKeepsNewestEventsInOrder`, `TestRefusedErrorHasTheTextOfAllFourLanguages`, `TestRefusalClosesSecureConnAndReturnsError` | Pin store decisions, advice passthroughs, reset, export and restore, bounded audit behavior, error text, and refusal closing | A fake secure connection, no network |
| `TestGlobalFloorRefusesUnknownSuite`, `TestStaticPinRefusesUnknownSuite`, `TestUnknownSuiteActionRefusesSession`, `TestAcceptedUnknownSessionConsumesExpiredPin`, `TestRefusedUnknownSessionPreservesExpiredPin` | Unknown-suite floor, static-pin and policy refusal, plus expired-pin consumption and retention edges | A fake secure connection, no network |
| `TestNewGaterRequiresGuard` | Constructor validation | No network |
| `TestConstructorsRejectIncompatibleKnownProtocols`, `TestRepeatWrapSameGuardObservesOnce`, `TestRefusalErrorDoesNotAliasQueuedAuditEvent`, `TestBindNoiseRejectsUnknownOwnOfferSuite`, `TestBindingAbsentFirstContactIsAudited`, `TestTransportAuditQueueDropsOldestEvents`, `TestNewTransportRejectsNilInputs`, `TestBindNoiseConstructorFreezesOfferAtFactory`, `TestGuardFreezesRegistryAtConstruction`, and `TestInvalidOfferErrorHandlesNilCause` | Constructor protocol identity, duplicate wrapping, audit ownership and bounded transport audit behavior, local offer validation, constructor input freezing, and nil input handling | Real Noise handshakes where noted; otherwise fake connections and constructor calls |
| `TestRealPlainNoiseConnectsButCannotPin` | Two real go-libp2p hosts over loopback TCP complete Noise and yamux through the wrapper, including early muxer negotiation | Nothing. It demonstrates the real limit that plain `/noise` is level 0 and cannot pin |
| `TestRealTLSHybridPinsDialer` | Two real go-libp2p hosts over loopback TCP complete TLS and yamux through the wrapper, including ALPN early muxer negotiation | Nothing |
| `TestRealTLSHybridPinMakesLaterPlainNoiseRefuse` | A real TLS session with wrapped TLS and Noise arms pins X25519MLKEM768 at level 3, then the same listener identity offering only Noise is refused by the dialer guard | Nothing. This is cross-transport evidence, not a claim that hybrid Noise exists |
| `TestConcurrentTLSConnectionsShareGuard` | Many parallel real loopback TLS connections share one dialer guard under the race detector | Nothing |
| `TestNegotiationMessageVectors`, `TestNegotiationMalformedVectors`, `TestNegotiationCheckVectors`, `TestNegotiationExchangeVectors` | The message code, the check and one side of the exchange, against `../../tests/vectors/bp_c_libp2p.json` | The channel is a recorded byte stream, read in pieces of 1, 7 and 4096 bytes |
| `TestNegotiationCheckRefusesStripOnFirstContact` | Two real go-libp2p hosts that have never met, and an attacker between them on loopback TCP that removes TLS from the plaintext negotiation. Without the check they connect with Noise. With it both refuse and give the reason | Nothing |
| `TestNegotiationCheckKeepsHonestConnections`, `TestNegotiationCheckConcurrentConnections`, `TestNegotiationCheckOverWebSocket`, `TestNegotiationCheckOverRelay`, `TestNegotiationCheckWithBindNoise` | Undisturbed connections between real hosts, with application data over yamux where noted in the test | Nothing |
| `TestNegotiationCheckWithStockPeers`, `TestRequireNegotiationCheckRefusesStockPeers` | A checked host and a stock go-libp2p host, in both directions | Nothing |
| `TestNegotiationCheckKeepsLearnedFloor` | A real peer that stops offering TLS passes the check and is refused by its pin | Nothing |
| `TestNegotiationCheckEndsStalledPeers`, `TestNegotiationCheckRefusesBrokenPeers` | A real Noise handshake, then a peer that stops or sends invalid data | The connection is an in-memory pipe |
| `TestSecurityRejectsConfigurations`, `TestNegotiationCheckNeedsLateMuxer`, `TestReplayConnRefusesOtherFirstBytes`, `TestReplayConnKeepsTLSState`, `TestNegotiationErrorText` | Host configuration, and the parts that a real peer cannot trigger | Fake connections where noted |
| `TestRealQUICHybridPinsDialer` | Two real go-libp2p hosts over loopback QUIC v1 are observed by both gaters, and the dialer pins level 3 | Nothing |
| `TestRealQUICHybridPinMakesLaterClassicalQUICRefuse` | A real hybrid QUIC v1 handshake pins level 3, then a second real QUIC handshake made classical by the runtime `tlsmlkem=0` setting is refused and leaves the pin unchanged | Nothing |
| `TestRealWebTransportHybridPinsDialer` | Two real go-libp2p hosts over loopback WebTransport are observed through the same gater path and pin level 3 | Nothing |
| `TestConcurrentQUICConnectionsShareGuard` | Many parallel real loopback QUIC v1 connections share one dialer guard under the race detector | Nothing |
| `TestTLSOverTCPIsNotObservedByQUICGater` | A real TCP plus TLS connection with the gater installed is observed exactly once by the security wrapper and zero times by the QUIC mapper | Nothing |
| `TestWebRTCDirectIsUnobservableAndAcceptedAtFloorZero`, `TestWebRTCDirectStaticPinRefuses` | Two real WebRTC-direct hosts; every session is unobservable, floor zero accepts it with one line in the log and a static pin refuses it | Nothing |
| `TestGaterOnlyPlainTCPIsUnobservable`, `TestGaterOnlyPlainTCPStaticPinRefuses` | Real TCP hosts with stock TLS and only the PICR gater; the otherwise invisible session is unobservable evidence and static-pin enforcement applies | Nothing |
| `TestUnwrappedNoiseIsBelowATLSPin`, `TestPlaintextCannotPassForAPinnedPeer`, `TestUnwrappedNoiseBehindARelayIsBelowATLSPin` | Real hosts that wrap TLS and forget Noise or plaintext. A pinned peer that comes back over Noise is refused, directly and on both sides of a relay, and so is a stranger that claims to be the pinned peer. The pin does not change | Nothing |
| `TestSuiteOfAnUnwrappedProtocol`, `TestUnguardedSessionIsHeldAgainstThePins` | What the name of a protocol says, and every pin and policy that can refuse a session without a guard | A fake connection, no network |
| `TestRelayOverQUICIsObservedOnce`, `TestRelayOverQUICWithoutWrapperIsUnobservable` | A real circuit-relay connection over a QUIC relay. With a nonzero floor the end-to-end TLS session is observed once. With only the gater it is unobservable and never gets the QUIC group of the relay | Nothing |
| `TestSimultaneousOpenUsesAssignedRoles` | Real simultaneous-open TCP sockets where both sides are active dials, with the negotiation check in both logical role assignments | Raw transport sockets rather than a full hole-punching host |
| `TestConcurrentQueryMethods` | Concurrent guard queries and mutations, with the race detector as the oracle | Fake sessions, no network |
| `TestGaterComposesUserUpgradedDenial` | A real QUIC connection reaches a composed application gater, which denies it, while PICR evidence is still observed | Nothing |
| `TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns` | A real QUIC connection, a raw dialer stream, exact application bytes, and the real swarm gating order | Nothing. The test deliberately reads the underlying quic-go connection as a diagnostic |

The TLS, QUIC and WebTransport tests saw the group `0x11ec` (X25519MLKEM768), and the
pin of the dialer rose to level 3. The QUIC refusal test then saw `0x001d` (X25519) for
the refused second handshake.

## Exact versions

| Module or toolchain | Version |
|---|---|
| `github.com/libp2p/go-libp2p` | v0.55.0 |
| Go language version in `go.mod` | 1.26.0 |
| Go toolchains used for the tests here | go1.27.4 and go1.26.0 |
| `github.com/flynn/noise` | v1.1.0 |
| `github.com/quic-go/quic-go` | v0.67.0 |
| `github.com/multiformats/go-multiaddr` | v0.16.1 |
| `github.com/multiformats/go-multistream` | v0.6.1 |
| `github.com/libp2p/go-yamux/v5` | v5.1.0 |

Note 014 read go-libp2p `main` at `070481b48e0cd5c02039f94c2b255e0713f589ef` from
7 December 2026. The release v0.55.0 is commit
`12643726f44c21665f8321ca47fb43565a30c0c0` from 21 December 2026.
