# go-libp2p integration: hook points and a first PR

This note sketches an earlier design. See the
[Go guard](../../impl/picr-libp2p-go/README.md) for the implemented
constructors and QUIC gater. The experimental Noise constructor uses
field 100. Its verification is limited to Noise.

Date: 2026-12-11. Based on a read of libp2p/go-libp2p `main` at
`070481b48e0cd5c02039f94c2b255e0713f589ef` (shallow clone). Pinned
dependency versions from `go.mod`: github.com/flynn/noise v1.1.0,
github.com/quic-go/quic-go v0.64.1,
github.com/multiformats/go-multistream v0.6.1. Standard library
questions were checked with `go doc` on the local toolchain,
go1.27.4. Status: working document. Companion to note 012
(rust-libp2p) and note 010 (py-libp2p). This note maps the same plan
onto the Go stack: where selection happens, what each transport can
report, where the pin store can sit, and the smallest upstream PR.

---

## 1. Where security protocol selection happens

`upgrader.New` takes `[]sec.SecureTransport` and registers each
`s.ID()` on a `MultistreamMuxer` (`p2p/net/upgrader/upgrader.go:60-62,
:98-102`). The slice order is the user's `Security` option order,
preserved through the fx graph (`options.go:73-80`,
`config/config.go:350-385`); the default is TLS then Noise
(`defaults.go:31-32`). Negotiation is `negotiateSecurity`
(upgrader.go:322-355): the responder calls
`u.securityMuxer.Negotiate` (:332) and the dialer calls
`mss.SelectOneOf(u.securityIDs, insecure)` (:337), which proposes the
protocols one at a time in slice order and accepts the first non-`na`
reply (`go-multistream@v0.6.1 client.go:81`). So the strip attack has
the same shape as in rust-libp2p: a forged `na` for the strongest
proposal.

The negotiated transport runs `SecureInbound` or `SecureOutbound`
(upgrader.go:216-227) and the chosen protocol id is retained as
`st.ID()` (:223, :226), stored on `transportConn.security` (:210) and
surfaced later as `network.ConnectionState.Security`
(`p2p/net/upgrader/conn.go:62-69`, `core/network/conn.go:110-111`).
Unlike rust-libp2p's `info`, nothing here is discarded at the
security stage; the negotiated id is readable on the finished
connection. What is still missing is the wire-level view: neither the
upgrader nor any hook sees which proposals were sent or `na`'d, only
the outcome.

`InterceptSecured` runs after the security handshake and before the
muxer (upgrader.go:176 versus :196). It receives
`(network.Direction, peer.ID, network.ConnMultiaddrs)` and, for the
TCP path, the third argument is the raw insecure conn, not the secured
one (upgrader.go:176 passes `maconn`). It sees the authenticated peer
and the address, nothing about the security protocol or TLS state.
`InterceptUpgraded` runs later, in `swarm.addConn`
(`p2p/net/swarm/swarm.go:393`), and receives the full `network.Conn`:
`RemotePeer()`, `ConnState().Security`, and `As()` tunneling
(`core/network/conn.go:103`). It can refuse the connection. A
returned `DisconnectReason` is documented as ignored
(`core/connmgr/gater.go:87`).

The QUIC family bypasses the upgrader's security stage entirely.
QUIC, WebTransport and WebRTC each run their own handshake and call
the gater hooks themselves (QUIC outbound `p2p/transport/quic/
transport.go:175`, inbound `quic/listener.go:60`; WebTransport
`webtransport/transport.go:181`, `webtransport/listener.go:218`;
WebRTC `webrtc/transport.go:454`, `webrtc/listener.go:174`). For those
transports the `ConnMultiaddrs` argument to `InterceptSecured` is the
real connection object, so `As` tunneling does work there; see
section 4.

## 2. TLS

- `go.mod:5` requires `go 1.26.0`. Nothing in the repo sets
  `CurvePreferences` (grep over the tree at this commit: zero hits).
  The `tls.Config` is built once per `Identity` at
  `p2p/security/tls/crypto.go:90-101`: TLS 1.3 minimum (:91),
  `InsecureSkipVerify` with the libp2p cert extension checked
  in `VerifyPeerCertificate` (:95-152), `RequireAnyClientCert` (:93),
  `SessionTicketsDisabled` (:99). `ConfigForPeer` clones it per
  connection (:116) and the clone is what `tls.Server`/`tls.Client`
  get (transport.go:74-92, :111-118).
- The negotiated group is readable. `go doc crypto/tls Config`
  (go1.27.4) documents that "from Go 1.24, the default includes the
  X25519MLKEM768 hybrid post-quantum key exchange" and "from Go 1.26,
  the default includes the SecP256r1MLKEM768 and SecP384r1MLKEM1024
  hybrid post-quantum key exchanges, too." `go doc crypto/tls
  ConnectionState` shows a `CurveID CurveID` field, added in Go 1.25
  (go.dev/doc/go1.25, golang/go issue 67516, commit 6bd5741). `CurveID`
  is a `uint16` holding the IANA codepoint (`go doc crypto/tls
  CurveID`: X25519 29, X25519MLKEM768 4588, SecP256r1MLKEM768 4587,
  SecP384r1MLKEM1024 4589), so `uint16(cs.CurveID)` is the `SuiteId`
  directly, and all three default hybrids are in the standard
  registry (spec section 3: 0x11eb, 0x11ec, 0x11ed).
- Access path: the secure conn is `libp2ptls.conn`, which embeds
  `*tls.Conn` (`p2p/security/tls/conn.go:12-13`), so the returned
  `sec.SecureConn` satisfies `interface{ ConnectionState()
  tls.ConnectionState }` by promotion and a wrapper can read
  `CurveID` right after `SecureInbound`/`SecureOutbound` returns. The
  transport already reads `ConnectionState().NegotiatedProtocol` the
  same way (transport.go:158).
- Group order: `Config.CurvePreferences`' doc says "the order of the
  list is ignored, and key exchange mechanisms are chosen from this
  list using an internal preference order" (`go doc`, same as above).
  Neither side's configured order decides, so PICR's initiator-ordered
  `expected` cannot be reused for `/tls`; a TLS profile needs its own
  `expected` or BP-C (same conclusion as note 012 section 3). The TLS
  1.3 transcript already covers `supported_groups`, so a MITM strip
  fails the handshake; PICR's marginal value on `/tls` is the
  declared-versus-offered check and the pin store.
- Offer carrier: the self-signed cert carries the signed libp2p key
  extension at OID 1.3.6.1.4.1.53594.1.1 (extension.go:3,
  crypto.go:29, built by `GenerateSignedExtension` at :215-237). The
  cert is generated once per `Identity` (crypto.go:85), not per
  connection, so a PICR offer as a second extension would be frozen
  at startup, same limitation as rust. Go's crypto/tls has no public
  API for arbitrary ClientHello extensions. TLS points to BP-C.
- Escape hatch worth naming: `GODEBUG=tlsmlkem=0` or
  `tlssecpmlkem=0` disables the default hybrids (same `go doc`
  paragraph). An operator-set GODEBUG changes what a session reports;
  that is honest reporting, not a guard bug, but it means the
  reported suite can differ between two runs of the same binary.

## 3. Noise

The implementation is `p2p/security/noise` over
github.com/flynn/noise v1.1.0 (`go.mod:15`). The cipher suite is
fixed: `DH25519 + ChaChaPoly + SHA256` (handshake.go:27), pattern XX
(handshake.go:46). flynn/noise v1.1.0 has only the classical pattern
set (NN through IX plus XXfallback, `patterns.go` in the module);
there is no HFS support, and no PQ Noise transport exists in
go-libp2p. The request for one, issue 3523, was closed 2026-07-08
with "this needs specs first" (checked via `gh issue view 3523`); the
relevant spec is libp2p/specs PR 727, and the only merged hybrid
Noise anywhere is nim-libp2p's (note 010 section 5). Everything in
this section is therefore plumbing for a suite that does not exist in
Go yet.

### Where the offer can ride

`pb.NoiseHandshakePayload` carries `identity_key` = 1,
`identity_sig` = 2, `extensions` = 4 (`p2p/security/noise/pb/
payload.proto:11-15`); `NoiseExtensions` has
`webtransport_certhashes` = 1 and `stream_muxers` = 2 (:6-9). The
whole protobuf is marshaled (handshake.go:235-239) and passed to
`hs.WriteMessage` (handshake.go:167), which runs it through
`EncryptAndHash` (flynn/noise state.go:473, :171-181): inside `h` and
under the AEAD of that message, same as rust-libp2p. Both declared
extension fields are already used: `stream_muxers` is filled and read
for early muxer negotiation by `transportEarlyDataHandler`
(transport.go:111-123, consumed by the upgrader at upgrader.go:269-281),
and `webtransport_certhashes` is produced and consumed by the
WebTransport transport (`webtransport/transport.go:255`).

### The big difference from rust-libp2p: remote extensions are exposed

`handleRemoteHandshakePayload` verifies the remote `identity_sig`
inline and returns `nhp.Extensions` to `runHandshake`
(handshake.go:249-285). `runHandshake` hands them to the caller's
`EarlyDataHandler.Received`:

- initiator: read message 2 (:78), verify identity and peer
  (:82-85), then `initiatorEarlyDataHandler.Received` (:86-90),
  then send message 3 (:94-104)
- responder: send message 2 (:115-125), read message 3 (:128),
  verify (:132-135), then `responderEarlyDataHandler.Received`
  (:136-140)

`EarlyDataHandler` is public API: `Send` returns the
`*pb.NoiseExtensions` to embed, `Received` gets the remote's
(session_transport.go:32-42), installed via
`Transport.WithSessionOptions(EarlyData(i, r))` (transport.go:77-85,
session_transport.go:46-52). The rust-libp2p gap, extensions dropped
at `finish()`, does not exist here: the remote extension message is
handed out inside the handshake, and an error return from `Received`
aborts before the next message is written. The R3 ordering falls out
for free: the initiator's `Received` runs between message 2 and
message 3, which is exactly the `verify_as` window (spec R3). The
remote is also already authenticated at that point, because
`handleRemoteHandshakePayload` verifies `identity_sig` against the
peer static key immediately (handshake.go:273-280) instead of
deferring it the way rust's `finish()` does; OQ-R5 does not apply to
Go.

Two catches. First, the default `Transport` hardcodes the muxer
`transportEarlyDataHandler` (transport.go:56-74); a
`SessionTransport` built by `WithSessionOptions` replaces it
entirely, so the guard must reimplement `stream_muxers` matching or
early muxer negotiation silently stops happening (the conn-state
fixup, `SessionWithConnState` at session.go:134, takes the unexported
`*secureSession` and cannot be called from outside the package; the
upgrader then falls back to multistream muxer negotiation at
upgrader.go:283-299). Second, `Received` gets the insecure `net.Conn`,
not the peer: the session's `remoteID` is on the internal
`secureSession` (session.go:18-48) and is not handed to the handler,
so binding evidence has to be correlated by the conn object and
attached to the session record after `SecureOutbound`/`SecureInbound`
returns the authenticated `RemotePeer()`.

### What is missing today

- A proto field for the offer. `NoiseExtensions` has no spare field;
  the additive change is one line plus regen (`bytes picr_offer = 3`,
  or field numbering aligned with py-libp2p PR 1310 for interop, see
  OQ-R2 in note 012). A zero-change carrier is also possible: proto2
  preserves unknown fields, so `Send` can inject bytes via
  `ext.ProtoReflect().SetUnknown(...)` and `Received` can read them
  back via `GetUnknown()`. That works today but is clearly a hack.
- A hybrid pattern to protect. That is the real blocker: flynn/noise
  has no HFS, and there is no upstream Go work toward one.

WebRTC note, matching the rust finding: WebRTC runs the Noise
handshake internally via `noiseTpt.WithSessionOptions`
(`p2p/transport/webrtc/transport.go:158, :541-551`), so an extension
carried through the `EarlyData` mechanism reaches WebRTC if WebRTC's
own options chain adds it, while a `SecureTransport` wrapper around
the TCP security upgrade never touches WebRTC.

## 4. QUIC

- `p2p/transport/quic` uses quic-go v0.64.1 (`go.mod:56`) and reuses
  the same `p2ptls.Identity`: `p2ptls.NewIdentity` at
  quic/transport.go:88, `ConfigForPeer` at :142 and :297. The same
  crypto/tls defaults apply, so QUIC sessions get hybrid key
  exchange by default for the same reason as `/tls`.
- Peer identity: the server side parses the libp2p cert via
  `p2ptls.PubKeyFromCertChain(qconn.ConnectionState().TLS.PeerCertificates)`
  (quic/listener.go:120); the dialer gets the pubkey through
  `keyCh` from `ConfigForPeer` (transport.go:142-155).
- Negotiated group: **exposed**, unlike quinn. quic-go's
  `ConnectionState` has `TLS tls.ConnectionState`
  (quic-go@v0.64.1 `interface.go:209-210`), populated from the TLS
  handshake result (`connection.go:783`). So
  `qc.ConnectionState().TLS.CurveID` is the IANA codepoint, hence the
  `SuiteId`. go-libp2p already reads sibling fields
  (`quicreuse/listener.go:87,155` reads `.TLS.NegotiatedProtocol`).
  Reachability from a `network.Conn`: the QUIC conn's `As` exposes
  `**quic.Conn` (quic/conn.go:28-35), `swarm.Conn.As` delegates
  (swarm_conn.go:43-44), and WebTransport's conn also exposes
  `**quic.Conn` (webtransport/conn.go:93-95). A gater or any holder
  of the conn can therefore read the negotiated group for QUIC and
  WebTransport sessions today, with zero upstream change.
- Offer carrier: same as rust, no public API for custom QUIC
  transport parameters. BP-C inside the channel is the option, or
  report the suite and skip binding evidence.

## 5. Where the PinStore lives

Candidates, same three as rust plus the gater Go adds:

- **The event bus.** `EvtPeerConnectednessChanged` carries only
  `Peer` and `Connectedness` (`core/event/network.go:50-56`), fires
  after connect, and cannot refuse anything. Audit draining only.
- **`InterceptSecured`.** Gets direction, authenticated peer, and
  multiaddrs (gater.go:73-79). On the TCP path the conn argument is
  the insecure one, so no protocol id and no TLS state. On QUIC-family
  transports the argument is the real conn, where `As` can reach the
  `*quic.Conn` and its `CurveID` (section 4). Asymmetric but usable
  for the QUIC family alone.
- **`InterceptUpgraded`.** Gets `network.Conn`: `RemotePeer()`,
  `ConnState().Security` (populated for TCP conns,
  upgrader/conn.go:65; empty for QUIC, quic/conn.go:107-113), and
  `As`. For QUIC and WebTransport this reaches the TLS group. For
  `/tls`-over-TCP it does not: `transportConn.As` delegates to the
  muxer, and yamux's `As` only exposes `*yamux.Session`
  (`p2p/muxer/yamux/conn.go:16-22`), so the `*tls.Conn` is
  unreachable at this hook. It also runs after the muxer is selected
  but before the conn is registered, and can refuse.
- **A `sec.SecureTransport` wrapper.** The least invasive point that
  sees all of peer id, protocol, and TLS state on the TCP path, and
  the analogue of note 012's upgrade wrapper. `Security(name, ctor)`
  takes any constructor (options.go:73-80; the ctor signature follows
  `noise.New`, transport.go:34), so a constructor returning a
  wrapper around `tls.New`/`noise.New` output installs with no
  upstream change. The wrapper's `SecureInbound`/`SecureOutbound` runs
  inside the upgrader's `setupSecurity`, before the muxer and before
  any application data; the protocol id is `inner.ID()`, the peer is
  `sconn.RemotePeer()` (authenticated), and `CurveID` is one type
  assertion away on TLS (section 2). Returning an error fails the
  upgrade, which is the `Refuse` path. For Noise it can also be a
  `SessionTransport` with a PICR `EarlyDataHandler`, which is where
  `verify_as` and `binding_verified` would live.

What the wrapper cannot see: the wire negotiation (only the outcome),
QUIC-family transports (they bypass the security upgrader), and the
expected peer on inbound (the `p` argument may be empty,
security.go:24-25; the key must come from `sconn.RemotePeer()` after
the handshake, which is fine for the pin store but means the inbound
offer cannot be scoped per peer). For outbound, `SecureOutbound`
already receives the expected peer `p`, so a dialer-side
`min_pq_level` from `pins.RequiredPQLevel(p)` is directly available,
and `EarlyDataHandler.Send` also receives the peer
(session_transport.go:36); the OQ-R6 problem from note 012 does not
exist in Go.

So the deployment shape is: `SecureTransport` wrappers for `/noise`
and `/tls/1.0.0` (peer, protocol, TLS `CurveID`), plus
`InterceptUpgraded` for the QUIC family (`As(**quic.Conn)` gives the
group; `ConnState().Transport` names the transport), with one shared
`PinStore` behind both. The gater slot is single-tenant
(`options.go:395-399` errors on a second one), so the pin gater has
to compose with the application's own `ConnectionGater`.

Sketch, not compiled, of the wrapper half:

```go
// picr types assumed, Go port of picr-core: Offer, VerifyAs, Role,
// PinStore, PinPolicy, Session, Outcome, Verdict, AuditEvent,
// SuiteRegistry, SuiteId.

// GuardedTransport wraps one sec.SecureTransport. Install with
// libp2p.Security(libp2ptls.ID, func(id, key, muxers) (sec.SecureTransport, error) {
//     t, err := libp2ptls.New(id, key, muxers)
//     return &GuardedTransport{inner: t, pins: shared}, err
// })
type GuardedTransport struct {
	inner sec.SecureTransport
	pins  *PinStore
	reg   *SuiteRegistry
	audit chan<- AuditEvent
}

func (g *GuardedTransport) ID() protocol.ID { return g.inner.ID() }

func (g *GuardedTransport) SecureOutbound(ctx context.Context, c net.Conn, p peer.ID) (sec.SecureConn, error) {
	sconn, err := g.inner.SecureOutbound(ctx, c, p)
	if err != nil {
		return nil, err
	}
	if !g.observe(sconn) {
		sconn.Close()
		return nil, errPinRefused
	}
	return sconn, nil
}
// SecureInbound mirrors it; the inbound p may be empty, RemotePeer() is the key.

func (g *GuardedTransport) observe(sconn sec.SecureConn) bool {
	var suite *uint16
	if cs, ok := sconn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		id := uint16(cs.ConnectionState().CurveID) // libp2ptls.conn embeds *tls.Conn
		if id != 0 {
			suite = &id
		}
	} else if g.inner.ID() == noise.ID {
		id := uint16(0x001d) // classical XX only, today
		suite = &id
	}
	out := g.pins.Observe(sconn.RemotePeer(), Session{
		Time:                  now(),
		IdentityAuthenticated: true, // SecureConn returned => peer verified
		Suite:                 suite,
		BindingVerified:       false, // set from the EDH verify result on Noise
	}, g.reg)
	for _, ev := range out.Events {
		g.audit <- ev
	}
	return out.Verdict == VerdictAccept
}

// And for the QUIC family, a ConnectionGater.InterceptUpgraded that
// does the same Observe after conn.As(&qc) with qc.ConnectionState().TLS.CurveID.
```

Notes on the sketch:

- `identity_authenticated` is true because every libp2p security
  transport verifies the peer identity inside the handshake before
  returning: Noise checks `identity_sig` and, when `p` is given, the
  peer id (handshake.go:268-280), TLS checks the cert chain and the
  signed extension (crypto.go:119-152, :157-210).
- For Noise as it exists today the wrapper reports `0x001d` only; if
  a hybrid Noise protocol id lands, the wrapper around that transport
  reports its own id the same way, per the spec section 3 mapping.
- `binding_verified` needs the EDH: on a `SessionTransport`-based
  Noise arm the guard's `Received` records whether `verify_as` ran and
  passed, keyed by the conn object, and `observe` reads that record.
  A `Received` error already aborts the handshake before message 3,
  which is the `verify` abort for free.
- `Observe` calls need serialization per peer (spec 7.6); a mutex in
  `PinStore` or a `sync.Mutex` per peer suffices, and Go gives no
  ordering guarantee between concurrent `SecureInbound` calls, same
  caveat as the Rust `Mutex`.

## 6. A first PR, and open questions

The rust note's first step, surfacing remote extensions, is already
done in Go: `EarlyDataHandler.Received` is public and gets the remote
`NoiseExtensions`. The ordering that made Go awkward in other ways
(multistream for security, early muxer data inside Noise) happens to
put a verified extension in hand at exactly the `verify_as` point.
Smallest useful steps, in order:

1. **External guard package.** `SecureTransport` wrappers for TLS
   and Noise plus a `ConnectionGater` for the QUIC family: detection
   today, reporting real suites on every transport (`0x001d` for
   `/noise`, `CurveID` for everything TLS). No upstream changes.
2. **go-libp2p noise pb: `bytes picr_offer = 3`.** One line in
   `p2p/security/noise/pb/payload.proto` plus regen, so BP-T does not
   depend on unknown-field smuggling. Alternatively adopt py-libp2p
   1310's field numbers for interop.
3. **A composable muxer EDH.** Either export the muxer
   `EarlyDataHandler` behavior or let `WithSessionOptions` chain
   handlers, so a guard adding an extension does not silently lose
   early muxer negotiation.
4. **noiseHFS itself.** Requires a spec (PR 727), a flynn/noise
   pattern, then the transport; nothing exists to patch yet.

Open questions:

- OQ-G1: is `ProtoReflect().SetUnknown` into `NoiseExtensions` an
  acceptable zero-fork BP-T carrier, or should the proto field land
  first? Both are wire-identical; the difference is cleanliness and
  how upstream reacts to the idea.
- OQ-G2: the `Received` handler gets `net.Conn`, not the peer, so
  binding evidence has to be correlated to the session by conn
  identity; is keying a `map[net.Conn]verifyResult` in the guard
  sound across reconnects and reuse, or should upstream pass the
  session (or at least the negotiated peer once known) to the
  handler?
- OQ-G3: for QUIC, `InterceptUpgraded` runs when the conn is added to
  the swarm; a remote can already have streams in flight. Whether any
  application bytes can actually be delivered to the app before the
  gater returns is unconfirmed from this read; if yes, the QUIC
  `observe` is nominally after the "before first application byte"
  window, which only matters for BP-C, not for `Observe` itself.
  Answered by experiment in picr-libp2p-go (`gater_test.go`): with the
  listener's `InterceptUpgraded` held, the dialer opened a raw stream
  and the exact bytes were readable from the listener's quic-go
  connection before the gater returned false. The listener swarm had
  not registered the connection, so no protocol handler saw them.
  Refusal stops dispatch, not delivery to the transport.
- OQ-G4: `SessionTransport` loses early muxer negotiation silently.
  Acceptable for a guard (one extra round trip via multistream) or
  worth step 3 above.
- OQ-G5: same pin-key question as OQ-R3 (`peer.ID` versus
  `(peer.ID, transport)`), but with less pressure: in Go every
  transport can report a suite, so keying by peer alone produces
  `SuiteUnknown` only where TLS group reporting is genuinely absent.
- OQ-G6: GODEBUG disables the default hybrids silently
  (`tlsmlkem=0`, `tlssecpmlkem=0`). Nothing a guard can detect
  directly; the session just reports a classical suite, which the
  pin store treats correctly. Document it as an operator caveat.

## 7. Bottom line

The cross-session half of PICR is easier in Go than in Rust: every
transport can report a suite today (`CurveID` on TLS 1.3 conns and on
quic-go's `ConnectionState().TLS`), the negotiated security protocol
id survives onto `network.Conn` for the TCP transports, and a
`SecureTransport` wrapper plus one gater hook covers the whole
transport matrix without forking. The per-handshake half is also
ahead of rust-libp2p in one specific way:
remote `NoiseExtensions` are already handed to application code at
exactly the `verify_as` point, so BP-T for Noise needs only a proto
field, and can be prototyped with zero upstream changes via
`WithSessionOptions` and proto unknown fields. The piece that does
not exist at all is a hybrid Noise pattern: flynn/noise is
classical-only and go-libp2p closed the feature request pending a
spec, so until noiseHFS lands the deployable value in Go is the
pin store over TLS and QUIC suite reporting.
