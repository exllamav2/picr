# picr-libp2p-go

A small Go module that puts the PICR learned floor inside go-libp2p
security transports and its connection gater. It is the Go
counterpart of `impl/picr-libp2p-rs` and implements the cross-session half
of PICR from `spec/draft-v0.2.md`
section 7: for each authenticated peer identity, remember the highest
post-quantum level that peer has actually run with us, then log or refuse
a later session below that floor.

Status: prototype. It has had no independent security review.

This is a standalone Go module. Its `require` records the intended
`v0.2.0-alpha` core module. For local development only, a `replace`
directive points that requirement at `../picr-go`; the Go tool ignores
`replace` directives in dependency modules, so a published consumer uses
the versioned requirement. Both Go modules have `v0.2.0-alpha` tags. The module
also depends on the released `github.com/libp2p/go-libp2p` module. It is
not part of `impl/picr-go`, so the pure core does not take a libp2p
dependency.

Use Go 1.26.0 or newer. To exercise the local modules, run the
[tests](#tests) from this directory. A separate consumer using
unreleased code needs local replacements for both modules.

## What it does

With the default constructors, `Transport` wraps one `sec.SecureTransport`. It delegates the advertised
protocol id and the cryptographic handshake to the inner Noise or TLS
transport. After the inner `SecureInbound` or `SecureOutbound` returns,
and before muxer setup or application data, the wrapper:

1. uses the authenticated peer from `SecureConn.RemotePeer()`, never the
   address that was dialed;
2. maps the negotiated security protocol id to a PICR suite;
3. for `/tls/1.0.0`, reads the negotiated TLS key exchange group from the
   secure connection;
4. calls `PinStore.Observe` with `IdentityAuthenticated: true` and
   `BindingVerified: false`;
5. puts the audit events on a bounded channel; and
6. closes the secured connection and returns a `RefusedError` when the
   verdict is `VerdictRefuse`.

The store is shared behind one `sync.Mutex` because `impl/picr-go` says
its `PinStore` is not safe for concurrent use. go-libp2p can upgrade many
connections at the same time. The store key type is `peer.ID`, which is
itself a string type in go-libp2p.

`Gater` is the second observation path. QUIC, WebTransport and WebRTC are
complete libp2p transports. They authenticate the peer themselves and never
pass through a `sec.SecureTransport`, so the `Transport` wrapper cannot see
them. A TCP connection is not seen either when the host wraps no security
transport. The gater's `InterceptUpgraded` method:

1. passes a session that the wrapped transport has already observed;
2. uses the authenticated peer from `network.Conn.RemotePeer()`;
3. reads `ConnectionState().TLS.CurveID` of a direct QUIC or WebTransport
   connection, which `network.Conn.As` leads to;
4. treats every other connection as unobservable;
5. calls the same `PinStore.Observe` path with
   `IdentityAuthenticated: true` and `BindingVerified: false`; and
6. returns false when the verdict is `VerdictRefuse`, after which go-libp2p
   closes the connection with `ConnGated`.

The TLS access path is type promotion, not reflection. In go-libp2p
v0.52.0, `p2p/security/tls/conn.go` lines 12 to 13 define the secure
connection as a struct embedding `*tls.Conn`, and `transport.go` lines 168
to 169 store that TLS connection in the returned secure connection. The
standard library `*tls.Conn` method `ConnectionState() tls.ConnectionState`
is therefore promoted onto the `sec.SecureConn`. The `TLSGroupSuite`
function type-asserts that small interface and reads
`ConnectionState().CurveID`. The
same upstream file reads the promoted state for the negotiated ALPN
protocol at `transport.go` line 158.

The QUIC access path is the upstream `Conn.As` escape hatch, not reflection.
In go-libp2p v0.52.0:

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

The wrapped transport and the gater meet in the public key of the peer. Every
Noise and TLS handshake makes a new key object, and the upgraded connection
returns the same object. The wrapped transport marks it, and the gater takes
the mark. So each session is observed once, also a relayed one: its remote
address starts with the address of the relay, but its key exchange is its own.

In quic-go v0.64.1, `interface.go:207-210` defines `ConnectionState.TLS` as
a `tls.ConnectionState`, and `connection.go:777-784` copies the current TLS
connection state before returning it.

The default protocol mapping is:

| go-libp2p security protocol or transport | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group, such as `0x11ec` for X25519MLKEM768 |
| QUIC v1 or WebTransport | the negotiated outer QUIC TLS group, such as `0x11ec` for X25519MLKEM768 |
| WebRTC, and TCP or relayed connections whose security transport is not wrapped | not observable at the gater |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

Only `/noise-mlkem768-hfs/0.1.0` receives hybrid suite credit because it
is the id named by the spec draft. The 0.2.0 and 0.3.0 implementation
draft ids are unknown until the draft and id settle. No go-libp2p release
implements any of them today. Plain `/noise` really is classical X25519.
`WithSuiteMapper` and `WithQUICSuiteMapper` can replace the mappings for
private protocols or tests. Both return a three-answer `SuiteReport`:
`SuiteRan(id)` is measured evidence, `SuiteMissing()` is level-0 evidence
that can refuse against a learned pin, and `SuiteUnobservable()` means the
transport can never tell and leaves the learned record alone. The zero value
is `SuiteMissing()`. A mapper must report what actually ran, never the
strongest group that was configured or offered. A reported `CurveID` of 0 is
measured suite 0 on TCP, QUIC and WebTransport, so a live positive learned
pin refuses it by default. When `Conn.As` leads to no quic-go connection,
the default QUIC mapper reports `SuiteUnobservable()`. The address of a
connection names the transport, but never the group that ran.

The shared conformance oracle for these rows is
`../../tests/vectors/guard_mapping.json`. The Go tests check vector rows
against the production mapper and production rows against the vector in
both directions, including unknown rows and the Go QUIC support state.

## Use

Install one wrapped constructor per TCP-style security arm and one gater for
the transports that secure themselves. All pieces share one guard and
therefore one pin store. Put TLS first when the local policy prefers it. A
host without QUIC, WebTransport and WebRTC can omit the gater when every
TCP-style security transport is wrapped. With self-securing transports and
without the gater, nothing judges these connections, not even a static pin.

To compile the example, save it as `example/host.go` under this module and run
`go build ./example` here.

```go
package example

import (
	"crypto/rand"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func newGuardedHost() (host.Host, *picrlibp2p.Guard, error) {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// The default refuses a live pinned peer that weakens. Set
	// policy.OnWeakened to picr.ActionLog explicitly for measurement-only migration.
	policy := picr.DefaultPinPolicy()
	guard, err := picrlibp2p.NewGuard(policy)
	if err != nil {
		return nil, nil, err
	}
	gater, err := picrlibp2p.NewGater(guard, nil)
	if err != nil {
		return nil, nil, err
	}

	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(
			"/ip4/127.0.0.1/tcp/0",
			"/ip4/127.0.0.1/udp/0/quic-v1",
		),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
		libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
		libp2p.ConnectionGater(gater),
	)
	if err != nil {
		return nil, nil, err
	}
	return h, guard, nil
}
```

### Keep the pins in a file

`NewGuard` forgets its pins when the process ends, and then the next weak
session of every peer looks like a first contact. A node with a lasting
identity should use a pin file instead:

```go
// Once, in the step that creates the identity key of the node:
if err := picrlibp2p.CreatePinFile(path); err != nil {
	return err
}

// At every start, before the host listens or dials:
guard, err := picrlibp2p.OpenGuard(path, picr.DefaultPinPolicy())
if err != nil {
	return err // do not go on with an empty guard
}
defer guard.Close()
```

The guard then saves by itself: a new or stronger pin and a reset after about
a second, a pin that only got newer within an hour. `OpenGuard` fails when the
file is missing or damaged. `guard.PinFileStatus()` says how many pins there
are, how many fit, and whether the last save worked. Only one process may use
the file at a time. [Pin files](../../docs/design/pin-files.md) has all rules
and limits.

### Refused sessions in the log

The guard writes one warning when it refuses a session, without any setup:

```text
WARN picr: refused session peer=12D3KooW… protocol=/noise reason="level 0 is below the learned pin 3" advice="if the peer changed on purpose, call Reset(peer)" left_out=0
```

A peer gets at most one line in 10 minutes, and at most 100 peers get one in
that time. `left_out` counts the refusals without a line. The lines go to
`slog.Default()` or to the logger of `WithLogger`. The audit events and
counters below have every refusal.

### Before a dial

Before dialing, query the same guard with the destination `peer.ID`:

```go
advice := guard.BeforeDial(peerID)
if advice.RequiredPQLevel > 0 {
	// Choose a transport and configuration that can satisfy this floor.
}
if guard.BindingExpected(peerID) {
	// A future binding implementation should be required for this peer.
}
```

The guard also exposes `RequiredPQLevel`, `Pin`, `SetStaticPin`, `Reset`,
`ExportPins`, and `RestorePin`. The last two are for hosts that keep the pins
in their own storage.

Pin-store audit events are available from `guard.Events()`. A nonblocking
snapshot can be taken with `guard.DrainEvents()`. Both consume the same
queue, so a host should use one consumption style for its audit trail. The
channel is bounded. Its capacity defaults to 1024 events and can be changed
with `WithAuditCapacity`. When the channel is full, the oldest queued event
is dropped so the newest events are kept, and `DroppedEvents` increases.
`DroppedEvents` is cumulative and draining does not reset it. The handshake
never waits for an audit consumer, and refusal is still enforced. This means
the audit trail can be incomplete under backpressure. Drops are counted per
event, so a session with several events can be partially represented. A host
that needs every event must continuously drain the channel and choose a
capacity that absorbs bursts. This prototype does not provide a lossless
audit delivery guarantee. When events are dropped, it also cannot claim that
every audit event was processed before the refusal action, as spec section
7.6 asks.

Transport-level audit events are available from `guard.TransportEvents()`,
with `guard.DrainTransportEvents()` as the equivalent nonblocking snapshot.
The experimental BP-T profile uses this stream for the named `BindingAbsent`
state: it is transport evidence, not a learned-pin `BindingLost` finding, so
it is deliberately separate from the pin-store event vocabulary. The stream
uses the same `WithAuditCapacity` capacity and newest-events drop rule, and
`DroppedTransportEvents` counts its evictions. A complete BP-T audit trail
must consume both audit streams.

`guard.Stats()` returns a `GuardStats` copy with `Accepted` and `Refused`
session counts and one counter per finding kind, plus `TransportUnobserved`
and `StoreFull`. The last one counts sessions of new peers that got no pin
because the store had no room.
The copy is taken under the guard mutex, so its fields describe the same
sessions. Finding counters count finding events, so one session can increase
several fields. Counting never changes a verdict, and stats are kept even
when audit events are dropped.

`TLSConstructor` and `NoiseConstructor` are conveniences for the standard
transports. They reject a protocol id already assigned to another known
implementation, such as labeling stock Noise with a hybrid Noise id or
labeling TLS as `/noise`; those labels would make the fixed protocol mapping
claim a suite the implementation did not run. Unknown private protocol ids
remain available for private deployments. For another authenticated
transport, construct it and pass it to `NewTransport` with the shared guard.
Re-wrapping a transport for the same guard returns the existing wrapper, so
one session is observed once; wrapping it for a different guard is rejected.
WebTransport uses the same gater when its transport is enabled. No extra
WebTransport mapper is required because its connection also exposes the
underlying quic-go connection.

### The gater slot is single tenant

go-libp2p accepts only one connection gater. In v0.52.0,
`options.go:395-399` returns an error when a second `ConnectionGater` option
is configured. `NewGater` therefore accepts one optional application gater
and composes it behind the PICR gater:

```go
gater, err := picrlibp2p.NewGater(guard, applicationGater)
```

Install only this returned gater with `libp2p.ConnectionGater`. Do not pass
`applicationGater` as a second option. A nil delegate means allow. The first
four hooks are delegated directly. At `InterceptUpgraded`, the composition is
a logical AND ordered with PICR evidence first: PICR observes and can refuse;
when it does not refuse, the delegate makes its own upgraded decision. A PICR
refusal therefore short-circuits the delegate at that one hook.

PICR evidence is observed before the delegate's `InterceptUpgraded` decision.
This ordering matches the TCP-style security wrapper: the authenticated
handshake really did complete, and a later application policy refusal does
not erase that evidence. If the delegate refuses at an earlier hook such as
`InterceptSecured`, the connection never reaches `InterceptUpgraded`, and the
gater observes nothing. Hosts that need
the opposite application-first ordering must implement their own composition
and accept that a delegate refusal can suppress PICR evidence.

### OQ-G3 stream timing

OQ-G3 asks whether a remote peer can open a stream and deliver application
bytes before `InterceptUpgraded` returns false. The measured answer is yes
at the QUIC transport layer, and no through the listener's normal libp2p
stream dispatch.

In go-libp2p v0.52.0, `p2p/net/swarm/swarm.go:392-399` calls
`InterceptUpgraded` before the connection is inserted into the swarm. Lines
`419-448` then insert it and start the stream accept loop only after the
gater allows it. Consequently a refused QUIC connection is not registered in
the listener swarm, and listener protocol handlers do not receive its streams
through the normal API. Closing happens before normal dispatch.

QUIC itself does not wait for that registration. The loopback test
`TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns` blocks the listener's
gate, waits until the dialer-side swarm has registered its half, opens a raw
stream from that registered dialer connection, and writes the exact bytes
`picr-oqg3-application-bytes`. Those bytes are readable from the listener's
underlying quic-go connection while the listener gate is still blocked and
while `listener.Network().ConnsToPeer` is still empty. Therefore the gater
prevents normal libp2p registration and stream delivery, but it cannot prevent
QUIC packets, stream state, or bytes from arriving at the transport before a
refusal. Operators must not treat `InterceptUpgraded` as a point before all
wire activity.

## Experimental BP-T Noise profile

`BindNoiseConstructor` is the EXPERIMENTAL, Go-only BP-T profile of
[spec/bp-t-noise.md](../../spec/bp-t-noise.md). It carries a PICR offer
in the Noise handshake payload, as protobuf field 100 written as an
unknown field, and it verifies the peer's offer inside the handshake. It
is not normative and is not part of draft-v0.2. Use it in place of
`NoiseConstructor` on the `/noise` arm, and only when both peers run it:

```go
// Noise runs X25519, so the offer must verify against 0x001d (spec §5.1).
offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})

// In the libp2p.New options, in place of picrlibp2p.NoiseConstructor(guard):
libp2p.Security(noise.ID, picrlibp2p.BindNoiseConstructor(guard, offer)),
```

- The offer must list `picr.GroupX25519` and use `min_pq_level` 0. A
  hybrid suite listed before it can make an honest handshake abort
  (spec §5.1). Every offered suite must be present in the guard's registry;
  an unknown local offer suite is rejected at construction.
- Each side verifies the peer's offer against the suite that ran. A
  malformed, duplicate or unverified offer aborts the handshake in every
  policy mode.
- A peer that sends no `picr_offer` does not abort the handshake. The
  session is recorded as unbound, the guard emits one
  `TransportAuditBindingAbsent` event even on first contact, and the pin
  policy decides (spec §6). Under the default `OnWeakened` of `Refuse`, a
  learned pin at level 1 or above refuses it. A `BindingLost` refusal needs
  `OnBindingLost` set to `Refuse`.
- Early muxer negotiation is kept. The session reports the muxer chosen
  during the handshake, as in stock Noise.

Interop limits:

- **The offer covers only Noise.** If both sides verify matching
  X25519 offers, a live hybrid TLS pin does not trigger `SuiteWeakened`.
  The earlier TLS proposal is outside the offer. A global floor or
  static pin can still refuse. Keep the stock wrapper for the
  TLS-to-Noise learned-pin behavior demonstrated in the MITM tests.
- A stock Noise peer sends no `picr_offer`, so a BP-T peer sees it as
  absent and records `TransportAuditBindingAbsent`. The regression tests
  cover both this mixed case and BP-T peers paired with each other.
- A decoder that discards unknown fields cannot carry the offer.
  js-libp2p's proto decoder skips unknown fields and does not keep them
  ([015 §3](../../docs/research/015-js-libp2p-integration.md)), so a
  js-libp2p peer reads a BP-T offer as absent.
- Rust's standalone `bp_t_noise` codec checks the shared carrier
  vectors. The stock rust-libp2p transport has no hook to carry or
  verify the field at the required time.

## Experimental negotiation check

go-libp2p peers choose between TLS and Noise in plaintext. An attacker who
is present on the first connection can remove TLS, and the learned floor has
no history to compare with. The EXPERIMENTAL negotiation check of
[spec/bp-c-libp2p.md](../../spec/bp-c-libp2p.md) closes this gap between two
peers that both run it. After the security handshake, each peer sends the
protocols it was willing to use through the secured channel. If the lists
select another protocol than the one that ran, both close the connection
before the muxer starts.

`Security` replaces the two `libp2p.Security` options of the example above:

```go
h, err := libp2p.New(
	libp2p.Identity(key),
	libp2p.Transport(tcp.NewTCPTransport),
	libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
	// TLS and then Noise, both wrapped by guard, with the check.
	picrlibp2p.Security(guard),
)
```

- **A refusal is a `NegotiationError`.** `errors.Is(err, ErrNegotiation)`
  finds it in a dial error. Its text names the protocol that both peers
  support and the one that ran. go-libp2p does not report inbound failures to
  the application, so a listener finds them in `guard.TransportEvents()` as
  `TransportAuditNegotiationRefused`.
- **Peers without the check still connect.** They are counted in
  `GuardStats.NegotiationAbsent` and reported as
  `TransportAuditNegotiationAbsent`. An attacker cannot fake this state,
  because the answer comes through the secured channel. Against such a peer,
  first contact stays unprotected. `RequireNegotiationCheck()` refuses these
  peers instead. Use it when every peer of the host runs the check.
- **The learned floor works as before.** The check adds no evidence to the
  pin store and lifts no pin. A peer that drops TLS on purpose passes the
  check and is still refused below its pin.
- **`Security` must be the only security option.** The check needs the
  complete list, so the host does not start when another option adds a
  protocol. `WithSecurityProtocols` sets another list or order. Put
  post-quantum protocols first, because the dialer's order decides.
- **The muxer is negotiated after the check.** go-libp2p normally selects it
  inside the security handshake when the other peer supports that. A
  connection takes one more round trip for that, and a dialer takes another
  one for the check. [`tools/interop`](../../tools/interop/README.md#cost) has
  measurements.
- It covers TCP, WebSocket and relayed connections. QUIC, WebTransport and
  WebRTC do not choose their security protocol this way.

## What it cannot see or do

These are protocol and upstream API limits, not implementation choices
that can be patched around in this module.

### Stock constructors have no binding

Current go-libp2p Noise does not carry a PICR offer in
`NoiseHandshakePayload`, and neither TCP TLS nor QUIC TLS carries PICR
offers. The negotiation check compares protocol ids, not offers. The default
`NoiseConstructor`, `TLSConstructor` and the QUIC gater never run `Verify`,
so they always report `BindingVerified` as false. The experimental BP-T Noise
profile does run it (see
[Experimental BP-T Noise profile](#experimental-bp-t-noise-profile)), but
only between peers that both run it.

Consequences for the default constructors and the gater:

- No session observed by those paths can set the binding latch.
  Unless the same store has a binding pin from a restore or
  a verified BP-T session, `BindingExpected` remains false and `BindingLost` cannot
  occur.
- An attacker who strips only a future binding extension is
  indistinguishable from the current honest network.
- The learned floor cannot protect first contact. Before history exists,
  only a static pin, a nonzero global floor or the
  [negotiation check](#experimental-negotiation-check) prevents a downgrade.
- The useful protection today is the learned floor: once a peer has run
  a suite at PQ level 1 or above, a later unbound session below that
  level produces `SuiteWeakened` and can be refused.

Only `BindNoiseConstructor` installs the offer handler. It uses
`EarlyDataHandler.Received` and the unknown fields retained by
go-libp2p. A malformed offer fails with `ErrOfferCarrierMalformed`.
Offer verification errors wrap `ErrBindingVerify`. If the session
mapper disagrees with the fixed handshake suite, `ErrBindingSuite`
prevents observation.

### Plain Noise cannot create a floor

Plain `/noise` is classical X25519 and maps to PQ level 0. With no
binding, it is not evidence, so a Noise-only deployment never creates a
learned floor. A verified BP-T Noise session does record a binding at
level 0 (`impl/picr-go/pin.go`, `learn`). The binding is what
`BindingLost` checks, but level 0 does not raise the floor. The real protection in this prototype comes from TCP TLS and
the QUIC family. With the Go 1.26 and Go 1.27 toolchains tested here, two
go-libp2p TLS or QUIC v1 hosts negotiate X25519MLKEM768 (`0x11ec`) by
default. That is level 3 evidence. A later plain Noise session to the same
peer is then cross-transport weakening.

### WebRTC does not report its key exchange

WebRTC runs DTLS, and go-libp2p does not say which group it negotiated. With
the gater, every WebRTC session is unobservable. The global floor, a static
pin and `OnUnknownSuite` apply to it. A learned pin does not: a peer that was
seen with a post-quantum key exchange over TCP or QUIC is still accepted over
WebRTC. Set a static pin for a peer that must never be weaker, or leave the
transport out.

### Early muxer negotiation

TLS can select the stream muxer through ALPN, and Noise can select it
through its early data extension. That selection happens inside the inner
security handshake, so technically the muxer may already be chosen when
this wrapper runs. No muxer data or application data has been accepted
yet. The wrapper still runs before go-libp2p's muxer setup, and a refusal
closes the connection before either is used.

This wrapper delegates to the standard Noise transport and does not
replace its `EarlyDataHandler`, so it does not disable Noise early muxer
negotiation. The experimental BP-T Noise profile (`BindNoiseConstructor`)
does install its own handler, so it composes the muxer handling. It sends
the same muxer list and sets the negotiated muxer in `ConnState()`, which
keeps early muxer negotiation. Note 014 explains that replacing the handler
without this composition silently loses early muxer negotiation. Transports
installed by `Security` have it turned off, because the negotiation check
runs before the muxer is chosen.

### The integration sees only the outcome

The TCP wrapper does not see which security proposals were sent or rejected
during multistream negotiation. It sees the protocol that won. The QUIC
gater likewise sees the TLS group that ran, not the groups that were
offered. Neither piece can distinguish an attacker stripping a strong
proposal from a peer that never supported it on first contact. The learned
floor is what makes a later weaker outcome visible. The
[negotiation check](#experimental-negotiation-check) can tell the two apart,
because it asks the peer inside the secured channel.

### TLS setting caveats

Go's crypto/tls enables hybrid key exchange by default. An operator can
disable the ML-KEM hybrids with `GODEBUG=tlsmlkem=0`, or disable only the
SecP256r1MLKEM768 and SecP384r1MLKEM1024 entries with
`GODEBUG=tlssecpmlkem=0`. These settings affect both TCP TLS and QUIC TLS.
The guard cannot detect the settings directly. The session honestly reports
the group that actually ran, and the pin store treats a weaker group as
weaker evidence. Two runs of the same binary can therefore report different
suites when their environment differs.

`Config.CurvePreferences` order does not control TLS 1.3 group selection
in the way PICR's initiator-ordered negotiation expects. TLS needs its
own future binding profile. go-libp2p's QUIC transport does not expose a
`CurvePreferences` option at all. This module only records what TLS
negotiated.

### Persistence and time

Audit events and counters are in memory only. Pins are too, unless the guard
was opened with a [pin file](#keep-the-pins-in-a-file). A host with its own
storage can move them with `ExportPins` and `RestorePin`. Use `id.String()` as
the key there and `peer.Decode` on restore. A raw `string(id)` contains binary
data that may be invalid UTF-8.
Anyone who can write that storage can lower pins. The default clock clamps
backward movement within this process, but it cannot prove monotonic time
across restarts. A restart with a clock that is behind loses no pin. A clock
that jumps ahead can expire pins, see spec section 7.6.
When two handshakes overlap, their store order is the
order in which they acquire the guard mutex. There is no global wire order
for concurrent upgrades in go-libp2p.

### Pin key lockout risk

Pins are keyed by peer identity alone. Proof on one transport becomes a
requirement on all transports. That is intentional downgrade protection,
and it can also refuse an honest peer whose transports differ because
`OnWeakened` is `ActionRefuse` by default. The operator escape is `Reset`,
or an explicit `ActionLog` measurement policy.

### Do not wrap non-authenticating transports

`IdentityAuthenticated` is hardcoded to true because Noise and TLS prove
the libp2p peer identity before returning a secure connection. QUIC TLS
also authenticates the libp2p identity before a QUIC connection becomes
capable. WebTransport performs its libp2p Noise identity upgrade before the
connection reaches `InterceptUpgraded`. Never wrap plaintext, the insecure
development transport, or any transport that does not authenticate the peer
identity. Doing so would let an impostor write into another peer's pin and
poison the store. This integration cannot detect that misuse.

A custom TCP or QUIC suite mapper has the same warning. It must report the
suite evidence that actually ran. Reporting a stronger suite because it was
configured or offered is store poisoning, not evidence. Reporting
`SuiteUnobservable()` for a transport that can measure its suite disables
learned-pin enforcement for that transport.

## Tests

Run inside this directory:

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

`gofmt -l .` must print nothing. Test coverage:

| Test | What is real | What is simulated |
|---|---|---|
| `TestDefaultSuiteMapper` and `TestTLSGroupSuiteReadsPromotedConnectionState` | Protocol mapping and TLS state extraction logic | A fake secure connection, no network |
| `TestLearnedFloorAndRefuseDecision`, `TestPlainNoiseIsNotEvidence`, `TestStaticPinRefusesBelowFloor`, `TestExportRestoreRoundTrip`, `TestBindingExpectedPassthrough`, `TestCustomSuiteMapperIsUsed`, `TestUnknownProtocolReportsUnknownSuite`, `TestResetQueuesAuditEvent`, `TestAuditChannelFullDropsOldestEvents`, `TestAuditDrainDoesNotResetDroppedCount`, `TestAuditQueueKeepsNewestEventsInOrder`, `TestRefusedErrorNamesFindings`, `TestRefusalClosesSecureConnAndReturnsError` | Pin store decisions, advice passthroughs, reset, export and restore, bounded audit behavior, error text, and refusal closing | A fake secure connection, no network |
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
| `TestWebRTCDirectIsUnobservableAndAcceptedAtFloorZero`, `TestWebRTCDirectStaticPinRefuses` | Two real WebRTC-direct hosts; every session is unobservable, floor zero accepts it and a static pin refuses it | Nothing |
| `TestGaterOnlyPlainTCPIsUnobservable`, `TestGaterOnlyPlainTCPStaticPinRefuses` | Real TCP hosts with stock TLS and only the PICR gater; the otherwise invisible session is unobservable evidence and static-pin enforcement applies | Nothing |
| `TestRelayOverQUICObservesEndToEndExactlyOnce` | A real circuit-relay connection over a QUIC relay with a nonzero floor; the end-to-end TLS session is observed once and is not credited with the relay hop's QUIC group | Nothing |
| `TestSimultaneousOpenUsesAssignedRoles` | Real simultaneous-open TCP sockets where both sides are active dials, with the negotiation check in both logical role assignments | Raw transport sockets rather than a full hole-punching host |
| `TestConcurrentQueryMethods` | Concurrent guard queries and mutations, with the race detector as the oracle | Fake sessions, no network |
| `TestGaterComposesUserUpgradedDenial` | A real QUIC connection reaches a composed application gater, which denies it, while PICR evidence is still observed | Nothing |
| `TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns` | A real QUIC connection, a raw dialer stream, exact application bytes, and the real swarm gating order | Nothing. The test deliberately reads the underlying quic-go connection as a diagnostic |

The real TCP TLS, QUIC v1, and WebTransport tests observed negotiated group
`0x11ec` (X25519MLKEM768), and the dialer pin rose to level 3. The QUIC
refusal test then observed classical group `0x001d` (X25519) for the refused
second handshake.

## Exact versions

Research note 014 read go-libp2p `main` at commit
`070481b48e0cd5c02039f94c2b255e0713f589ef`, whose module pseudo-version
is `v0.52.1-0.20261207153639-070481b48e0c`. The nearest released tag is
v0.52.0, so this module requires:

| Module or toolchain | Version |
|---|---|
| `github.com/libp2p/go-libp2p` | v0.52.0 |
| `github.com/exllamav2/picr/impl/picr-go` | `v0.2.0-alpha`; locally replaced with `../picr-go` |
| Go language version in `go.mod` | 1.26.0 |
| Go toolchains used for the tests here | go1.27.4 and go1.26.0 |
| `github.com/flynn/noise` | v1.1.0 |
| `github.com/quic-go/quic-go` | v0.64.1 |
| `github.com/multiformats/go-multiaddr` | v0.16.1 |
| `github.com/multiformats/go-multistream` | v0.6.1 |
| `github.com/libp2p/go-yamux/v5` | v5.1.0 |

The v0.52.0 release commit is
`ca96fd813d33c56dc2168459c10fdfb884640147`, dated 2026-11-14. The read
commit in note 014 is dated 2026-12-07. No v0.52.1 release was listed by
the Go module proxy when this module was written.
