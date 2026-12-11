# picr-libp2p-go

A small Go module that puts the PICR learned floor inside a go-libp2p
security transport. It is the Go counterpart of `impl/picr-libp2p-rs` and
implements the cross-session half of PICR from `spec/draft-v0.2.md`
section 7: for each authenticated peer identity, remember the highest
post-quantum level that peer has actually run with us, then log or refuse
a later session below that floor.

This is a standalone Go module. It uses `impl/picr-go` through a `replace`
directive pointing at `../picr-go`, and it depends on the released
`github.com/libp2p/go-libp2p` module. It is not part of `impl/picr-go`, so
the pure core does not take a libp2p dependency.

## What it does

`Transport` wraps one `sec.SecureTransport`. It delegates the advertised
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

The TLS access path is type promotion, not reflection. In go-libp2p
v0.52.0, `p2p/security/tls/conn.go` lines 12 to 13 define the secure
connection as a struct embedding `*tls.Conn`, and `transport.go` lines 168
to 169 store that TLS connection in the returned secure connection. The
standard library `*tls.Conn` method `ConnectionState() tls.ConnectionState`
is therefore promoted onto the `sec.SecureConn`. `TLSGroupSuite` type
asserts that small interface and reads `ConnectionState().CurveID`. The
same upstream file reads the promoted state for the negotiated ALPN
protocol at `transport.go` line 158.

The default protocol mapping is:

| go-libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | `0x11ec` |
| `/noise-mlkem768-hfs/0.3.0` | `0x11ec` |
| `/tls/1.0.0` | the negotiated TLS group, such as `0x11ec` for X25519MLKEM768 |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

The hybrid Noise ids are mapped for completeness. No go-libp2p release
implements them today. Plain `/noise` really is classical X25519.

## Use

Install one wrapped constructor per security arm. Both constructors can share
one guard and therefore one pin store. Put TLS first when the local policy
prefers it.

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
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func newGuardedHost() (host.Host, *picrlibp2p.Guard, error) {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	policy := picr.DefaultPinPolicy()
	policy.OnWeakened = picr.ActionRefuse
	guard, err := picrlibp2p.NewGuard(policy)
	if err != nil {
		return nil, nil, err
	}

	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
		libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
	)
	if err != nil {
		return nil, nil, err
	}
	return h, guard, nil
}
```

Before dialing, query the same guard:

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
`ExportPins`, and `RestorePin`. Pins are process-local unless the host
persists the exported values and restores them later.

Audit events are available from `guard.Events()`. A nonblocking snapshot
can be taken with `guard.DrainEvents()`. Both consume the same queue, so a
host should use one consumption style for its audit trail. The channel is
bounded. Its capacity defaults to 1024 events and can be changed with
`WithAuditCapacity`. When the channel is full, new events are dropped and
`DroppedEvents` increases. The handshake never waits for an audit
consumer, and refusal is still enforced. This means the audit trail can be
incomplete under backpressure. Drops are counted per event, so a session
with several events can be partially represented. A host that needs every
event must continuously drain the channel and choose a capacity that
absorbs bursts. This prototype does not provide a lossless audit delivery
guarantee. When events are dropped, it also cannot claim that every audit
event was processed before the refusal action, as spec section 7.6 asks.

`TLSConstructor` and `NoiseConstructor` are conveniences for the standard
transports. For another authenticated transport, construct it and pass it
to `NewTransport` with the shared guard.

## What it cannot see or do

These are protocol and upstream API limits, not implementation choices
that can be patched around in this module.

### No binding exists

Current go-libp2p Noise does not carry a PICR offer in
`NoiseHandshakePayload`, and TLS has no PICR BP-T or BP-C profile. The
wrapper never runs `Verify`, so it always reports `BindingVerified` as
false.

Consequences:

- No session observed by this wrapper can set the binding latch. Unless
  the host restores a binding pin written by some future implementation,
  `BindingExpected` remains false and `BindingLost` cannot occur.
- An attacker who strips only a future binding extension is
  indistinguishable from the current honest network.
- The learned floor cannot protect first contact. A static pin or a
  nonzero global floor is the only prevention before history exists.
- The useful protection today is the learned floor: once a peer has run
  a suite at PQ level 1 or above, a later unbound session below that
  level produces `SuiteWeakened` and can be refused.

go-libp2p exposes remote Noise extensions through `EarlyDataHandler`, so
Noise has a plausible future binding hook. This prototype does not use it:
there is no PICR offer field in the protobuf and no hybrid Noise pattern
in `github.com/flynn/noise` v1.1.0. Reporting a binding anyway would be
false evidence.

### Plain Noise cannot create a floor

Plain `/noise` is classical X25519 and maps to PQ level 0. With no
binding, it is not evidence, so a Noise-only deployment never creates a
learned pin. The real protection in this prototype comes from TLS. With
the Go 1.26 and Go 1.27 toolchains tested here, two go-libp2p TLS hosts
negotiate X25519MLKEM768 (`0x11ec`) by default. That is level 3 evidence.
A later plain Noise session to the same peer is then cross-transport
weakening.

### QUIC and the QUIC family bypass this wrapper

QUIC, WebTransport, and WebRTC are complete libp2p transports and do not
pass through the security upgrader's `SecureInbound` or `SecureOutbound`
step. This wrapper never observes those sessions. Research note 014
describes a separate `ConnectionGater.InterceptUpgraded` path for QUIC
and WebTransport, using `Conn.As` to reach the underlying quic-go
connection and `ConnectionState().TLS.CurveID`. That gater is not
implemented here. Do not read protection for TCP-style connections as
protection for QUIC.

### Early muxer negotiation

TLS can select the stream muxer through ALPN, and Noise can select it
through its early data extension. That selection happens inside the inner
security handshake, so technically the muxer may already be chosen when
this wrapper runs. No muxer data or application data has been accepted
yet. The wrapper still runs before go-libp2p's muxer setup, and a refusal
closes the connection before either is used.

This wrapper delegates to the standard Noise transport and does not
replace its `EarlyDataHandler`, so it does not disable Noise early muxer
negotiation. A future Noise binding implementation that installs a custom
handler must preserve or compose the muxer handler. Note 014 explains
that replacing it silently loses early muxer negotiation.

### The wrapper sees only the outcome

The wrapper does not see which security proposals were sent or rejected
during multistream negotiation. It sees the protocol that won. It cannot
distinguish an attacker stripping a strong proposal from a peer that
never supported it on first contact. The learned floor is what makes a
later weaker outcome visible.

### TLS setting caveats

Go's crypto/tls enables hybrid key exchange by default. An operator can
disable the ML-KEM hybrids with `GODEBUG=tlsmlkem=0`, or disable only the
SecP256r1MLKEM768 and SecP384r1MLKEM1024 entries with
`GODEBUG=tlssecpmlkem=0`. The guard cannot detect those settings directly.
The session honestly reports the group that actually ran, and the pin
store treats a weaker group as weaker evidence. Two runs of the same
binary can therefore report different suites when their environment
differs.

`Config.CurvePreferences` order does not control TLS 1.3 group selection
in the way PICR's initiator-ordered negotiation expects. TLS needs its
own future binding profile. This module only records what TLS negotiated.

### Persistence and time

Pins and audit events are in memory. `ExportPins` and `RestorePin` are
only data movement helpers; the host chooses the format and storage.
Anyone who can write that storage can lower pins. The default clock clamps
backward movement within this process, but it cannot prove monotonic time
across restarts. A host that persists pins must provide a clock meeting
spec section 7.6. When two handshakes overlap, their store order is the
order in which they acquire the guard mutex. There is no global wire order
for concurrent upgrades in go-libp2p.

### Pin key lockout risk

Pins are keyed by peer identity alone. Proof on one transport becomes a
requirement on all transports. That is intentional downgrade protection,
and it can also refuse an honest peer whose transports differ when
`OnWeakened` is `ActionRefuse`. The operator escape is `Reset`.

### Do not wrap non-authenticating transports

`IdentityAuthenticated` is hardcoded to true because Noise and TLS prove
the libp2p peer identity before returning a secure connection. Never wrap
plaintext, the insecure development transport, or any transport that does
not authenticate the peer identity. Doing so would let an impostor write
into another peer's pin and poison the store. This wrapper cannot detect
that misuse.

A custom suite mapper has the same warning. It must report the suite that
actually ran. Reporting a stronger suite because it was configured or
offered is store poisoning, not evidence.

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
| `TestLearnedFloorAndRefuseDecision`, `TestPlainNoiseIsNotEvidence`, `TestStaticPinRefusesBelowFloor`, `TestExportRestoreRoundTrip`, `TestBindingExpectedPassthrough`, `TestCustomSuiteMapperIsUsed`, `TestUnknownProtocolReportsUnknownSuite`, `TestResetQueuesAuditEvent`, `TestAuditChannelFullDropsNewEvents`, `TestRefusedErrorNamesFindings`, `TestRefusalClosesSecureConnAndReturnsError` | Pin store decisions, advice passthroughs, reset, export and restore, bounded audit behavior, error text, and refusal closing | A fake secure connection, no network |
| `TestRealPlainNoiseConnectsButCannotPin` | Two real go-libp2p hosts over loopback TCP complete Noise and yamux through the wrapper, including early muxer negotiation | Nothing. It demonstrates the real limit that plain `/noise` is level 0 and cannot pin |
| `TestRealTLSHybridPinsDialer` | Two real go-libp2p hosts over loopback TCP complete TLS and yamux through the wrapper, including ALPN early muxer negotiation | Nothing |
| `TestRealTLSHybridPinMakesLaterPlainNoiseRefuse` | A real TLS session with wrapped TLS and Noise arms pins X25519MLKEM768 at level 3, then the same listener identity offering only Noise is refused by the dialer guard | Nothing. This is cross-transport evidence, not a claim that hybrid Noise exists |
| `TestConcurrentTLSConnectionsShareGuard` | Many parallel real loopback TLS connections share one dialer guard under the race detector | Nothing |

The real TLS test observed negotiated group `0x11ec`
(X25519MLKEM768), and the dialer pin rose to level 3.

## Exact versions

Research note 014 read go-libp2p `main` at commit
`070481b48e0cd5c02039f94c2b255e0713f589ef`, whose module pseudo-version
is `v0.52.1-0.20261207153639-070481b48e0c`. The nearest released tag is
v0.52.0, so this module requires:

| Module or toolchain | Version |
|---|---|
| `github.com/libp2p/go-libp2p` | v0.52.0 |
| `github.com/exllamav2/picr/impl/picr-go` | local `../picr-go` through `replace` |
| Go language version in `go.mod` | 1.26.0 |
| Go toolchains used for the tests here | go1.27.4 and go1.26.0 |
| `github.com/flynn/noise` | v1.1.0 |
| `github.com/quic-go/quic-go` | v0.64.1 |
| `github.com/multiformats/go-multistream` | v0.6.1 |
| `github.com/libp2p/go-yamux/v5` | v5.1.0 |

The v0.52.0 release commit is
`ca96fd813d33c56dc2168459c10fdfb884640147`, dated 2026-11-14. The read
commit in note 014 is dated 2026-12-07. No v0.52.1 release was listed by
the Go module proxy when this module was written.
