package picrlibp2p

import (
	"errors"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Gater is a connmgr.ConnectionGater that judges every connection which the
// wrapped security transports have not judged. QUIC, WebTransport and WebRTC
// secure themselves and never reach a sec.SecureTransport. A TCP or relayed
// connection gets here unjudged when the host does not wrap the security
// protocol that ran.
//
// A direct QUIC or WebTransport connection reports its TLS group, and /noise is
// X25519 by its name. WebRTC and TLS that is not wrapped do not show their key
// exchange here, so they are unobservable: the global floor, the static pin of
// the peer and OnUnknownSuite apply, and the learned pin is neither read nor
// written.
//
// Any other security protocol that is not wrapped, such as plaintext, says
// nothing about its suite, nor whether it proves who the peer is. It counts as
// level 0 against every pin of the peer that it claims, and it never changes a
// pin. go-libp2p hides the protocol of a relayed connection from the peer that
// dialed it. That connection counts as one of these when the guard wraps TLS,
// and as unobservable otherwise.
//
// The wrapped transport leaves a mark for each session that it has accepted, so
// no session is judged twice. A connection through a QUIC relay is a session of
// its own, although its remote address starts with the address of the relay.
//
// The go-libp2p gater slot is single-tenant: libp2p.ConnectionGater rejects a
// second gater. NewGater therefore composes the PICR check with one optional
// application gater. Install only the returned gater on the host.
//
// PICR evidence is observed before the delegate's InterceptUpgraded decision.
// The authenticated handshake has already completed, and a later application
// policy refusal does not erase the suite evidence. A delegate refusal at one
// of the earlier gating hooks still prevents the connection from reaching this
// observation point.
type Gater struct {
	guard    *Guard
	delegate connmgr.ConnectionGater
}

var _ connmgr.ConnectionGater = (*Gater)(nil)

// NewGater constructs the observing gater. The delegate may be nil. When it is
// non-nil, the other hooks are delegated, and InterceptUpgraded is delegated
// when the PICR guard does not refuse first. The composition is therefore a
// logical AND ordered with PICR evidence first.
func NewGater(guard *Guard, delegate connmgr.ConnectionGater) (*Gater, error) {
	if guard == nil {
		return nil, errors.New("picr guard must not be nil")
	}
	return &Gater{guard: guard, delegate: delegate}, nil
}

// Guard returns the shared guard.
func (g *Gater) Guard() *Guard {
	return g.guard
}

// Delegate returns the composed application gater, if any.
func (g *Gater) Delegate() connmgr.ConnectionGater {
	return g.delegate
}

// InterceptPeerDial delegates the outbound peer decision.
func (g *Gater) InterceptPeerDial(p peer.ID) bool {
	return g.delegate == nil || g.delegate.InterceptPeerDial(p)
}

// InterceptAddrDial delegates the outbound address decision.
func (g *Gater) InterceptAddrDial(p peer.ID, addr ma.Multiaddr) bool {
	return g.delegate == nil || g.delegate.InterceptAddrDial(p, addr)
}

// InterceptAccept delegates the inbound accept decision.
func (g *Gater) InterceptAccept(conn network.ConnMultiaddrs) bool {
	return g.delegate == nil || g.delegate.InterceptAccept(conn)
}

// InterceptSecured delegates the authenticated connection decision.
func (g *Gater) InterceptSecured(direction network.Direction, p peer.ID, conn network.ConnMultiaddrs) bool {
	return g.delegate == nil || g.delegate.InterceptSecured(direction, p, conn)
}

// InterceptUpgraded observes a session that no wrapped security transport has
// observed, and refuses it when the pin store refuses. go-libp2p closes the
// connection with ConnGated when this method returns false, so the gater does
// not close it itself.
func (g *Gater) InterceptUpgraded(conn network.Conn) (bool, control.DisconnectReason) {
	if !g.guard.takeObserved(conn) {
		outcome := g.guard.observeUpgraded(conn)
		if outcome.Verdict == picr.VerdictRefuse {
			return false, 0
		}
	}
	if g.delegate != nil {
		return g.delegate.InterceptUpgraded(conn)
	}
	return true, 0
}

// relayedTransport is what go-libp2p calls the transport of a connection that
// it has dialed through a relay.
const relayedTransport = "p2p-circuit"

// directQUICFamilyConn reports whether conn is a QUIC or WebTransport
// connection with the peer itself. The remote address of a relayed connection
// starts with the address of the relay.
func directQUICFamilyConn(conn network.Conn) bool {
	if conn == nil {
		return false
	}
	addr := conn.RemoteMultiaddr()
	if addr != nil {
		if _, err := addr.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			return false
		}
	}
	return quicFamilyConn(conn)
}

func quicFamilyConn(conn network.Conn) bool {
	if conn == nil {
		return false
	}
	if _, ok := quicConn(conn); ok {
		return true
	}
	addr := conn.RemoteMultiaddr()
	if addr == nil {
		return false
	}
	for _, protocol := range []int{ma.P_QUIC_V1, ma.P_QUIC, ma.P_WEBTRANSPORT} {
		if _, err := addr.ValueForProtocol(protocol); err == nil {
			return true
		}
	}
	return false
}
