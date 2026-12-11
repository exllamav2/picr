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

// Gater is a connmgr.ConnectionGater that observes QUIC-family connections
// in the shared guard. QUIC authenticates the peer identity through its TLS
// certificate handshake. WebTransport completes its inner Noise identity
// upgrade before returning a capable connection. Both bypass the
// sec.SecureTransport wrapper, so this is the hook that gives the guard the
// same evidence on those transports.
//
// The go-libp2p gater slot is single-tenant: libp2p.ConnectionGater rejects a
// second gater. NewGater therefore composes the PICR check with one optional
// application gater. Install only the returned gater on the host.
//
// InterceptUpgraded first looks for an underlying quic-go connection through
// network.Conn.As. That positive transport capability test is what prevents
// double observation: TCP connections already observed by the wrapped security
// transport do not expose a quic-go connection at this layer, so they are only
// delegated and are not observed here. QUIC and WebTransport connections do
// expose one. No per-connection tracking is needed.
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

// NewGater constructs the QUIC-family observing gater. The delegate may be
// nil. When it is non-nil, the other hooks are delegated, and InterceptUpgraded
// is delegated when the PICR guard does not refuse first. The composition is
// therefore a logical AND ordered with PICR evidence first.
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

// InterceptUpgraded observes QUIC and WebTransport sessions and refuses them
// when the pin store refuses. go-libp2p closes the connection with ConnGated
// when this method returns false, so the gater does not close it itself.
func (g *Gater) InterceptUpgraded(conn network.Conn) (bool, control.DisconnectReason) {
	if conn != nil {
		if _, ok := quicConn(conn); ok {
			outcome := g.guard.observeQUIC(conn)
			if outcome.Verdict == picr.VerdictRefuse {
				return false, 0
			}
		}
	}
	if g.delegate != nil {
		return g.delegate.InterceptUpgraded(conn)
	}
	return true, 0
}
