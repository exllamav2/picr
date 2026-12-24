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

// Gater is a connmgr.ConnectionGater that observes every upgraded connection
// which the wrapped security transport did not already observe. QUIC,
// WebTransport and WebRTC bypass the sec.SecureTransport wrapper entirely.
// Plain TCP and relayed byte streams reach this hook too when a host installs
// only the gater, or when their security transport is not PICR-wrapped.
//
// The wrapped transport marks its accepted session by the remote public-key
// object of the handshake. go-libp2p keeps that object in the upgraded
// network.Conn, so InterceptUpgraded consumes the mark instead of deciding
// from the multiaddr. This is what makes a relayed connection over a QUIC
// relay exactly one session: the end-to-end security upgrade owns its
// observation, while the direct QUIC connection to the relay is separate.
//
// A direct QUIC-family connection that exposes its quic-go connection still
// reports its negotiated TLS group. Every other unmarked connection is
// unobservable evidence: go-libp2p does not expose the DTLS group of
// WebRTC, and a gater-only TCP or relay connection no longer exposes the TLS
// state of its already finished security handshake. Relayed connections are
// never mapped from the QUIC group of the relay hop.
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

// InterceptUpgraded observes a session the security wrapper did not mark and
// refuses it when the pin store refuses. go-libp2p closes the connection with
// ConnGated when this method returns false, so the gater does not close it
// itself.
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

// directQUICFamilyConn reports whether conn is a direct QUIC-family transport
// whose own TLS group may be measured. A relayed connection can expose the
// relay's QUIC connection through its stream/transport capability chain, but
// that group belongs to the relay hop, not to the end-to-end session.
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
