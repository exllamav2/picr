package picrlibp2p

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type staticSecureTransport struct {
	id   protocol.ID
	conn sec.SecureConn
}

func (t *staticSecureTransport) SecureInbound(context.Context, net.Conn, peer.ID) (sec.SecureConn, error) {
	return t.conn, nil
}

func (t *staticSecureTransport) SecureOutbound(context.Context, net.Conn, peer.ID) (sec.SecureConn, error) {
	return t.conn, nil
}

func (t *staticSecureTransport) ID() protocol.ID {
	return t.id
}

func TestRefusalClosesSecureConnAndReturnsError(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 3); err != nil {
		t.Fatalf("set static pin: %v", err)
	}

	left, right := net.Pipe()
	defer right.Close()
	tracked := &closeTrackingConn{Conn: left}
	sconn := newFakeSecureConn(peerID)
	sconn.Conn = tracked
	inner := &staticSecureTransport{id: plainNoiseProtocol, conn: sconn}
	wrapped, err := NewTransport(inner, guard)
	if err != nil {
		t.Fatalf("wrap transport: %v", err)
	}

	got, err := wrapped.SecureOutbound(context.Background(), nil, peerID)
	if got != nil {
		t.Fatal("refused outbound upgrade returned a secure connection")
	}
	if err == nil {
		t.Fatal("refused outbound upgrade returned nil error")
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("upgrade error %v does not match ErrRefused", err)
	}
	if !tracked.closed.Load() {
		t.Fatal("refused secure connection was not closed")
	}
}
