package picrlibp2p

import (
	"context"
	"sync"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	ma "github.com/multiformats/go-multiaddr"
)

func newQUICRelayedHost(t *testing.T, guard *Guard, security libp2p.Option) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(
		libp2p.Identity(generateIdentity(t)),
		libp2p.NoListenAddrs,
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.ConnectionGater(gater),
		security,
		libp2p.EnableRelay(),
		libp2p.Ping(false),
	)
	if err != nil {
		t.Fatalf("new relayed QUIC host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func newQUICRelayServiceHost(t *testing.T) host.Host {
	t.Helper()
	h, err := libp2p.New(
		libp2p.Identity(generateIdentity(t)),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Ping(false),
	)
	if err != nil {
		t.Fatalf("new QUIC relay host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	if _, err := relayservice.New(h); err != nil {
		t.Fatalf("new relay service: %v", err)
	}
	return h
}

// connectOverQUICRelay connects dialer to listener through a relay that both
// reach over QUIC. afterRelay runs when both are connected to the relay only.
func connectOverQUICRelay(t *testing.T, dialer, listener host.Host, afterRelay func()) {
	t.Helper()
	if err := dialOverQUICRelay(t, dialer, listener, afterRelay); err != nil {
		t.Fatalf("relayed connection failed: %v", err)
	}
}

func dialOverQUICRelay(t *testing.T, dialer, listener host.Host, afterRelay func()) error {
	t.Helper()
	relayHost := newQUICRelayServiceHost(t)
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	relayInfo := peer.AddrInfo{ID: relayHost.ID(), Addrs: relayHost.Addrs()}
	if err := listener.Connect(ctx, relayInfo); err != nil {
		t.Fatalf("listener to relay: %v", err)
	}
	if _, err := client.Reserve(ctx, listener, relayInfo); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if err := dialer.Connect(ctx, relayInfo); err != nil {
		t.Fatalf("dialer to relay: %v", err)
	}
	afterRelay()

	circuit := ma.StringCast(relayHost.Addrs()[0].String() + "/p2p/" + relayHost.ID().String() + "/p2p-circuit")
	ctx = network.WithAllowLimitedConn(ctx, "test")
	return dialer.Connect(ctx, peer.AddrInfo{ID: listener.ID(), Addrs: []ma.Multiaddr{circuit}})
}

func TestRelayOverQUICIsObservedOnce(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1
	dialerGuard, listenerGuard := newTestGuard(t, policy), newTestGuard(t, policy)
	listener := newQUICRelayedHost(t, listenerGuard, Security(listenerGuard))
	dialer := newQUICRelayedHost(t, dialerGuard, Security(dialerGuard))

	connectOverQUICRelay(t, dialer, listener, func() {
		want := GuardStats{Accepted: 1}
		requireGuardStatsEventually(t, dialerGuard, want)
		requireGuardStatsEventually(t, listenerGuard, want)
	})

	// The connection with the relay is one session, and the TLS session with
	// the peer behind it is one more. A second look at that session through the
	// address of the relay would be unobservable, and the floor would refuse it.
	want := GuardStats{Accepted: 2, NegotiationVerified: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	requireGuardStatsEventually(t, listenerGuard, want)
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	requirePinLevel(t, listenerGuard, dialer.ID(), 3)
}

// Without a wrapped security transport the gater judges the relayed session.
// The QUIC group of the relay is not its group.
func TestRelayOverQUICWithoutWrapperIsUnobservable(t *testing.T) {
	var mapped sync.Map
	mapper := func(conn network.Conn) SuiteReport {
		mapped.Store(conn.RemotePeer(), true)
		return QUICGroupSuite(conn)
	}
	dialerGuard := newTestGuard(t, picr.DefaultPinPolicy(), WithQUICSuiteMapper(mapper))
	listenerGuard := newTestGuard(t, picr.DefaultPinPolicy())
	security := libp2p.Security(libp2ptls.ID, libp2ptls.New)
	listener := newQUICRelayedHost(t, listenerGuard, security)
	dialer := newQUICRelayedHost(t, dialerGuard, security)

	connectOverQUICRelay(t, dialer, listener, func() {})

	want := GuardStats{Accepted: 2, SuiteUnknown: 1, TransportUnobserved: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	requireGuardStatsEventually(t, listenerGuard, want)
	if _, ok := mapped.Load(listener.ID()); ok {
		t.Fatal("the QUIC mapper got the relayed connection")
	}
	if _, ok := dialerGuard.Pin(listener.ID()); ok {
		t.Fatal("the QUIC group of the relay became a pin of the peer behind it")
	}
}
