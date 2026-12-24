package picrlibp2p

import (
	"context"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	ma "github.com/multiformats/go-multiaddr"
)

func newQUICRelayedHost(t *testing.T, key crypto.PrivKey, guard *Guard) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.NoListenAddrs,
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.ConnectionGater(gater),
		Security(guard),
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

func TestRelayOverQUICObservesEndToEndExactlyOnce(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1
	dialerGuard, err := NewGuard(policy)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listenerGuard, err := NewGuard(policy)
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	relayHost := newQUICRelayServiceHost(t)
	listener := newQUICRelayedHost(t, generateIdentity(t), listenerGuard)
	dialer := newQUICRelayedHost(t, generateIdentity(t), dialerGuard)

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
	wantDirect := GuardStats{Accepted: 1}
	requireGuardStatsEventually(t, dialerGuard, wantDirect)
	requireGuardStatsEventually(t, listenerGuard, wantDirect)

	circuit := ma.StringCast(relayHost.Addrs()[0].String() + "/p2p/" + relayHost.ID().String() + "/p2p-circuit")
	connectCtx := network.WithAllowLimitedConn(ctx, "test")
	if err := dialer.Connect(connectCtx, peer.AddrInfo{ID: listener.ID(), Addrs: []ma.Multiaddr{circuit}}); err != nil {
		t.Fatalf("relayed connection failed although both end-to-end suites satisfy the floor: %v", err)
	}

	// The direct QUIC connection to the relay is one session. The relayed
	// end-to-end TLS session is exactly one more. If the gater also judges the
	// relayed connection from the relay hop's QUIC address, the global floor
	// refuses it here or TransportUnobserved increases.
	want := GuardStats{Accepted: 2, NegotiationVerified: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	requireGuardStatsEventually(t, listenerGuard, want)
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	requirePinLevel(t, listenerGuard, dialer.ID(), 3)
}
