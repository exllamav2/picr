package picrlibp2p

import (
	"context"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	libp2pwebrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
)

func newWebRTCHost(t *testing.T, key crypto.PrivKey, guard *Guard, listen bool) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	options := []libp2p.Option{
		libp2p.Identity(key),
		libp2p.Transport(libp2pwebrtc.New),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
		// The limit of go-libp2p for a local address is 5 seconds. On a busy
		// machine WebRTC can need more.
		libp2p.SwarmOpts(swarm.WithDialTimeoutLocal(connectTimeout)),
	}
	if listen {
		options = append(options, libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/webrtc-direct"))
	} else {
		options = append(options, libp2p.NoListenAddrs)
	}
	h, err := libp2p.New(options...)
	if err != nil {
		t.Fatalf("new WebRTC host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func requireGuardStatsEventually(t *testing.T, guard *Guard, want GuardStats) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := guard.Stats()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats %+v; want %+v", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newWebRTCPair(t *testing.T, options ...GuardOption) (host.Host, host.Host, *Guard, *Guard) {
	t.Helper()
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy(), options...)
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy(), options...)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listener := newWebRTCHost(t, generateIdentity(t), listenerGuard, true)
	dialer := newWebRTCHost(t, generateIdentity(t), dialerGuard, false)
	return dialer, listener, dialerGuard, listenerGuard
}

func TestWebRTCDirectIsUnobservableAndAcceptedAtFloorZero(t *testing.T) {
	log := new(testLog)
	dialer, listener, dialerGuard, listenerGuard := newWebRTCPair(t, WithLogger(log.logger()))
	requireConnect(t, dialer, listener)

	conns := dialer.Network().ConnsToPeer(listener.ID())
	if len(conns) != 1 {
		t.Fatalf("dialer has %d WebRTC connections; want 1", len(conns))
	}
	if transport := conns[0].ConnState().Transport; transport != "webrtc-direct" {
		t.Fatalf("connection transport %q; want webrtc-direct", transport)
	}

	want := GuardStats{Accepted: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	requireGuardStatsEventually(t, listenerGuard, want)
	if _, ok := dialerGuard.Pin(listener.ID()); ok {
		t.Fatal("unobservable WebRTC session learned a dialer pin")
	}
	if _, ok := listenerGuard.Pin(dialer.ID()); ok {
		t.Fatal("unobservable WebRTC session learned a listener pin")
	}
	// Each guard writes its line right after it has counted the session.
	waitUntil(t, 5*time.Second, "a line of each guard", func() bool { return len(log.find("")) == 2 })
	requireUnseen(t, log, "webrtc-direct", "webrtc-direct")
}

func TestWebRTCDirectStaticPinRefuses(t *testing.T) {
	dialer, listener, dialerGuard, _ := newWebRTCPair(t)
	if err := dialerGuard.SetStaticPin(listener.ID(), 1); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := dialer.Connect(ctx, peer.AddrInfo{ID: listener.ID(), Addrs: listener.Addrs()})
	if err == nil {
		t.Fatal("WebRTC connection succeeded despite the static pin")
	}
	want := GuardStats{Refused: 1, BelowStaticPin: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	if conns := dialer.Network().ConnsToPeer(listener.ID()); len(conns) != 0 {
		t.Fatalf("dialer kept %d refused WebRTC connections", len(conns))
	}
}
