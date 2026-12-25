package picrlibp2p

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	libp2pwebtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	ma "github.com/multiformats/go-multiaddr"
)

func newQUICHost(t *testing.T, key crypto.PrivKey, guard *Guard, delegate connmgr.ConnectionGater) host.Host {
	t.Helper()
	gater, err := NewGater(guard, delegate)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	)
	if err != nil {
		t.Fatalf("new QUIC host: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Close()
	})
	return h
}

func requireQUICConnState(t *testing.T, h host.Host, peerID peer.ID) {
	t.Helper()
	conns := h.Network().ConnsToPeer(peerID)
	if len(conns) != 1 {
		t.Fatalf("%s has %d QUIC connections to %s; want 1", h.ID(), len(conns), peerID)
	}
	state := conns[0].ConnState()
	if state.Transport != "quic-v1" {
		t.Fatalf("connection transport %q; want quic-v1", state.Transport)
	}
	if state.Security != "" {
		t.Fatalf("QUIC connection unexpectedly reports security protocol %q", state.Security)
	}
}

func TestRealQUICHybridPinsDialer(t *testing.T) {
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	var mappedSuite atomic.Uint32
	quicMapper := func(conn network.Conn) SuiteReport {
		report := DefaultQUICSuiteMapper(conn)
		if suite, measured := report.Measured(); measured {
			mappedSuite.Store(uint32(suite))
		}
		return report
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy(), WithQUICSuiteMapper(quicMapper))
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newQUICHost(t, listenerKey, listenerGuard, nil)
	dialer := newQUICHost(t, dialerKey, dialerGuard, nil)
	requireConnect(t, dialer, listener)

	requireQUICConnState(t, dialer, listener.ID())
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	requirePinLevel(t, listenerGuard, dialer.ID(), 3)
	advice := dialerGuard.BeforeDial(listener.ID())
	if advice.RequiredPQLevel != 3 {
		t.Fatalf("dial advice requires level %d; want 3", advice.RequiredPQLevel)
	}
	if advice.BindingExpected {
		t.Fatal("dial advice unexpectedly expects binding")
	}

	events := dialerGuard.DrainEvents()
	suite, ok := firstRaisedSuite(events, listener.ID())
	if !ok {
		t.Fatalf("no Raised event with a suite for %s: %#v", listener.ID(), events)
	}
	t.Logf("negotiated QUIC TLS group observed by gater: 0x%04x", suite)
	if suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("negotiated QUIC TLS group 0x%04x; want X25519MLKEM768 0x11ec", suite)
	}
	if got := picr.SuiteID(mappedSuite.Load()); got != picr.GroupX25519MLKEM768 {
		t.Fatalf("custom QUIC mapper saw group 0x%04x; want 0x11ec", got)
	}
}

func TestConcurrentQUICConnectionsShareGuard(t *testing.T) {
	const peerCount = 8

	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	dialer := newQUICHost(t, generateIdentity(t), dialerGuard, nil)

	listeners := make([]host.Host, 0, peerCount)
	for i := 0; i < peerCount; i++ {
		listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
		if err != nil {
			t.Fatalf("listener guard %d: %v", i, err)
		}
		listeners = append(listeners, newQUICHost(t, generateIdentity(t), listenerGuard, nil))
	}

	type result struct {
		peerID peer.ID
		err    error
	}
	results := make(chan result, peerCount)
	var wg sync.WaitGroup
	for _, listener := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- result{peerID: listener.ID(), err: connectHosts(dialer, listener)}
		}()
	}
	wg.Wait()
	close(results)

	for result := range results {
		if result.err != nil {
			t.Errorf("connect to %s: %v", result.peerID, result.err)
		}
	}
	if t.Failed() {
		return
	}

	raised := 0
	for _, event := range dialerGuard.DrainEvents() {
		if _, ok := event.Kind.(picr.Raised); ok {
			raised++
		}
	}
	if raised != peerCount {
		t.Fatalf("observed %d QUIC raised events; want %d", raised, peerCount)
	}
	for _, listener := range listeners {
		requirePinLevel(t, dialerGuard, listener.ID(), 3)
	}
	if dropped := dialerGuard.DroppedEvents(); dropped != 0 {
		t.Fatalf("dropped %d audit events with default capacity", dropped)
	}
}

func setGODEBUGValue(t *testing.T, key, value string) {
	t.Helper()
	parts := []string{}
	for _, part := range strings.Split(os.Getenv("GODEBUG"), ",") {
		if part == "" || strings.HasPrefix(part, key+"=") {
			continue
		}
		parts = append(parts, part)
	}
	parts = append(parts, key+"="+value)
	t.Setenv("GODEBUG", strings.Join(parts, ","))
}

func firstSuite(events []picr.AuditEvent[peer.ID], peerID peer.ID) (picr.SuiteID, bool) {
	for _, event := range events {
		if event.Peer == peerID && event.Suite != nil {
			return *event.Suite, true
		}
	}
	return 0, false
}

func TestRealQUICHybridPinMakesLaterClassicalQUICRefuse(t *testing.T) {
	setGODEBUGValue(t, "tlsmlkem", "1")

	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	// The listener has a pin too. If it refused first, the dial could end before
	// the guard under test sees the session.
	listenerPolicy := picr.DefaultPinPolicy()
	listenerPolicy.OnWeakened = picr.ActionLog
	listenerGuard, err := NewGuard(listenerPolicy)
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerPolicy := picr.DefaultPinPolicy()
	dialerPolicy.OnWeakened = picr.ActionRefuse
	dialerGuard, err := NewGuard(dialerPolicy)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newQUICHost(t, listenerKey, listenerGuard, nil)
	dialer := newQUICHost(t, dialerKey, dialerGuard, nil)
	requireConnect(t, dialer, listener)
	requireQUICConnState(t, dialer, listener.ID())
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	firstEvents := dialerGuard.DrainEvents()
	hybridSuite, ok := firstRaisedSuite(firstEvents, listener.ID())
	if !ok {
		t.Fatalf("no hybrid Raised event for %s: %#v", listener.ID(), firstEvents)
	}
	if hybridSuite != picr.GroupX25519MLKEM768 {
		t.Fatalf("first QUIC group 0x%04x; want X25519MLKEM768 0x11ec", hybridSuite)
	}

	if err := dialer.Network().ClosePeer(listener.ID()); err != nil {
		t.Fatalf("close first QUIC connection: %v", err)
	}
	waitNotConnected(t, dialer, listener.ID())

	// go-libp2p does not expose CurvePreferences on its QUIC transport. The
	// standard library reads these GODEBUG settings dynamically when
	// CurvePreferences is nil. tlsmlkem=0 removes the hybrids, and
	// tlsdemote256ecc=0 makes X25519 the first classical group again, so this
	// loopback-only fixture keeps naming the exact classical group it asserts.
	setGODEBUGValue(t, "tlsmlkem", "0")
	setGODEBUGValue(t, "tlsdemote256ecc", "0")
	err = connectHosts(dialer, listener)
	if err == nil {
		t.Fatal("classical QUIC reconnect succeeded despite the learned QUIC floor")
	}
	t.Logf("classical QUIC reconnect refused: %v", err)

	events := dialerGuard.DrainEvents()
	want := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(events, listener.ID(), want) {
		t.Fatalf("audit events lack refused SuiteWeakened finding: %#v", events)
	}
	classicalSuite, ok := firstSuite(events, listener.ID())
	if !ok {
		t.Fatalf("refusal audit events carry no suite: %#v", events)
	}
	t.Logf("classical QUIC TLS group observed by gater: 0x%04x", classicalSuite)
	if classicalSuite != picr.GroupX25519 {
		t.Fatalf("second QUIC group 0x%04x; want classical X25519 0x001d", classicalSuite)
	}
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
}

func newWebTransportHost(t *testing.T, key crypto.PrivKey, guard *Guard, delegate connmgr.ConnectionGater) host.Host {
	t.Helper()
	gater, err := NewGater(guard, delegate)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1/webtransport"),
		libp2p.Transport(libp2pwebtransport.New),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	)
	if err != nil {
		t.Fatalf("new WebTransport host: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Close()
	})
	return h
}

func waitForCertHashAddr(t *testing.T, h host.Host) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, addr := range h.Addrs() {
			if _, err := addr.ValueForProtocol(ma.P_CERTHASH); err == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never advertised a WebTransport certhash address: %v", h.ID(), h.Addrs())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRealWebTransportHybridPinsDialer(t *testing.T) {
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newWebTransportHost(t, generateIdentity(t), listenerGuard, nil)
	dialer := newWebTransportHost(t, generateIdentity(t), dialerGuard, nil)
	waitForCertHashAddr(t, listener)
	requireConnect(t, dialer, listener)

	conns := dialer.Network().ConnsToPeer(listener.ID())
	if len(conns) != 1 {
		t.Fatalf("dialer has %d WebTransport connections; want 1", len(conns))
	}
	if transport := conns[0].ConnState().Transport; transport != "webtransport" {
		t.Fatalf("connection transport %q; want webtransport", transport)
	}
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	events := dialerGuard.DrainEvents()
	suite, ok := firstRaisedSuite(events, listener.ID())
	if !ok {
		t.Fatalf("no Raised event with a suite for %s: %#v", listener.ID(), events)
	}
	t.Logf("negotiated WebTransport QUIC TLS group observed by gater: 0x%04x", suite)
	if suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("negotiated WebTransport QUIC TLS group 0x%04x; want X25519MLKEM768 0x11ec", suite)
	}
}
