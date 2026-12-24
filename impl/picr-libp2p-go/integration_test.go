package picrlibp2p

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

const connectTimeout = 15 * time.Second

type securitySetup int

const (
	tlsOnly securitySetup = iota
	noiseOnly
	tlsThenNoise
)

// baseHostOptions are the options shared by every guarded test host, with
// yamux as the only muxer and no security transport.
func baseHostOptions(key crypto.PrivKey) []libp2p.Option {
	return []libp2p.Option{
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	}
}

func newGuardedHost(t *testing.T, key crypto.PrivKey, guard *Guard, setup securitySetup, extraOptions ...libp2p.Option) host.Host {
	t.Helper()
	options := baseHostOptions(key)
	switch setup {
	case tlsOnly:
		options = append(options, libp2p.Security(libp2ptls.ID, TLSConstructor(guard)))
	case noiseOnly:
		options = append(options, libp2p.Security(noise.ID, NoiseConstructor(guard)))
	case tlsThenNoise:
		options = append(options,
			libp2p.Security(libp2ptls.ID, TLSConstructor(guard)),
			libp2p.Security(noise.ID, NoiseConstructor(guard)),
		)
	default:
		t.Fatalf("unknown security setup %d", setup)
	}
	options = append(options, extraOptions...)
	h, err := libp2p.New(options...)
	if err != nil {
		t.Fatalf("new host: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Close()
	})
	return h
}

func connectHosts(dialer, listener host.Host) error {
	if len(listener.Addrs()) == 0 {
		return fmt.Errorf("listener %s has no addresses", listener.ID())
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	return dialer.Connect(ctx, peer.AddrInfo{ID: listener.ID(), Addrs: listener.Addrs()})
}

func requireConnect(t *testing.T, dialer, listener host.Host) {
	t.Helper()
	if err := connectHosts(dialer, listener); err != nil {
		t.Fatalf("connect %s to %s: %v", dialer.ID(), listener.ID(), err)
	}
}

func requirePinLevel(t *testing.T, guard *Guard, peerID peer.ID, level uint8) {
	t.Helper()
	pin, ok := guard.Pin(peerID)
	if !ok {
		t.Fatalf("no pin for %s", peerID)
	}
	if pin.Level != level {
		t.Fatalf("pin for %s is level %d; want %d", peerID, pin.Level, level)
	}
	if pin.Binding {
		t.Fatalf("pin for %s unexpectedly has binding evidence", peerID)
	}
}

func waitNotConnected(t *testing.T, h host.Host, peerID peer.ID) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for h.Network().Connectedness(peerID) != network.NotConnected {
		if time.Now().After(deadline) {
			t.Fatalf("%s is still connected to %s", h.ID(), peerID)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func requireConnState(t *testing.T, h host.Host, peerID peer.ID, security string) {
	t.Helper()
	conns := h.Network().ConnsToPeer(peerID)
	if len(conns) != 1 {
		t.Fatalf("%s has %d connections to %s; want 1", h.ID(), len(conns), peerID)
	}
	state := conns[0].ConnState()
	if string(state.Security) != security {
		t.Fatalf("connection security %q; want %q", state.Security, security)
	}
	if state.StreamMultiplexer != yamux.ID {
		t.Fatalf("connection muxer %q; want %q", state.StreamMultiplexer, yamux.ID)
	}
	if !state.UsedEarlyMuxerNegotiation {
		t.Fatalf("%q did not use early muxer negotiation", security)
	}
}

func firstRaisedSuite(events []picr.AuditEvent[peer.ID], peerID peer.ID) (picr.SuiteID, bool) {
	for _, event := range events {
		if event.Peer != peerID || event.Suite == nil {
			continue
		}
		if _, ok := event.Kind.(picr.Raised); ok {
			return *event.Suite, true
		}
	}
	return 0, false
}

func TestRealPlainNoiseConnectsButCannotPin(t *testing.T) {
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newGuardedHost(t, listenerKey, listenerGuard, noiseOnly)
	dialer := newGuardedHost(t, dialerKey, dialerGuard, noiseOnly)
	requireConnect(t, dialer, listener)

	requireConnState(t, dialer, listener.ID(), noise.ID)
	if _, ok := listenerGuard.Pin(dialer.ID()); ok {
		t.Fatal("plain Noise pinned the listener store")
	}
	if _, ok := dialerGuard.Pin(listener.ID()); ok {
		t.Fatal("plain Noise pinned the dialer store")
	}
	if got := dialerGuard.RequiredPQLevel(listener.ID()); got != 0 {
		t.Fatalf("plain Noise required level %d; want 0", got)
	}
}

func TestRealTLSHybridPinsDialer(t *testing.T) {
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newGuardedHost(t, listenerKey, listenerGuard, tlsOnly)
	dialer := newGuardedHost(t, dialerKey, dialerGuard, tlsOnly)
	requireConnect(t, dialer, listener)

	requireConnState(t, dialer, listener.ID(), libp2ptls.ID)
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
	t.Logf("negotiated TLS group observed by wrapper: 0x%04x", suite)
	if suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("negotiated TLS group 0x%04x; want X25519MLKEM768 0x11ec", suite)
	}
}

func TestRealTLSHybridPinMakesLaterPlainNoiseRefuse(t *testing.T) {
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerPolicy := picr.DefaultPinPolicy()
	dialerPolicy.OnWeakened = picr.ActionRefuse
	dialerGuard, err := NewGuard(dialerPolicy)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	listener := newGuardedHost(t, listenerKey, listenerGuard, tlsThenNoise)
	dialer := newGuardedHost(t, dialerKey, dialerGuard, tlsThenNoise)
	requireConnect(t, dialer, listener)
	requireConnState(t, dialer, listener.ID(), libp2ptls.ID)
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	_ = dialerGuard.DrainEvents()

	if err := dialer.Network().ClosePeer(listener.ID()); err != nil {
		t.Fatalf("close first connection: %v", err)
	}
	waitNotConnected(t, dialer, listener.ID())
	if err := listener.Close(); err != nil {
		t.Fatalf("close TLS listener: %v", err)
	}

	noiseListener := newGuardedHost(t, listenerKey, listenerGuard, noiseOnly)
	err = connectHosts(dialer, noiseListener)
	if err == nil {
		t.Fatal("plain Noise reconnect succeeded despite the learned TLS floor")
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("dial error does not unwrap to ErrRefused: %v", err)
	}
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Peer != noiseListener.ID() || refused.Protocol != plainNoiseProtocol {
		t.Fatalf("dial error has no RefusedError for the listener: %v", err)
	}
	want := "picr pin store refused session with " + noiseListener.ID().String() +
		" negotiated as /noise: level 0 is below the learned pin 3 [SuiteWeakened]"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("dial error %q does not contain %q", err, want)
	}

	events := dialerGuard.DrainEvents()
	weakened := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(events, noiseListener.ID(), weakened) {
		t.Fatalf("audit events lack refused SuiteWeakened finding: %#v", events)
	}
	requirePinLevel(t, dialerGuard, noiseListener.ID(), 3)
}

// The offer of BP-T lists only Noise suites. A verified exchange therefore
// says nothing about the earlier choice between TLS and Noise, and the
// learned TLS floor must hold for it exactly as for stock Noise.
func TestRealTLSHybridPinMakesLaterBoundNoiseRefuse(t *testing.T) {
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})
	boundNoise := func(guard *Guard) libp2p.Option {
		return libp2p.Security(noise.ID, BindNoiseConstructor(guard, offer))
	}
	newHost := func(key crypto.PrivKey, options ...libp2p.Option) host.Host {
		h, err := libp2p.New(append(baseHostOptions(key), options...)...)
		if err != nil {
			t.Fatalf("new host: %v", err)
		}
		t.Cleanup(func() {
			_ = h.Close()
		})
		return h
	}

	listener := newHost(listenerKey, libp2p.Security(libp2ptls.ID, TLSConstructor(listenerGuard)), boundNoise(listenerGuard))
	dialer := newHost(dialerKey, libp2p.Security(libp2ptls.ID, TLSConstructor(dialerGuard)), boundNoise(dialerGuard))
	requireConnect(t, dialer, listener)
	requireConnState(t, dialer, listener.ID(), libp2ptls.ID)
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
	_ = dialerGuard.DrainEvents()

	if err := dialer.Network().ClosePeer(listener.ID()); err != nil {
		t.Fatalf("close first connection: %v", err)
	}
	waitNotConnected(t, dialer, listener.ID())
	if err := listener.Close(); err != nil {
		t.Fatalf("close TLS listener: %v", err)
	}

	// The same identity without TLS: what a stripped list or a dial
	// steered to a Noise-only address reaches.
	noiseListener := newHost(listenerKey, boundNoise(listenerGuard))
	err = connectHosts(dialer, noiseListener)
	if err == nil {
		t.Fatal("verified BP-T Noise reconnect succeeded below the learned TLS floor")
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("dial error does not unwrap to ErrRefused: %v", err)
	}

	events := dialerGuard.DrainEvents()
	want := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(events, noiseListener.ID(), want) {
		t.Fatalf("audit events lack refused SuiteWeakened finding: %#v", events)
	}
	verified := false
	for _, event := range events {
		verified = verified || (event.Peer == noiseListener.ID() && event.BindingVerified)
	}
	if !verified {
		t.Fatalf("the refused session was not a verified BP-T session: %#v", events)
	}
	requirePinLevel(t, dialerGuard, noiseListener.ID(), 3)
	if pin, _ := dialerGuard.Pin(noiseListener.ID()); pin.Binding {
		t.Fatalf("a refused session latched the binding: %+v", pin)
	}
}

func TestConcurrentTLSConnectionsShareGuard(t *testing.T) {
	const peerCount = 12

	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	dialer := newGuardedHost(t, generateIdentity(t), dialerGuard, tlsOnly)

	listeners := make([]host.Host, 0, peerCount)
	for i := 0; i < peerCount; i++ {
		listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
		if err != nil {
			t.Fatalf("listener guard %d: %v", i, err)
		}
		listeners = append(listeners, newGuardedHost(t, generateIdentity(t), listenerGuard, tlsOnly))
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
		t.Fatalf("observed %d raised events; want %d", raised, peerCount)
	}
	for _, listener := range listeners {
		requirePinLevel(t, dialerGuard, listener.ID(), 3)
	}
	if dropped := dialerGuard.DroppedEvents(); dropped != 0 {
		t.Fatalf("dropped %d audit events with default capacity", dropped)
	}
}
