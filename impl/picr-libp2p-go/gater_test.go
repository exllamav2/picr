package picrlibp2p

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/control"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/quic-go/quic-go"
)

type testGater struct {
	peerDial func(peer.ID) bool
	addrDial func(peer.ID, ma.Multiaddr) bool
	accept   func(network.ConnMultiaddrs) bool
	secured  func(network.Direction, peer.ID, network.ConnMultiaddrs) bool
	upgraded func(network.Conn) (bool, control.DisconnectReason)
}

func (g *testGater) InterceptPeerDial(p peer.ID) bool {
	if g.peerDial != nil {
		return g.peerDial(p)
	}
	return true
}

func (g *testGater) InterceptAddrDial(p peer.ID, addr ma.Multiaddr) bool {
	if g.addrDial != nil {
		return g.addrDial(p, addr)
	}
	return true
}

func (g *testGater) InterceptAccept(conn network.ConnMultiaddrs) bool {
	if g.accept != nil {
		return g.accept(conn)
	}
	return true
}

func (g *testGater) InterceptSecured(direction network.Direction, p peer.ID, conn network.ConnMultiaddrs) bool {
	if g.secured != nil {
		return g.secured(direction, p, conn)
	}
	return true
}

func (g *testGater) InterceptUpgraded(conn network.Conn) (bool, control.DisconnectReason) {
	if g.upgraded != nil {
		return g.upgraded(conn)
	}
	return true, 0
}

func TestNewGaterRequiresGuard(t *testing.T) {
	if gater, err := NewGater(nil, nil); err == nil || gater != nil {
		t.Fatalf("NewGater with nil guard returned gater %v error %v", gater, err)
	}
}

func TestTLSOverTCPIsNotObservedByQUICGater(t *testing.T) {
	var tlsCalls atomic.Int32
	secureMapper := func(protocolID protocol.ID, conn sec.SecureConn) SuiteReport {
		if protocolID == libp2ptls.ID {
			tlsCalls.Add(1)
		}
		return DefaultSuiteMapper(protocolID, conn)
	}
	var quicCalls atomic.Int32
	quicMapper := func(conn network.Conn) SuiteReport {
		quicCalls.Add(1)
		return DefaultQUICSuiteMapper(conn)
	}
	dialerGuard, err := NewGuard(
		picr.DefaultPinPolicy(),
		WithSuiteMapper(secureMapper),
		WithQUICSuiteMapper(quicMapper),
	)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}

	var upgradedCalls atomic.Int32
	delegate := &testGater{
		upgraded: func(network.Conn) (bool, control.DisconnectReason) {
			upgradedCalls.Add(1)
			return true, 0
		},
	}
	gater, err := NewGater(dialerGuard, delegate)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}

	listener := newGuardedHost(t, generateIdentity(t), listenerGuard, tlsOnly)
	dialer := newGuardedHost(t, generateIdentity(t), dialerGuard, tlsOnly, libp2p.ConnectionGater(gater))
	requireConnect(t, dialer, listener)
	requireConnState(t, dialer, listener.ID(), libp2ptls.ID)

	if got := upgradedCalls.Load(); got != 1 {
		t.Fatalf("delegate saw %d upgraded TCP connections; want 1", got)
	}
	if got := tlsCalls.Load(); got != 1 {
		t.Fatalf("secure transport mapper ran %d times; want exactly once", got)
	}
	if got := quicCalls.Load(); got != 0 {
		t.Fatalf("QUIC mapper ran %d times for TCP plus TLS; want zero", got)
	}
	if stats := dialerGuard.Stats(); stats.Accepted != 1 || stats.Refused != 0 || stats.TransportUnobserved != 0 {
		t.Fatalf("stats %+v; want exactly one accepted observable TCP session", stats)
	}
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
}

func TestGaterComposesUserUpgradedDenial(t *testing.T) {
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	var upgradedCalls atomic.Int32
	delegate := &testGater{
		upgraded: func(network.Conn) (bool, control.DisconnectReason) {
			upgradedCalls.Add(1)
			return false, 0
		},
	}
	listener := newQUICHost(t, generateIdentity(t), listenerGuard, nil)
	dialer := newQUICHost(t, generateIdentity(t), dialerGuard, delegate)

	err = connectHosts(dialer, listener)
	if err == nil {
		t.Fatal("QUIC connection succeeded despite the delegate upgraded denial")
	}
	if got := upgradedCalls.Load(); got != 1 {
		t.Fatalf("delegate was called %d times; want 1", got)
	}

	// The authenticated QUIC handshake did complete before the application
	// delegate denied the upgraded connection. The gater deliberately treats
	// that as real suite evidence, matching the TCP security wrapper ordering.
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
}

func TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns(t *testing.T) {
	payload := []byte("picr-oqg3-application-bytes")
	entered := make(chan struct{})
	readResult := make(chan error, 1)
	var firstConnection atomic.Bool

	delegate := &testGater{
		upgraded: func(conn network.Conn) (bool, control.DisconnectReason) {
			if !firstConnection.CompareAndSwap(false, true) {
				return false, 0
			}
			close(entered)

			qconn, ok := quicConn(conn)
			if !ok {
				readResult <- errors.New("upgraded connection did not expose a quic-go connection")
				return false, 0
			}

			// The diagnostic deliberately uses the underlying quic-go connection.
			// A production gater must not consume streams this way. Here the
			// connection will be refused, and consuming them is how the test
			// determines what the remote side was able to deliver before the
			// decision. Identify may race the explicit stream below, so accept
			// streams until the exact test payload appears.
			acceptCtx, stopAccepting := context.WithCancel(context.Background())
			defer stopAccepting()
			accepted := make(chan *quic.Stream, 4)
			acceptErr := make(chan error, 1)
			type streamRead struct {
				data []byte
				err  error
			}
			reads := make(chan streamRead, 8)
			go func() {
				for {
					stream, err := qconn.AcceptStream(acceptCtx)
					if err != nil {
						acceptErr <- err
						return
					}
					select {
					case accepted <- stream:
					case <-acceptCtx.Done():
						return
					}
				}
			}()

			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			for {
				select {
				case stream := <-accepted:
					go func(stream *quic.Stream) {
						_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
						data := make([]byte, len(payload))
						_, err := io.ReadFull(stream, data)
						select {
						case reads <- streamRead{data: data, err: err}:
						case <-acceptCtx.Done():
						}
					}(stream)
				case read := <-reads:
					if read.err == nil && bytes.Equal(read.data, payload) {
						t.Logf("received exact application payload before gate return: %q", read.data)
						readResult <- nil
						return false, 0
					}
				case err := <-acceptErr:
					readResult <- fmt.Errorf("accept remote stream before gate return: %w", err)
					return false, 0
				case <-timer.C:
					readResult <- errors.New("timed out waiting for the explicit application payload")
					return false, 0
				}
			}
		},
	}

	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listener := newQUICHost(t, generateIdentity(t), listenerGuard, delegate)
	dialer := newQUICHost(t, generateIdentity(t), dialerGuard, nil)

	connectCtx, connectCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer connectCancel()
	connectResult := make(chan error, 1)
	go func() {
		connectResult <- dialer.Connect(connectCtx, peer.AddrInfo{ID: listener.ID(), Addrs: listener.Addrs()})
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("listener upgraded gate was not entered")
	}

	var dialerConn network.Conn
	deadline := time.Now().Add(3 * time.Second)
	for dialerConn == nil {
		conns := dialer.Network().ConnsToPeer(listener.ID())
		if len(conns) != 0 {
			dialerConn = conns[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dialer swarm did not register its side of the connection")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if conns := listener.Network().ConnsToPeer(dialer.ID()); len(conns) != 0 {
		t.Fatalf("listener swarm registered %d connections before the gate returned; want 0", len(conns))
	}

	// The dialer-side swarm has already registered its half of the connection.
	// Open a raw stream on that registered connection and write bytes that are
	// not part of QUIC, TLS, multistream-select, or another libp2p service.
	streamCtx, streamCancel := context.WithTimeout(context.Background(), time.Second)
	stream, err := dialerConn.NewStream(streamCtx)
	streamCancel()
	if err != nil {
		t.Fatalf("open explicit stream before listener gate return: %v", err)
	}
	_ = stream.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("write explicit application payload before listener gate return: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close explicit application stream before listener gate return: %v", err)
	}

	select {
	case err := <-readResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("gate did not finish reading the stream")
	}

	waitNotConnected(t, listener, dialer.ID())
	select {
	case err := <-connectResult:
		t.Logf("dialer Connect after listener refusal returned: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("dialer Connect did not finish after the refused connection closed")
	}
	t.Log("explicit application bytes were readable from the underlying quic-go connection before InterceptUpgraded returned false; the listener swarm had not registered the connection")
}

// fakeUpgradedConn stands in for an upgraded connection whose security
// transport left no PICR observation mark. Only the methods reached by
// Gater.InterceptUpgraded are implemented; any other method called on the nil
// embedded network.Conn panics, which keeps the fake honest.
type fakeUpgradedConn struct {
	network.Conn
	remote ma.Multiaddr
	state  network.ConnectionState
}

// As never yields a *quic.Conn, so the gater cannot find a quic-go connection.
func (c *fakeUpgradedConn) As(any) bool { return false }

func (c *fakeUpgradedConn) ConnState() network.ConnectionState { return c.state }

func (c *fakeUpgradedConn) RemoteMultiaddr() ma.Multiaddr { return c.remote }

func (c *fakeUpgradedConn) RemotePeer() peer.ID { return "fake-quic-peer" }

func (c *fakeUpgradedConn) RemotePublicKey() ic.PubKey { return nil }

func mustTestMultiaddr(t *testing.T, s string) ma.Multiaddr {
	t.Helper()
	addr, err := ma.NewMultiaddr(s)
	if err != nil {
		t.Fatalf("parse multiaddr %q: %v", s, err)
	}
	return addr
}

// An unmarked non-QUIC connection is unobservable evidence even when the
// application delegate makes the final admission decision. This covers a host
// that installed only the gater or a security transport without the wrapper.
func TestGaterDelegatesNonQUICUpgradedConn(t *testing.T) {
	guard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	var delegateCalls atomic.Int32
	delegate := &testGater{
		upgraded: func(network.Conn) (bool, control.DisconnectReason) {
			delegateCalls.Add(1)
			return false, 0
		},
	}
	gater, err := NewGater(guard, delegate)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}

	conn := &fakeUpgradedConn{remote: mustTestMultiaddr(t, "/ip4/127.0.0.1/tcp/4001")}
	allow, _ := gater.InterceptUpgraded(conn)
	if allow {
		t.Fatal("gater allowed a non-QUIC upgraded connection the delegate refused")
	}
	if got := delegateCalls.Load(); got != 1 {
		t.Fatalf("delegate saw %d non-QUIC upgraded connections; want 1", got)
	}
	events := guard.DrainEvents()
	unobserved := false
	for _, event := range events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			unobserved = true
		}
	}
	if !unobserved {
		t.Fatalf("unmarked non-QUIC connection produced %#v; want TransportUnobserved", events)
	}
	if stats := guard.Stats(); stats.Accepted != 1 || stats.TransportUnobserved != 1 {
		t.Fatalf("stats %+v; want one accepted unobserved session", stats)
	}
}

// A QUIC-family connection whose As does not yield *quic.Conn is still a
// bypassing transport. The gater must observe it as unobservable evidence
// rather than skipping the guard because the capability probe failed.
func TestGaterQUICFamilyConnWithoutQUICConnIsNotAllowedUnobserved(t *testing.T) {
	addresses := map[string]string{
		"quic draft":   "/ip4/127.0.0.1/udp/4001/quic",
		"quic v1":      "/ip4/127.0.0.1/udp/4001/quic-v1",
		"webtransport": "/ip4/127.0.0.1/udp/4001/quic-v1/webtransport",
	}
	for name, address := range addresses {
		t.Run(name, func(t *testing.T) {
			policy := picr.DefaultPinPolicy()
			policy.GlobalMinPQLevel = 1
			guard, err := NewGuard(policy)
			if err != nil {
				t.Fatalf("guard: %v", err)
			}
			gater, err := NewGater(guard, nil)
			if err != nil {
				t.Fatalf("new gater: %v", err)
			}

			conn := &fakeUpgradedConn{remote: mustTestMultiaddr(t, address)}
			allow, _ := gater.InterceptUpgraded(conn)
			if allow {
				t.Fatal("QUIC-family connection without quic-go evidence was allowed by a nonzero floor")
			}
			events := guard.DrainEvents()
			wantFloor := func(event picr.FindingEvent) bool {
				finding, ok := event.Finding.(picr.BelowGlobalFloor)
				return ok && finding.Floor == 1 && finding.Actual == 0 && event.Action == picr.ActionRefuse
			}
			if !hasFinding(events, "fake-quic-peer", wantFloor) {
				t.Fatalf("events lack refused BelowGlobalFloor: %#v", events)
			}
			wantUnknown := func(event picr.FindingEvent) bool {
				_, ok := event.Finding.(picr.SuiteUnknown)
				return ok
			}
			if !hasFinding(events, "fake-quic-peer", wantUnknown) {
				t.Fatalf("events lack SuiteUnknown: %#v", events)
			}
			unobserved := false
			for _, event := range events {
				if _, ok := event.Kind.(picr.TransportUnobserved); ok {
					unobserved = true
				}
			}
			if !unobserved {
				t.Fatalf("events lack TransportUnobserved: %#v", events)
			}
			stats := guard.Stats()
			if stats.Refused != 1 || stats.Accepted != 0 || stats.TransportUnobserved != 1 {
				t.Fatalf("stats %+v; want one refused unobserved session", stats)
			}
		})
	}
}

// looseConn has no remote address, and says yes to As without a look at what it
// has. go-libp2p has no such transport, but a host can bring its own.
type looseConn struct {
	fakeUpgradedConn
	quic *quic.Conn
}

func (c *looseConn) As(target any) bool {
	found, ok := target.(**quic.Conn)
	if ok {
		*found = c.quic
	}
	return ok
}

// A session that counts as QUIC by mistake is not judged by the name of its
// security protocol, and then a weaker one could pass.
func TestOnlyAQUICConnMakesASessionWithoutAnAddressQUIC(t *testing.T) {
	for _, conn := range []*looseConn{{}, {quic: new(quic.Conn)}} {
		if got, want := directQUICFamilyConn(conn), conn.quic != nil; got != want {
			t.Errorf("counts as QUIC: %t, want %t", got, want)
		}
	}
}

func newGaterOnlyTCPHost(t *testing.T, guard *Guard) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.ConnectionGater(gater),
	)...)
	if err != nil {
		t.Fatalf("new gater-only TCP host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func TestGaterOnlyPlainTCPIsUnobservable(t *testing.T) {
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listener := newGaterOnlyTCPHost(t, listenerGuard)
	dialer := newGaterOnlyTCPHost(t, dialerGuard)
	requireConnect(t, dialer, listener)

	want := GuardStats{Accepted: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
	requireGuardStatsEventually(t, listenerGuard, want)
	if _, ok := dialerGuard.Pin(listener.ID()); ok {
		t.Fatal("gater-only TCP session learned a pin")
	}
}

func TestGaterOnlyPlainTCPStaticPinRefuses(t *testing.T) {
	listenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}
	listener := newGaterOnlyTCPHost(t, listenerGuard)
	dialer := newGaterOnlyTCPHost(t, dialerGuard)
	if err := dialerGuard.SetStaticPin(listener.ID(), 1); err != nil {
		t.Fatal(err)
	}

	err = connectHosts(dialer, listener)
	if err == nil {
		t.Fatal("gater-only TCP connection succeeded despite the static pin")
	}
	want := GuardStats{Refused: 1, BelowStaticPin: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	requireGuardStatsEventually(t, dialerGuard, want)
}
