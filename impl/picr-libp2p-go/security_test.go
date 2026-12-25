package picrlibp2p

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/security/insecure"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	ma "github.com/multiformats/go-multiaddr"
)

const negotiationEcho protocol.ID = "/picr-test/echo/1.0.0"

// newHostWith starts a loopback TCP host with the given security options. It
// echoes one line on negotiationEcho.
func newHostWith(t *testing.T, options ...libp2p.Option) host.Host {
	t.Helper()
	h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), options...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	h.SetStreamHandler(negotiationEcho, func(stream network.Stream) {
		_, _ = io.Copy(stream, stream)
		_ = stream.Close()
	})
	return h
}

func newCheckedHost(t *testing.T, guard *Guard, options ...SecurityOption) host.Host {
	t.Helper()
	return newHostWith(t, Security(guard, options...))
}

// newStockHost has go-libp2p's own transports, with muxer negotiation inside
// the security handshake and no part of this package.
func newStockHost(t *testing.T, protocols ...protocol.ID) host.Host {
	t.Helper()
	var options []libp2p.Option
	for _, id := range protocols {
		switch id {
		case libp2ptls.ID:
			options = append(options, libp2p.Security(libp2ptls.ID, libp2ptls.New))
		case noise.ID:
			options = append(options, libp2p.Security(noise.ID, noise.New))
		}
	}
	return newHostWith(t, options...)
}

// requireEcho sends data over a new stream, which needs a working muxer.
func requireEcho(t *testing.T, dialer host.Host, listener peer.ID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(context.Background(), "test"), connectTimeout)
	defer cancel()
	stream, err := dialer.NewStream(ctx, listener, negotiationEcho)
	if err != nil {
		t.Fatal(err)
	}
	message := strings.Repeat("picr", 40_000)
	go func() {
		_, _ = io.WriteString(stream, message)
		_ = stream.CloseWrite()
	}()
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != message {
		t.Fatalf("the echo has %d bytes; want %d", len(got), len(message))
	}
}

func requireSecurity(t *testing.T, h host.Host, remote peer.ID, security protocol.ID, earlyMuxer bool) {
	t.Helper()
	conns := h.Network().ConnsToPeer(remote)
	if len(conns) != 1 {
		t.Fatalf("%d connections to %s; want 1", len(conns), remote)
	}
	state := conns[0].ConnState()
	if state.Security != security || state.StreamMultiplexer != yamux.ID || state.UsedEarlyMuxerNegotiation != earlyMuxer {
		t.Fatalf("connection state %+v; want %s with %s (early muxer %t)", state, security, yamux.ID, earlyMuxer)
	}
}

// requireNegotiationStats waits for the counters, because the listener ends
// its part of an exchange after the dialer.
func requireNegotiationStats(t *testing.T, guard *Guard, verified, absent, refused uint64) {
	t.Helper()
	want := [3]uint64{verified, absent, refused}
	var got [3]uint64
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		stats := guard.Stats()
		got = [3]uint64{stats.NegotiationVerified, stats.NegotiationAbsent, stats.NegotiationRefused}
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("verified, absent, refused = %v; want %v", got, want)
		}
	}
}

func requireNegotiationRefusal(t *testing.T, err error, want NegotiationError) {
	t.Helper()
	if !errors.Is(err, ErrNegotiation) {
		t.Fatalf("got %v; want a refusal by the negotiation check", err)
	}
	if errors.Is(err, ErrRefused) {
		t.Fatalf("%v also claims to be a pin store refusal", err)
	}
	var refused *NegotiationError
	if !errors.As(err, &refused) {
		t.Fatalf("no NegotiationError in %v", err)
	}
	if *refused != want {
		t.Fatalf("got %+v; want %+v", *refused, want)
	}
}

func requireNoPin(t *testing.T, guard *Guard, remote peer.ID) {
	t.Helper()
	if pin, ok := guard.Pin(remote); ok {
		t.Fatalf("unexpected pin %+v for %s", pin, remote)
	}
}

// stripProxy is the attacker of tools/mitm. It ends the plaintext negotiation
// on both sides, refuses TLS towards the dialer, proposes Noise to the
// listener, and then forwards the bytes between them. It returns the address
// that the dialer should use for target.
func stripProxy(t *testing.T, target host.Host) peer.AddrInfo {
	t.Helper()
	upstream, err := target.Addrs()[0].ValueForProtocol(ma.P_TCP)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go stripOneConnection(conn, "127.0.0.1:"+upstream)
		}
	}()
	address, err := ma.NewMultiaddr(fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", listener.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	return peer.AddrInfo{ID: target.ID(), Addrs: []ma.Multiaddr{address}}
}

func stripOneConnection(dialer net.Conn, upstream string) {
	defer dialer.Close()
	listener, err := net.Dial("tcp4", upstream)
	if err != nil {
		return
	}
	defer listener.Close()
	header := appendNegotiationFrame(nil, multistreamHeader)
	proposal := appendNegotiationFrame(nil, noise.ID+"\n")
	if _, err := dialer.Write(header); err != nil {
		return
	}
	for {
		raw, line, err := readNegotiationFrame(dialer)
		if err != nil {
			return
		}
		if line == multistreamHeader {
			continue
		}
		if line == noise.ID+"\n" {
			_, _ = dialer.Write(raw)
			break
		}
		if _, err := dialer.Write(appendNegotiationFrame(nil, multistreamNA)); err != nil {
			return
		}
	}
	if _, err := listener.Write(append(header, proposal...)); err != nil {
		return
	}
	for range 2 {
		if _, _, err := readNegotiationFrame(listener); err != nil {
			return
		}
	}
	// Each direction ends by itself. If the first one closed both connections,
	// the last message of the other direction could get lost.
	var both sync.WaitGroup
	forward := func(to, from net.Conn) {
		_, _ = io.Copy(to, from)
		_ = to.(*net.TCPConn).CloseWrite()
	}
	both.Go(func() { forward(dialer, listener) })
	both.Go(func() { forward(listener, dialer) })
	both.Wait()
}

// untilAnswered returns the error of connect. On Windows it repeats a connect
// that failed without a reason: go-libp2p closes a connection with a reset, and
// there a reset drops what the other side has received but not read yet. So a
// dialer can miss the answer of a listener that refuses at the same time.
func untilAnswered(connect func() error) error {
	for range 20 {
		err := connect()
		if runtime.GOOS != "windows" || err == nil || errors.Is(err, ErrNegotiation) || errors.Is(err, ErrRefused) {
			return err
		}
	}
	return connect()
}

func connectInfo(dialer host.Host, info peer.AddrInfo) error {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	return dialer.Connect(ctx, info)
}

func TestNegotiationCheckKeepsHonestConnections(t *testing.T) {
	for _, test := range []struct {
		name     string
		listener []SecurityProtocol
		ran      protocol.ID
		level    uint8
	}{
		{name: "both prefer TLS", ran: libp2ptls.ID, level: 3},
		{name: "listener has only Noise", ran: noise.ID},
	} {
		t.Run(test.name, func(t *testing.T) {
			dialerGuard, listenerGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
			var options []SecurityOption
			if test.ran == noise.ID {
				options = append(options, WithSecurityProtocols(SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(listenerGuard)}))
			}
			dialer := newCheckedHost(t, dialerGuard, RequireNegotiationCheck())
			listener := newCheckedHost(t, listenerGuard, append(options, RequireNegotiationCheck())...)
			requireConnect(t, dialer, listener)
			requireEcho(t, dialer, listener.ID())
			requireSecurity(t, dialer, listener.ID(), test.ran, false)
			requireNegotiationStats(t, dialerGuard, 1, 0, 0)
			requireNegotiationStats(t, listenerGuard, 1, 0, 0)
			// The check adds no binding evidence. Only the suite counts.
			for guard, remote := range map[*Guard]peer.ID{dialerGuard: listener.ID(), listenerGuard: dialer.ID()} {
				if test.level == 0 {
					requireNoPin(t, guard, remote)
				} else {
					requirePinLevel(t, guard, remote, test.level)
				}
				if events := guard.DrainTransportEvents(); len(events) != 0 {
					t.Fatalf("a verified check reported %+v", events)
				}
			}
		})
	}
}

// TestNegotiationCheckRefusesStripOnFirstContact is the case that the pin
// store cannot detect: the attacker is present on the first connection.
func TestNegotiationCheckRefusesStripOnFirstContact(t *testing.T) {
	t.Run("without the check", func(t *testing.T) {
		dialerGuard, listenerGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
		dialer := newGuardedHost(t, generateIdentity(t), dialerGuard, tlsThenNoise)
		listener := newGuardedHost(t, generateIdentity(t), listenerGuard, tlsThenNoise)
		if err := connectInfo(dialer, stripProxy(t, listener)); err != nil {
			t.Fatalf("the attack failed without the check: %v", err)
		}
		requireSecurity(t, dialer, listener.ID(), noise.ID, true)
		requireNoPin(t, dialerGuard, listener.ID())
	})
	t.Run("with the check", func(t *testing.T) {
		var dialerGuard, listenerGuard *Guard
		var dialer, listener host.Host
		err := untilAnswered(func() error {
			dialerGuard, listenerGuard = newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
			dialer, listener = newCheckedHost(t, dialerGuard), newCheckedHost(t, listenerGuard)
			return connectInfo(dialer, stripProxy(t, listener))
		})
		requireNegotiationRefusal(t, err, NegotiationError{
			Kind: NegotiationMismatch, Peer: listener.ID(), Ran: noise.ID, Expected: libp2ptls.ID,
		})
		if want := "both peers support /tls/1.0.0, but the connection was secured with /noise"; !strings.Contains(err.Error(), want) {
			t.Fatalf("%q does not say %q", err, want)
		}
		requireNegotiationStats(t, dialerGuard, 0, 0, 1)
		requireNegotiationStats(t, listenerGuard, 0, 0, 1)
		// Both sides know the reason, and neither store saw the session.
		for guard, remote := range map[*Guard]peer.ID{dialerGuard: listener.ID(), listenerGuard: dialer.ID()} {
			events := guard.DrainTransportEvents()
			want := NegotiationError{Kind: NegotiationMismatch, Peer: remote, Ran: noise.ID, Expected: libp2ptls.ID}
			if len(events) != 1 || events[0].Kind != TransportAuditNegotiationRefused || events[0].Peer != remote ||
				events[0].Protocol != noise.ID || events[0].Time != testTime || events[0].Negotiation == nil || *events[0].Negotiation != want {
				t.Fatalf("got events %+v; want one refusal %+v", events, want)
			}
			if returned := new(NegotiationError); errors.As(err, &returned) && events[0].Negotiation == returned {
				t.Fatal("the event shares the error that the dialer returned")
			}
			requireNoPin(t, guard, remote)
			if stats := guard.Stats(); stats.Accepted != 0 || stats.Refused != 0 {
				t.Fatalf("the pin store saw the session: %+v", stats)
			}
			if pins := guard.DrainEvents(); len(pins) != 0 {
				t.Fatalf("the pin store reported %+v", pins)
			}
		}
		if conns := len(dialer.Network().Conns()) + len(listener.Network().Conns()); conns != 0 {
			t.Fatalf("%d connections stayed open", conns)
		}
		// Without the attacker the same hosts connect.
		requireConnect(t, dialer, listener)
		requireSecurity(t, dialer, listener.ID(), libp2ptls.ID, false)
	})
}

func TestNegotiationCheckWithStockPeers(t *testing.T) {
	for _, protocols := range [][]protocol.ID{{libp2ptls.ID, noise.ID}, {noise.ID}, {libp2ptls.ID}} {
		ran := protocols[0]
		t.Run(fmt.Sprintf("%v", protocols), func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			checked, stock := newCheckedHost(t, guard), newStockHost(t, protocols...)
			requireConnect(t, checked, stock)
			requireEcho(t, checked, stock.ID())
			requireEcho(t, stock, checked.ID())
			requireSecurity(t, checked, stock.ID(), ran, false)
			requireNegotiationStats(t, guard, 0, 1, 0)
			if err := checked.Network().ClosePeer(stock.ID()); err != nil {
				t.Fatal(err)
			}
			waitNotConnected(t, stock, checked.ID())

			requireConnect(t, stock, checked)
			requireEcho(t, stock, checked.ID())
			requireEcho(t, checked, stock.ID())
			requireSecurity(t, stock, checked.ID(), ran, false)
			requireNegotiationStats(t, guard, 0, 2, 0)
			for _, event := range guard.DrainTransportEvents() {
				if event.Kind != TransportAuditNegotiationAbsent || event.Peer != stock.ID() || event.Protocol != ran || event.Negotiation != nil {
					t.Fatalf("got %+v; want NegotiationAbsent for %s", event, ran)
				}
			}
			if ran == libp2ptls.ID {
				requirePinLevel(t, guard, stock.ID(), 3)
			}
		})
	}
	t.Run("the attack still works on first contact", func(t *testing.T) {
		guard := newTestGuard(t, picr.DefaultPinPolicy())
		checked, stock := newCheckedHost(t, guard), newStockHost(t, libp2ptls.ID, noise.ID)
		if err := connectInfo(checked, stripProxy(t, stock)); err != nil {
			t.Fatal(err)
		}
		requireSecurity(t, checked, stock.ID(), noise.ID, false)
		requireNegotiationStats(t, guard, 0, 1, 0)
	})
}

func TestRequireNegotiationCheckRefusesStockPeers(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	checked := newCheckedHost(t, guard, RequireNegotiationCheck())
	stock := newStockHost(t, libp2ptls.ID, noise.ID)
	err := connectHosts(checked, stock)
	requireNegotiationRefusal(t, err, NegotiationError{Kind: NegotiationAbsent, Peer: stock.ID(), Ran: libp2ptls.ID})
	if err := connectHosts(stock, checked); err == nil {
		t.Fatal("a stock dialer reached a host that requires the check")
	}
	requireNegotiationStats(t, guard, 0, 0, 2)
	requireNoPin(t, guard, stock.ID())
	for _, event := range guard.DrainTransportEvents() {
		if event.Kind != TransportAuditNegotiationRefused || event.Negotiation == nil || event.Negotiation.Kind != NegotiationAbsent {
			t.Fatalf("got %+v; want a refusal because the check is absent", event)
		}
	}
}

// TestNegotiationCheckKeepsLearnedFloor covers a peer that truthfully drops
// TLS. Both lists agree on Noise, so the check passes, and the pin store still
// refuses the weaker session.
func TestNegotiationCheckKeepsLearnedFloor(t *testing.T) {
	dialerGuard, listenerGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
	dialer := newCheckedHost(t, dialerGuard)
	key := generateIdentity(t)
	listen := func(options ...SecurityOption) host.Host {
		h, err := libp2p.New(append(baseHostOptions(key), Security(listenerGuard, options...))...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	first := listen()
	requireConnect(t, dialer, first)
	requirePinLevel(t, dialerGuard, first.ID(), 3)
	_ = first.Close()
	waitNotConnected(t, dialer, first.ID())
	dialer.Peerstore().ClearAddrs(first.ID())

	second := listen(WithSecurityProtocols(SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(listenerGuard)}))
	err := untilAnswered(func() error {
		dialer.Network().(*swarm.Swarm).Backoff().Clear(second.ID())
		return connectHosts(dialer, second)
	})
	if !errors.Is(err, ErrRefused) || errors.Is(err, ErrNegotiation) {
		t.Fatalf("got %v; want a refusal by the pin store", err)
	}
	requireNegotiationStats(t, dialerGuard, 2, 0, 0)
	if got := dialerGuard.Stats().SuiteWeakened; got != 1 {
		t.Fatalf("SuiteWeakened counted %d times; want 1", got)
	}
}

func TestNegotiationCheckConcurrentConnections(t *testing.T) {
	const count = 12
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	center := newCheckedHost(t, guard)
	results := make(chan error, count)
	for i := range count {
		peerGuard := newTestGuard(t, picr.DefaultPinPolicy())
		other := newCheckedHost(t, peerGuard)
		go func() {
			if i%2 == 0 {
				results <- connectHosts(center, other)
			} else {
				results <- connectHosts(other, center)
			}
		}()
	}
	for range count {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	requireNegotiationStats(t, guard, count, 0, 0)
}

// TestNegotiationCheckWithBindNoise verifies offers inside the Noise handshake
// as well. The guard must see that also when the other peer does not run the
// check and the connection is wrapped.
func TestNegotiationCheckWithBindNoise(t *testing.T) {
	offer := newOffer(t, 0, picr.GroupX25519)
	for _, bothCheck := range []bool{true, false} {
		t.Run(fmt.Sprintf("both check %t", bothCheck), func(t *testing.T) {
			guard, otherGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
			checked := newCheckedHost(t, guard, WithSecurityProtocols(
				SecurityProtocol{ID: noise.ID, Constructor: BindNoiseConstructor(guard, offer)},
				SecurityProtocol{ID: libp2ptls.ID, Constructor: TLSConstructor(guard)},
			))
			otherNoise := BindNoiseConstructor(otherGuard, offer)
			option := libp2p.Security(noise.ID, otherNoise)
			if bothCheck {
				option = Security(otherGuard, WithSecurityProtocols(SecurityProtocol{ID: noise.ID, Constructor: otherNoise}))
			}
			other := newHostWith(t, option)
			requireConnect(t, checked, other)
			requireEcho(t, checked, other.ID())
			requireSecurity(t, checked, other.ID(), noise.ID, false)
			if bothCheck {
				requireNegotiationStats(t, guard, 1, 0, 0)
			} else {
				requireNegotiationStats(t, guard, 0, 1, 0)
			}
			for guard, remote := range map[*Guard]peer.ID{guard: other.ID(), otherGuard: checked.ID()} {
				if pin, ok := guard.Pin(remote); !ok || !pin.Binding {
					t.Fatalf("the offer in the Noise handshake was not verified: %+v, %t", pin, ok)
				}
			}
		})
	}
}

func TestNegotiationCheckOverWebSocket(t *testing.T) {
	guards := []*Guard{newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())}
	hosts := make([]host.Host, 2)
	for i, guard := range guards {
		h, err := libp2p.New(
			libp2p.Identity(generateIdentity(t)),
			libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0/ws"),
			libp2p.Transport(websocket.New),
			libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
			libp2p.DisableRelay(),
			Security(guard, RequireNegotiationCheck()),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		hosts[i] = h
	}
	requireConnect(t, hosts[0], hosts[1])
	requireNegotiationStats(t, guards[0], 1, 0, 0)
	requireNegotiationStats(t, guards[1], 1, 0, 0)
}

func TestNegotiationCheckOverRelay(t *testing.T) {
	newPeer := func(guard *Guard) host.Host {
		h, err := libp2p.New(
			libp2p.Identity(generateIdentity(t)),
			libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
			libp2p.EnableRelay(),
			Security(guard),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	relay, err := libp2p.New(
		libp2p.Identity(generateIdentity(t)),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.EnableRelayService(),
		libp2p.ForceReachabilityPublic(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	dialerGuard, listenerGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
	dialer, listener := newPeer(dialerGuard), newPeer(listenerGuard)
	info := peer.AddrInfo{ID: relay.ID(), Addrs: relay.Addrs()}
	for _, h := range []host.Host{dialer, listener} {
		if err := connectInfo(h, info); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if _, err := client.Reserve(ctx, listener, info); err != nil {
		t.Fatal(err)
	}
	circuit, err := ma.NewMultiaddr(fmt.Sprintf("/p2p/%s/p2p-circuit", relay.ID()))
	if err != nil {
		t.Fatal(err)
	}
	if err := connectInfo(dialer, peer.AddrInfo{ID: listener.ID(), Addrs: []ma.Multiaddr{circuit}}); err != nil {
		t.Fatal(err)
	}
	// The relay does not run the check. The peer behind it does.
	requireNegotiationStats(t, dialerGuard, 1, 1, 0)
	requireNegotiationStats(t, listenerGuard, 1, 1, 0)
	requirePinLevel(t, dialerGuard, listener.ID(), 3)
}

func TestSecurityRejectsConfigurations(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	tlsEntry := SecurityProtocol{ID: libp2ptls.ID, Constructor: TLSConstructor(guard)}
	noiseEntry := SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(guard)}
	long := SecurityProtocol{ID: protocol.ID("/" + strings.Repeat("x", 1000)), Constructor: noiseEntry.Constructor}
	otherProtocol := func(_ protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		return noiseEntry.Constructor(noise.ID, key, muxers)
	}
	noTransport := func(protocol.ID, crypto.PrivKey, []tptu.StreamMuxer) (sec.SecureTransport, error) {
		return (*Transport)(nil), nil
	}
	for _, test := range []struct {
		name    string
		options []libp2p.Option
		want    string
	}{
		{"no guard", []libp2p.Option{Security(nil)}, "guard must not be nil"},
		{"empty list", []libp2p.Option{Security(guard, WithSecurityProtocols())}, "the protocol list is empty"},
		{"listed twice", []libp2p.Option{Security(guard, WithSecurityProtocols(noiseEntry, noiseEntry))}, "listed twice"},
		{"no constructor", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: noise.ID}))}, "has no constructor"},
		{"plaintext", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: insecure.ID, Constructor: noiseEntry.Constructor}))}, "does not authenticate the peer"},
		{"id that cannot be sent", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: "/a,b", Constructor: noiseEntry.Constructor}))}, "a character that is not allowed"},
		{"list that is too long", []libp2p.Option{Security(guard, WithSecurityProtocols(long))}, "the limit is 1024"},
		{"wrong constructor", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: libp2ptls.ID, Constructor: noiseEntry.Constructor}))}, "cannot implement known protocol"},
		{"other protocol", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: libp2ptls.ID, Constructor: otherProtocol}))}, "returns a transport for /noise"},
		{"other guard", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(newTestGuard(t, picr.DefaultPinPolicy()))}))}, "wrapped by this guard"},
		{"no transport", []libp2p.Option{Security(guard, WithSecurityProtocols(SecurityProtocol{ID: noise.ID, Constructor: noTransport}))}, "wrapped by this guard"},
		{"a host without security", []libp2p.Option{libp2p.NoSecurity, Security(guard)}, "insecure libp2p configuration"},
		{"another protocol before", []libp2p.Option{libp2p.Security(noise.ID, noise.New), Security(guard, WithSecurityProtocols(tlsEntry))}, "must be the only security option"},
		{"another protocol after", []libp2p.Option{Security(guard, WithSecurityProtocols(tlsEntry)), libp2p.Security(noise.ID, noise.New)}, "must be the only security option"},
		{"installed twice", []libp2p.Option{Security(guard), Security(guard)}, "must be the only security option"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), test.options...)...)
			if err == nil {
				_ = h.Close()
				t.Fatal("the host started")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v; want an error with %q", err, test.want)
			}
		})
	}
	h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), Security(guard, nil, WithSecurityProtocols(noiseEntry, tlsEntry)))...)
	if err != nil {
		t.Fatalf("a nil option or another order was refused: %v", err)
	}
	_ = h.Close()
}

// newCheckedNoise returns the Noise transport of a host that lists TLS and then
// Noise. It is for tests that play the other peer by hand.
func newCheckedNoise(t *testing.T, guard *Guard) (*Transport, peer.ID) {
	t.Helper()
	entry := SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(guard)}
	check, err := newNegotiationCheck(securityConfig{protocols: []SecurityProtocol{
		{ID: libp2ptls.ID, Constructor: TLSConstructor(guard)}, entry,
	}})
	if err != nil {
		t.Fatal(err)
	}
	key := generateIdentity(t)
	transport, err := newCheckedTransport(entry, noise.ID, key, guard, check)
	if err != nil {
		t.Fatal(err)
	}
	return transport, peerIDFromKey(t, key)
}

// checkAgainst runs a checked Noise transport in one role. The other peer is a
// stock Noise transport. play gets its side of the secured channel. The check
// ends an exchange after timeout.
func checkAgainst(t *testing.T, ctx context.Context, guard *Guard, role negotiationRole, timeout time.Duration, play func(net.Conn)) (sec.SecureConn, error) {
	t.Helper()
	checked, checkedID := newCheckedNoise(t, guard)
	checked.negotiation.timeout = timeout
	key := generateIdentity(t)
	stock, err := noise.New(noise.ID, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
		<-done
	})
	go func() {
		defer close(done)
		secure, id := stock.SecureInbound, peer.ID("")
		if role == negotiationListener {
			secure, id = stock.SecureOutbound, checkedID
		}
		conn, err := secure(context.Background(), right, id)
		if err != nil {
			t.Errorf("the security handshake failed: %v", err)
			return
		}
		play(conn)
	}()
	if role == negotiationDialer {
		return checked.SecureOutbound(ctx, left, peerIDFromKey(t, key))
	}
	return checked.SecureInbound(ctx, left, "")
}

// TestNegotiationCheckEndsStalledPeers has a peer that completes the security
// handshake and then stops at some point of the exchange. It runs on a fake
// clock, so a slow machine does not reach the limit during the handshake.
func TestNegotiationCheckEndsStalledPeers(t *testing.T) {
	header := appendNegotiationFrame(nil, multistreamHeader)
	for _, role := range []negotiationRole{negotiationDialer, negotiationListener} {
		for name, sent := range map[string][]byte{
			"before the header":    nil,
			"inside the header":    header[:5],
			"after the header":     header,
			"inside the next line": append(slices.Clone(header), 0x31, '/'),
		} {
			// What ends the exchange.
			for _, want := range []error{context.DeadlineExceeded, context.Canceled, os.ErrDeadlineExceeded} {
				for _, reads := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s, %s, %v, reads %t", role, name, want, reads), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							const limit = time.Second
							ctx, cancel := context.WithCancel(context.Background())
							timeout := negotiationTimeout
							switch want {
							case context.DeadlineExceeded:
								ctx, cancel = context.WithTimeout(context.Background(), limit)
							case context.Canceled:
								time.AfterFunc(limit, cancel)
							default:
								timeout = limit
							}
							defer cancel()
							guard := newTestGuard(t, picr.DefaultPinPolicy())
							started := time.Now()
							conn, err := checkAgainst(t, ctx, guard, role, timeout, func(conn net.Conn) {
								if reads {
									go func() { _, _ = io.Copy(io.Discard, conn) }()
								}
								_, _ = conn.Write(sent)
							})
							if conn != nil || !errors.Is(err, want) {
								t.Fatalf("got %v, %v; want %v", conn, err, want)
							}
							if errors.Is(err, ErrNegotiation) {
								t.Fatalf("%v is a refusal; want a connection error", err)
							}
							if elapsed := time.Since(started); elapsed != limit {
								t.Fatalf("the exchange ended after %s, want %s", elapsed, limit)
							}
							if stats := guard.Stats(); stats != (GuardStats{}) {
								t.Fatalf("an unfinished exchange was counted: %+v", stats)
							}
						})
					})
				}
			}
		}
	}
}

// TestNegotiationCheckRefusesBrokenPeers sends invalid data through a real
// Noise channel. The guard must count it and keep the reason.
func TestNegotiationCheckRefusesBrokenPeers(t *testing.T) {
	for _, test := range loadNegotiationVectors(t).Exchanges {
		var result struct {
			Error negotiationVectorError `json:"error"`
		}
		if json.Unmarshal(test.Result, &result) != nil || result.Error.Kind == "Closed" {
			continue
		}
		t.Run(test.Name, func(t *testing.T) {
			if !slices.Equal(test.Protocols, []protocol.ID{libp2ptls.ID, noise.ID}) {
				t.Fatalf("the case needs the list of newCheckedNoise, got %v", test.Protocols)
			}
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
			defer cancel()
			conn, err := checkAgainst(t, ctx, guard, roleFromName(t, test.Role), negotiationTimeout, func(conn net.Conn) {
				go func() { _, _ = io.Copy(io.Discard, conn) }()
				_, _ = conn.Write(fromHex(t, test.Receive))
			})
			if conn != nil || !errors.Is(err, ErrNegotiation) {
				t.Fatalf("got %v, %v; want a refusal", conn, err)
			}
			if stats := guard.Stats(); stats != (GuardStats{NegotiationRefused: 1}) {
				t.Fatalf("got %+v; want one refused check", stats)
			}
		})
	}
}

// TestNegotiationCheckWithoutBuffers has a listener that sends its header before
// it reads, like go-multistream. Nothing between the peers buffers data, so a
// dialer that finishes writing before it reads would block both sides.
func TestNegotiationCheckWithoutBuffers(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	conn, err := checkAgainst(t, context.Background(), guard, negotiationDialer, 5*time.Second, func(conn net.Conn) {
		_, _ = conn.Write(appendNegotiationFrame(nil, multistreamHeader))
		for range 2 {
			if _, _, err := readNegotiationFrame(conn); err != nil {
				t.Errorf("the peer cannot read: %v", err)
				return
			}
		}
		_, _ = conn.Write(appendNegotiationFrame(nil, multistreamNA))
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	requireNegotiationStats(t, guard, 0, 1, 0)
}

// failingWriter fails in one of its writes and takes the others.
type failingWriter struct {
	works int
	err   error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.works--
	if w.works == -1 {
		return 0, w.err
	}
	return len(p), nil
}

// TestNegotiationReportsFailedWrite has a channel in which one write fails,
// although a complete and matching answer is there to read.
func TestNegotiationReportsFailedWrite(t *testing.T) {
	own := []protocol.ID{noise.ID}
	failure := errors.New("the channel is closed for writing")
	header := appendNegotiationFrame(nil, multistreamHeader)
	otherVersion := appendNegotiationFrame(nil, negotiationFamily+"9.0.0:/noise\n")
	for _, test := range []struct {
		name  string
		role  negotiationRole
		first []byte
		works int
	}{
		{"the message of the dialer", negotiationDialer, nil, 0},
		{"the header of the listener", negotiationListener, nil, 0},
		{"the answer of the listener", negotiationListener, nil, 1},
		{"na to another version", negotiationListener, otherVersion, 1},
	} {
		frame, err := encodeNegotiation(test.role, own)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := encodeNegotiation(test.role.peer(), own)
		if err != nil {
			t.Fatal(err)
		}
		channel := struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(slices.Concat(header, test.first, answer)), &failingWriter{test.works, failure}}
		if result, err := exchangeNegotiation(channel, test.role, own, frame, noise.ID); !errors.Is(err, failure) {
			t.Errorf("%s: got %+v, %v; want the error of the write", test.name, result, err)
		}
	}
}

// A peer that never ends the length of a frame must not keep the reader busy.
func TestNegotiationFrameLengthEndsAfterTwoBytes(t *testing.T) {
	received := bytes.NewReader(bytes.Repeat([]byte{0x80}, 100))
	if _, _, err := readNegotiationFrame(received); err == nil || received.Len() != 98 {
		t.Fatalf("got %v with %d bytes left; want an error with 98 left", err, received.Len())
	}
}

// recordingConn is a secured connection that remembers what the check did to it.
type recordingConn struct {
	scriptedSecureConn
	muxer    protocol.ID
	closed   bool
	deadline time.Time
}

func (c *recordingConn) ConnState() network.ConnectionState {
	return network.ConnectionState{StreamMultiplexer: c.muxer}
}

func (c *recordingConn) Close() error {
	c.closed = true
	return nil
}

func (c *recordingConn) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	return nil
}

// runNoiseCheck runs the check of a listener that has only Noise. The dialer
// sends its message and has the same list.
func runNoiseCheck(t *testing.T, conn *recordingConn) (bool, error) {
	t.Helper()
	check, err := newNegotiationCheck(securityConfig{protocols: []SecurityProtocol{{ID: noise.ID, Constructor: NoiseConstructor(newTestGuard(t, picr.DefaultPinPolicy()))}}})
	if err != nil {
		t.Fatal(err)
	}
	received := append(appendNegotiationFrame(nil, multistreamHeader), check.frames[negotiationDialer]...)
	conn.ReadWriter = newScriptedChannel(received, len(received), negotiationListener)
	_, verified, err := check.run(context.Background(), conn, negotiationListener, noise.ID)
	return verified, err
}

// TestNegotiationCheckClearsItsDeadline covers a finished exchange. A deadline
// that stays would end the connection later.
func TestNegotiationCheckClearsItsDeadline(t *testing.T) {
	conn := &recordingConn{deadline: time.Now()}
	if verified, err := runNoiseCheck(t, conn); err != nil || !verified {
		t.Fatalf("got %t, %v; want verified", verified, err)
	}
	if conn.closed || !conn.deadline.IsZero() {
		t.Fatalf("closed %t, deadline %v; want an open connection without a deadline", conn.closed, conn.deadline)
	}
}

// TestNegotiationCheckContinuesTheNegotiation covers spec section 6.3 after a
// verified exchange. The muxer negotiation continues the one that the exchange
// started: the header that the local side writes does not reach the peer, and
// the local side reads the peer's header first.
func TestNegotiationCheckContinuesTheNegotiation(t *testing.T) {
	check, err := newNegotiationCheck(securityConfig{protocols: []SecurityProtocol{{ID: noise.ID, Constructor: NoiseConstructor(newTestGuard(t, picr.DefaultPinPolicy()))}}})
	if err != nil {
		t.Fatal(err)
	}
	header := appendNegotiationFrame(nil, multistreamHeader)
	proposal := appendNegotiationFrame(nil, yamux.ID+"\n")
	received := slices.Concat(header, check.frames[negotiationDialer], proposal)
	channel := newScriptedChannel(received, len(received), negotiationListener)
	conn, verified, err := check.run(context.Background(), &recordingConn{scriptedSecureConn: scriptedSecureConn{ReadWriter: channel}}, negotiationListener, noise.ID)
	if err != nil || !verified {
		t.Fatalf("got %t, %v; want verified", verified, err)
	}
	exchanged := len(channel.written())
	// The local muxer negotiation of the listener accepts the proposal.
	if _, err := conn.Write(slices.Concat(header, proposal)); err != nil {
		t.Fatal(err)
	}
	if sent := channel.written()[exchanged:]; !bytes.Equal(sent, proposal) {
		t.Fatalf("the peer got %x; want only the answer %x", sent, proposal)
	}
	read := make([]byte, len(header)+len(proposal))
	if _, err := io.ReadFull(conn, read); err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(header, proposal); !bytes.Equal(read, want) {
		t.Fatalf("the local side read %x; want %x", read, want)
	}
}

// TestNegotiationCheckNeedsLateMuxer covers a transport that selects a muxer
// inside its handshake although the check asked for none.
func TestNegotiationCheckNeedsLateMuxer(t *testing.T) {
	conn := &recordingConn{muxer: yamux.ID}
	_, err := runNoiseCheck(t, conn)
	requireNegotiationRefusal(t, err, NegotiationError{
		Kind: NegotiationUnexpected, Ran: noise.ID, Detail: "the security handshake already selected the muxer " + yamux.ID,
	})
	if !conn.closed {
		t.Fatal("the connection stayed open")
	}
}

func TestReplayConnRefusesOtherFirstBytes(t *testing.T) {
	channel := newScriptedChannel(nil, 1, negotiationListener)
	conn := newReplayConn(&scriptedSecureConn{ReadWriter: channel}, nil)
	if n, err := conn.Write([]byte("\x13/multistream/2")); n != 0 || !errors.Is(err, errNegotiationReplay) {
		t.Fatalf("got %d, %v; want errNegotiationReplay", n, err)
	}
	if sent := channel.written(); len(sent) != 0 {
		t.Fatalf("the channel got %x", sent)
	}
}

func TestReplayConnReturnsEveryUnreadByte(t *testing.T) {
	conn := newReplayConn(&scriptedSecureConn{ReadWriter: bytes.NewBufferString("def")}, []byte("abc"))
	if got, err := io.ReadAll(iotest.OneByteReader(conn)); string(got) != "abcdef" || err != nil {
		t.Fatalf("got %q, %v; want abcdef", got, err)
	}
}

func TestReplayConnKeepsTLSState(t *testing.T) {
	inner := &fakeTLSConn{curve: tls.X25519MLKEM768}
	requireMeasuredReport(t, TLSGroupSuite(newReplayConn(inner, nil)), picr.GroupX25519MLKEM768)
	requireUnobservableReport(t, TLSGroupSuite(newReplayConn(newFakeSecureConn("peer"), nil)))
}

func TestNegotiationErrorText(t *testing.T) {
	for kind, want := range map[NegotiationErrorKind]string{
		NegotiationMismatch:         "Mismatch",
		NegotiationNoCommonProtocol: "NoCommonProtocol",
		NegotiationMalformed:        "Malformed",
		NegotiationUnexpected:       "Unexpected",
		NegotiationAbsent:           "Absent",
		0:                           "NegotiationErrorKind(0)",
	} {
		if got := kind.String(); got != want {
			t.Errorf("got %q; want %q", got, want)
		}
		text := (&NegotiationError{Kind: kind, Ran: noise.ID, Expected: libp2ptls.ID, Detail: "detail"}).Error()
		if !strings.HasPrefix(text, "picr negotiation check refused connection with ") || strings.HasSuffix(text, ": ") {
			t.Errorf("%s has the text %q", want, text)
		}
	}
}
