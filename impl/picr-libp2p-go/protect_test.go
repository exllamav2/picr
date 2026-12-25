package picrlibp2p

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/insecure"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

var (
	stockTLS   = libp2p.Security(libp2ptls.ID, libp2ptls.New)
	stockNoise = libp2p.Security(noise.ID, noise.New)
)

// protectHosts lets the helpers of this package put a guard on a host with
// Protect, and not by hand. useProtect sets it for one test.
var protectHosts bool

func useProtect(t *testing.T) {
	protectHosts = true
	t.Cleanup(func() { protectHosts = false })
}

func guardedTLS(guard *Guard) libp2p.Option {
	if protectHosts {
		return stockTLS
	}
	return libp2p.Security(libp2ptls.ID, TLSConstructor(guard))
}

func guardedNoise(guard *Guard) libp2p.Option {
	if protectHosts {
		return stockNoise
	}
	return libp2p.Security(noise.ID, NoiseConstructor(guard))
}

// guardedGater is the last option about security that a host gets.
func guardedGater(t *testing.T, guard *Guard, delegate connmgr.ConnectionGater) libp2p.Option {
	t.Helper()
	if protectHosts {
		return libp2p.ChainOptions(libp2p.ConnectionGater(delegate), Protect(guard))
	}
	gater, err := NewGater(guard, delegate)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	return libp2p.ConnectionGater(gater)
}

// Every test that attacks or uses a host which was wrapped by hand has to pass
// with Protect as well.
func TestProtectDoesWhatTheLongFormDoes(t *testing.T) {
	useProtect(t)
	for _, test := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"TLS makes a pin", TestRealTLSHybridPinsDialer},
		{"Noise makes no pin", TestRealPlainNoiseConnectsButCannotPin},
		{"QUIC makes a pin", TestRealQUICHybridPinsDialer},
		{"WebTransport makes a pin", TestRealWebTransportHybridPinsDialer},
		{"WebRTC is unobservable", TestWebRTCDirectIsUnobservableAndAcceptedAtFloorZero},
		{"Noise after TLS", TestRealTLSHybridPinMakesLaterPlainNoiseRefuse},
		{"Noise after TLS and a restart", TestPinFileRefusesADowngradeAfterARestart},
		{"TCP after QUIC", TestQUICPinThenTCP},
		{"classical QUIC after QUIC", TestRealQUICHybridPinMakesLaterClassicalQUICRefuse},
		{"WebRTC below a static pin", TestWebRTCDirectStaticPinRefuses},
		{"the log of QUIC and WebRTC", TestRefusedNativeConnectionsAreLogged},
		{"the gater of the host allows", TestTLSOverTCPIsNotObservedByQUICGater},
		{"the gater of the host refuses", TestGaterComposesUserUpgradedDenial},
		{"bytes before the refusal", TestQUICStreamBytesCanArriveBeforeUpgradedGateReturns},
		{"a relay over QUIC", TestRelayOverQUICIsObservedOnce},
		{"many TLS connections", TestConcurrentTLSConnectionsShareGuard},
		{"many QUIC connections", TestConcurrentQUICConnectionsShareGuard},
	} {
		t.Run(test.name, test.run)
	}
}

// newDefaultHost leaves transports, security and everything else to go-libp2p.
func newDefaultHost(t *testing.T, options ...libp2p.Option) host.Host {
	t.Helper()
	h, err := libp2p.New(options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// Each transport of a host that sets nothing about security is judged, once.
func TestProtectOnAHostWithTheDefaults(t *testing.T) {
	judged := GuardStats{Accepted: 1}
	unobserved := GuardStats{Accepted: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	for _, test := range []struct {
		transport string
		listen    string
		want      GuardStats
	}{
		{"tcp", "/ip4/127.0.0.1/tcp/0", judged},
		{"websocket", "/ip4/127.0.0.1/tcp/0/ws", judged},
		{"quic-v1", "/ip4/127.0.0.1/udp/0/quic-v1", judged},
		{"webtransport", "/ip4/127.0.0.1/udp/0/quic-v1/webtransport", judged},
		{"webrtc-direct", "/ip4/127.0.0.1/udp/0/webrtc-direct", unobserved},
	} {
		t.Run(test.transport, func(t *testing.T) {
			dialerGuard, listenerGuard := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
			listener := newDefaultHost(t, libp2p.ListenAddrStrings(test.listen), Protect(listenerGuard))
			// The limit of go-libp2p for a local address is 5 seconds. On a busy
			// machine WebRTC can need more.
			patient := libp2p.SwarmOpts(swarm.WithDialTimeoutLocal(connectTimeout))
			dialer := newDefaultHost(t, libp2p.NoListenAddrs, patient, Protect(dialerGuard))
			if test.transport == "webtransport" {
				waitForCertHashAddr(t, listener)
			}
			requireConnect(t, dialer, listener)
			if got := dialer.Network().ConnsToPeer(listener.ID())[0].ConnState().Transport; got != test.transport {
				t.Fatalf("the connection uses %s", got)
			}
			requireGuardStatsEventually(t, dialerGuard, test.want)
			requireGuardStatsEventually(t, listenerGuard, test.want)
			if test.want == judged {
				requirePinLevel(t, dialerGuard, listener.ID(), 3)
				requirePinLevel(t, listenerGuard, dialer.ID(), 3)
			}

			strict := newTestGuard(t, picr.DefaultPinPolicy())
			if err := strict.SetStaticPin(listener.ID(), 5); err != nil {
				t.Fatal(err)
			}
			if err := connectHosts(newDefaultHost(t, libp2p.NoListenAddrs, patient, Protect(strict)), listener); err == nil {
				t.Fatal("a session below the static pin was accepted")
			}
			want := test.want
			want.Accepted, want.Refused, want.BelowStaticPin = 0, 1, 1
			requireGuardStatsEventually(t, strict, want)
		})
	}
}

// AutoNAT dials with hosts of its own, for which go-libp2p uses the same
// security protocols and the same gater with another key.
func TestProtectOnAHostWithAutoNAT(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	node := newDefaultHost(t, libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.EnableNATService(), libp2p.EnableAutoNATv2(), Protect(guard))
	remote := newHostWith(t, libp2p.DefaultSecurity)
	requireConnect(t, remote, node)
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
	requirePinLevel(t, guard, remote.ID(), 3)
}

func TestProtectAddsNothingToAHostWithOnlyNoise(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	node := newHostWith(t, stockNoise, Protect(guard))
	if err := connectHosts(node, newStockHost(t, libp2ptls.ID)); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("a peer with only TLS: %v; want no common protocol", err)
	}
	requireGuardStatsEventually(t, guard, GuardStats{})

	remote := newStockHost(t, noise.ID)
	requireConnect(t, node, remote)
	requireSecurity(t, node, remote.ID(), noise.ID, true)
	requireEcho(t, node, remote.ID())
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
	requireNoPin(t, guard, remote.ID())

	pinned := newStockHost(t, noise.ID)
	if !guard.RestorePin(pinned.ID(), picr.Pin{Level: 3, LastRefreshed: testTime - 1}) {
		t.Fatal("restore failed")
	}
	if err := connectHosts(node, pinned); !errors.Is(err, ErrRefused) {
		t.Fatalf("Noise below the pin: %v; want ErrRefused", err)
	}
}

// FallbackDefaults sets everything that is not set yet. It sets TLS and Noise
// before Protect, and nothing about security after it.
func TestProtectWithTheFallbackDefaults(t *testing.T) {
	listener := newStockHost(t, libp2ptls.ID, noise.ID)
	for _, test := range []struct {
		name          string
		before, after libp2p.Option
	}{
		{"before it", libp2p.FallbackDefaults, nil},
		{"after it", nil, libp2p.FallbackDefaults},
	} {
		t.Run(test.name, func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			node, err := libp2p.NewWithoutDefaults(libp2p.NoListenAddrs, test.before, Protect(guard), test.after)
			if err != nil {
				t.Fatal(err)
			}
			defer node.Close()
			requireConnect(t, node, listener)
			requireSecurity(t, node, listener.ID(), libp2ptls.ID, true)
			requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
			requirePinLevel(t, guard, listener.ID(), 3)
		})
	}
}

func TestProtectKeepsTheOrderOfTheProtocols(t *testing.T) {
	for _, test := range []struct {
		name     string
		security libp2p.Option
		want     protocol.ID
	}{
		{"no option", libp2p.ChainOptions(), libp2ptls.ID},
		{"TLS first", libp2p.ChainOptions(stockTLS, stockNoise), libp2ptls.ID},
		{"Noise first", libp2p.ChainOptions(stockNoise, stockTLS), noise.ID},
	} {
		t.Run(test.name, func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			node, remote := newHostWith(t, test.security, Protect(guard)), newStockHost(t, libp2ptls.ID, noise.ID)
			requireConnect(t, node, remote)
			requireSecurity(t, node, remote.ID(), test.want, true)
			requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
		})
	}
}

// Protect wraps what the constructor of the host returns. It does not replace
// it with a transport of its own, and it does not wrap a transport twice.
func TestProtectKeepsTheConstructorsOfTheHost(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	own := func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		calls.Add(1)
		return libp2ptls.New(id, key, muxers)
	}
	byHand := func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (*Transport, error) {
		inner, err := own(id, key, muxers)
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
	withTLS := func(constructor any) []libp2p.Option {
		return []libp2p.Option{libp2p.Security(libp2ptls.ID, constructor), Protect(guard)}
	}
	for _, test := range []struct {
		name    string
		options []libp2p.Option
		calls   int32
		checked uint64
	}{
		{"of go-libp2p", withTLS(libp2ptls.New), 0, 0},
		{"with the type of go-libp2p", withTLS(func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (*libp2ptls.Transport, error) {
			calls.Add(1)
			return libp2ptls.New(id, key, muxers)
		}), 1, 0},
		{"with an interface", withTLS(own), 1, 0},
		{"with the type of this package", withTLS(SecurityConstructor(own)), 1, 0},
		{"wrapped by hand", withTLS(byHand), 1, 0},
		{"of this package", withTLS(TLSConstructor(guard)), 0, 0},
		{"the long form", append([]libp2p.Option{libp2p.ConnectionGater(gater)}, withTLS(TLSConstructor(guard))...), 0, 0},
		{"with the negotiation check", []libp2p.Option{Security(guard), Protect(guard)}, 0, 1},
		{"Protect twice", []libp2p.Option{Protect(guard), Protect(guard)}, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls.Store(0)
			before := guard.Stats()
			node := newHostWith(t, test.options...)
			// The other peer has the check, so that a host with it can run it.
			remote := newCheckedHost(t, newTestGuard(t, picr.DefaultPinPolicy()))
			requireConnect(t, node, remote)
			requireSecurity(t, node, remote.ID(), libp2ptls.ID, false)
			requireEcho(t, node, remote.ID())
			if got := calls.Load(); got != test.calls {
				t.Errorf("the constructor of the host ran %d times; want %d", got, test.calls)
			}
			want := before
			want.Accepted++
			want.NegotiationVerified += test.checked
			requireGuardStatsEventually(t, guard, want)
			requirePinLevel(t, guard, remote.ID(), 3)
		})
	}
}

// One option can protect more than one host, and hosts with guards of their own
// can share one list of protocols.
func TestProtectForTwoHosts(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	protect := Protect(guard)
	one, two := newHostWith(t, protect), newHostWith(t, stockNoise, protect)
	remote := newStockHost(t, libp2ptls.ID, noise.ID)
	requireConnect(t, one, remote)
	requireSecurity(t, one, remote.ID(), libp2ptls.ID, true)
	requirePinLevel(t, guard, remote.ID(), 3)
	if err := connectHosts(two, remote); !errors.Is(err, ErrRefused) {
		t.Fatalf("the second host over Noise: %v; want ErrRefused", err)
	}

	var list libp2p.Config
	if err := libp2p.DefaultSecurity(&list); err != nil {
		t.Fatal(err)
	}
	shared := func(cfg *libp2p.Config) error {
		cfg.SecurityTransports = list.SecurityTransports
		return nil
	}
	for range 2 {
		guard := newTestGuard(t, picr.DefaultPinPolicy())
		requireConnect(t, newHostWith(t, shared, Protect(guard)), remote)
		requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
	}
}

// The attacker of tools/mitm removes TLS from the negotiation, after an honest
// connection has made a pin.
func TestProtectRefusesAConnectionWithoutItsTLS(t *testing.T) {
	refused := GuardStats{Accepted: 1, Refused: 1, SuiteWeakened: 1}
	t.Run("dialer", func(t *testing.T) {
		guard := newTestGuard(t, picr.DefaultPinPolicy())
		remote := newStockHost(t, libp2ptls.ID, noise.ID)
		requireConnect(t, newHostWith(t, Protect(guard)), remote)
		requirePinLevel(t, guard, remote.ID(), 3)

		// A new host knows only the address of the attacker.
		again := newHostWith(t, Protect(guard))
		if err := connectInfo(again, stripProxy(t, remote)); !errors.Is(err, ErrRefused) {
			t.Fatalf("got %v; want ErrRefused", err)
		}
		requireGuardStatsEventually(t, guard, refused)
	})
	t.Run("listener", func(t *testing.T) {
		guard := newTestGuard(t, picr.DefaultPinPolicy())
		node, key := newHostWith(t, Protect(guard)), generateIdentity(t)
		_, pin := learnTLSPin(t, guard, node, key)

		again := newHostWithKey(t, key, libp2p.DefaultSecurity)
		_ = connectInfo(again, stripProxy(t, node))
		requireGuardStatsEventually(t, guard, refused)
		requirePin(t, guard, again.ID(), pin)
		waitNotConnected(t, node, again.ID())
	})
}

// go-libp2p names the security protocol of a relayed connection only to the
// peer that has accepted it. With Protect both sides know it.
func TestProtectBehindARelay(t *testing.T) {
	useProtect(t)
	noiseBelowPin := GuardStats{Accepted: 1, Refused: 1, SuiteWeakened: 1}
	for _, protected := range []string{"dialer", "listener"} {
		t.Run(protected, func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			node := newQUICRelayedHost(t, guard, libp2p.DefaultSecurity)
			other := newQUICRelayedHost(t, newTestGuard(t, picr.DefaultPinPolicy()), stockNoise)
			if !guard.RestorePin(other.ID(), picr.Pin{Level: 3, LastRefreshed: testTime - 1}) {
				t.Fatal("restore failed")
			}
			if protected == "dialer" {
				if err := dialOverQUICRelay(t, node, other, func() {}); !errors.Is(err, ErrRefused) {
					t.Fatalf("got %v; want ErrRefused", err)
				}
			} else {
				_ = dialOverQUICRelay(t, other, node, func() {})
			}
			// The first session is the one with the relay.
			requireGuardStatsEventually(t, guard, noiseBelowPin)
			waitNotConnected(t, node, other.ID())
		})
	}
}

// The guard judges first. Then the gater of the host has the last word.
func TestProtectAsksTheGaterOfTheHost(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	var asked atomic.Int32
	allow := true
	node := newHostWith(t, libp2p.ConnectionGater(&testGater{upgraded: func(network.Conn) (bool, control.DisconnectReason) {
		asked.Add(1)
		return allow, 0
	}}), Protect(guard))
	connect := func(remote host.Host, wantAsked int32) error {
		t.Helper()
		asked.Store(0)
		err := connectHosts(node, remote)
		if got := asked.Load(); got != wantAsked {
			t.Fatalf("the gater of the host was asked %d times; want %d", got, wantAsked)
		}
		return err
	}
	if err := connect(newStockHost(t, libp2ptls.ID), 1); err != nil {
		t.Fatal(err)
	}
	pinned := newStockHost(t, noise.ID)
	if !guard.RestorePin(pinned.ID(), picr.Pin{Level: 3, LastRefreshed: testTime - 1}) {
		t.Fatal("restore failed")
	}
	if err := connect(pinned, 0); !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v; want ErrRefused", err)
	}
	allow = false
	if err := connect(newStockHost(t, libp2ptls.ID), 1); !errors.Is(err, swarm.ErrGaterDisallowedConnection) {
		t.Fatalf("got %v; want the refusal of the gater", err)
	}
}

// privateTransport is a type that Protect does not know.
type privateTransport struct{ *noise.Transport }

// A host that Protect cannot protect as a whole does not start.
func TestProtectRefusesToStart(t *testing.T) {
	guard, other := newTestGuard(t, picr.DefaultPinPolicy()), newTestGuard(t, picr.DefaultPinPolicy())
	gaterOf := func(guard *Guard) *Gater {
		gater, err := NewGater(guard, nil)
		if err != nil {
			t.Fatal(err)
		}
		return gater
	}
	const (
		private  = "/private/1.0.0"
		unusual  = `cannot wrap the security protocol "` + private + `": its constructor is a `
		lastOne  = "Protect must be the last option"
		noAccess = "does not authenticate the peer"
	)
	set := func(change func(*libp2p.Config)) libp2p.Option {
		return func(cfg *libp2p.Config) error {
			change(cfg)
			return nil
		}
	}
	constructor := func(constructor any) []libp2p.Option {
		return []libp2p.Option{libp2p.Security(private, constructor)}
	}
	plaintext := func(id protocol.ID, key crypto.PrivKey, _ []tptu.StreamMuxer) (sec.SecureTransport, error) {
		self, err := peer.IDFromPrivateKey(key)
		return insecure.NewWithIdentity(id, self, key), err
	}
	session := func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		transport, err := noise.New(id, key, muxers)
		if err != nil {
			return nil, err
		}
		return transport.WithSessionOptions()
	}
	broken := errors.New("no transport today")
	for _, test := range []struct {
		name string
		// before and after are the options around Protect.
		before, after []libp2p.Option
		want          string
		// stock says that go-libp2p starts the host without Protect.
		stock bool
	}{
		{"no security", []libp2p.Option{libp2p.NoSecurity}, nil, "insecure libp2p configuration", true},
		{"plaintext", []libp2p.Option{stockTLS, libp2p.Security(insecure.ID, insecure.NewWithIdentity)}, nil, noAccess, true},
		{"plaintext under another name", constructor(plaintext), nil, noAccess, true},

		{"constructor without muxers", constructor(func(id protocol.ID, key crypto.PrivKey) (*noise.Transport, error) {
			return noise.New(id, key, nil)
		}), nil, unusual + "func(protocol.ID, crypto.PrivKey) (*noise.Transport, error)", true},
		{"constructor without an error", constructor(func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) *noise.Transport {
			transport, _ := noise.New(id, key, muxers)
			return transport
		}), nil, unusual + "func(protocol.ID, crypto.PrivKey, []upgrader.StreamMuxer) *noise.Transport", true},
		{"constructor of an unknown type", constructor(func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (*privateTransport, error) {
			transport, err := noise.New(id, key, muxers)
			return &privateTransport{transport}, err
		}), nil, unusual + "func(protocol.ID, crypto.PrivKey, []upgrader.StreamMuxer) (*picrlibp2p.privateTransport, error)", true},
		{"no constructor", constructor(nil), nil, unusual + "<nil>", false},
		{"constructor that fails", constructor(func(protocol.ID, crypto.PrivKey, []tptu.StreamMuxer) (*noise.Transport, error) {
			return nil, broken
		}), nil, broken.Error(), false},
		{"constructor without a transport", constructor(func(protocol.ID, crypto.PrivKey, []tptu.StreamMuxer) (*noise.Transport, error) {
			return nil, nil
		}), nil, "must not be nil", false},

		{"Noise as TLS", []libp2p.Option{libp2p.Security(libp2ptls.ID, noise.New)}, nil, "cannot implement known protocol", true},
		{"Noise as hybrid Noise", []libp2p.Option{libp2p.Security(string(testMLKEMNoiseID), noise.New)}, nil, "cannot implement known protocol", true},
		{"a Noise session as hybrid Noise", []libp2p.Option{libp2p.Security(string(testMLKEMNoiseID), session)}, nil, "cannot implement known protocol", true},
		{"TLS as Noise", []libp2p.Option{libp2p.Security(noise.ID, libp2ptls.New)}, nil, "cannot implement known protocol", true},

		{"wrapped for another guard", []libp2p.Option{libp2p.Security(libp2ptls.ID, TLSConstructor(other))}, nil, "different guard", true},
		{"gater of another guard", []libp2p.Option{libp2p.ConnectionGater(gaterOf(other))}, nil, "does not belong to this guard", true},
		{"gater that is nil", []libp2p.Option{libp2p.ConnectionGater((*Gater)(nil))}, nil, "does not belong to this guard", true},
		{"Protect for another guard", []libp2p.Option{Protect(other)}, nil, "does not belong to this guard", true},

		{"a protocol after it", nil, constructor(noise.New), lastOne, true},
		{"the same protocol after it", nil, []libp2p.Option{stockNoise}, "already provided", true},
		{"other protocols after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) {
			cfg.SecurityTransports = nil
			_ = libp2p.DefaultSecurity(cfg)
		})}, lastOne, true},
		{"one protocol replaced after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) {
			cfg.SecurityTransports[1].Constructor = noise.New
		})}, lastOne, false},
		{"no protocol after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) { cfg.SecurityTransports = nil })}, lastOne, true},
		{"security off after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) { cfg.Insecure = true })}, lastOne, true},
		{"a gater after it", nil, []libp2p.Option{libp2p.ConnectionGater(&testGater{})}, "multiple connection gaters", true},
		{"another gater after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) { cfg.ConnectionGater = &testGater{} })}, lastOne, true},
		{"its own gater after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) { cfg.ConnectionGater = gaterOf(guard) })}, lastOne, true},
		{"no gater after it", nil, []libp2p.Option{set(func(cfg *libp2p.Config) { cfg.ConnectionGater = nil })}, lastOne, true},
		{"the negotiation check after it", nil, []libp2p.Option{Security(guard)}, "Security must be the only security option", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := func(options ...libp2p.Option) error {
				h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), options...)...)
				if err == nil {
					_ = h.Close()
				}
				return err
			}
			if test.stock {
				if err := start(slices.Concat(test.before, test.after)...); err != nil {
					t.Fatalf("go-libp2p does not start this host either: %v", err)
				}
			}
			err := start(slices.Concat(test.before, []libp2p.Option{Protect(guard)}, test.after)...)
			if err == nil {
				t.Fatal("the host started")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v; want an error with %q", err, test.want)
			}
		})
	}
	if _, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), Protect(nil))...); err == nil || !strings.Contains(err.Error(), "guard must not be nil") {
		t.Fatalf("Protect without a guard: %v", err)
	}
	if stats := guard.Stats(); stats != (GuardStats{}) {
		t.Fatalf("a host that did not start left %+v", stats)
	}
}

// The check runs before go-libp2p builds anything. A swarm of a host that does
// not start would stay behind.
func TestProtectChecksBeforeTheHostIsBuilt(t *testing.T) {
	var built atomic.Int32
	security := libp2p.Security(noise.ID, func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (*noise.Transport, error) {
		built.Add(1)
		return noise.New(id, key, muxers)
	})
	start := func(after libp2p.Option) error {
		h, err := libp2p.New(append(baseHostOptions(generateIdentity(t)), security, Protect(newTestGuard(t, picr.DefaultPinPolicy())), after)...)
		if err == nil {
			_ = h.Close()
		}
		return err
	}
	if err := start(func(cfg *libp2p.Config) error {
		cfg.ConnectionGater = nil
		return nil
	}); err == nil || built.Load() != 0 {
		t.Fatalf("got %v after %d transports; want an error before the first", err, built.Load())
	}
	if err := start(nil); err != nil || built.Load() != 1 {
		t.Fatalf("got %v after %d transports; want one and no error", err, built.Load())
	}
}
