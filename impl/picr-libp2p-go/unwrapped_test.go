package picrlibp2p

import (
	"reflect"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/insecure"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// These hosts wrap TLS and forget another security protocol, so only the gater
// sees the connections that use the other one.

func newHalfWrappedHost(t *testing.T, guard *Guard, unwrapped libp2p.Option) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatal(err)
	}
	return newHostWith(t,
		libp2p.Security(libp2ptls.ID, TLSConstructor(guard)),
		unwrapped,
		libp2p.ConnectionGater(gater),
	)
}

func newHostWithKey(t *testing.T, key ic.PrivKey, security libp2p.Option) host.Host {
	t.Helper()
	h, err := libp2p.New(append(baseHostOptions(key), security)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// learnTLSPin lets guard learn level 3 for the peer with this key, over TLS.
func learnTLSPin(t *testing.T, guard *Guard, listener host.Host, key ic.PrivKey) (honest host.Host, pin picr.Pin) {
	t.Helper()
	honest = newHostWithKey(t, key, libp2p.Security(libp2ptls.ID, libp2ptls.New))
	requireConnect(t, honest, listener)
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1})
	requirePinLevel(t, guard, honest.ID(), 3)
	pin, _ = guard.Pin(honest.ID())
	_ = honest.Close()
	return honest, pin
}

func requirePin(t *testing.T, guard *Guard, peerID peer.ID, want picr.Pin) {
	t.Helper()
	if pin, ok := guard.Pin(peerID); !ok || !reflect.DeepEqual(pin, want) {
		t.Fatalf("pin %+v (%t); want %+v", pin, ok, want)
	}
}

// An attacker who removes TLS from the negotiation leads both peers to Noise.
// The gater knows by the name that Noise is classical.
func TestUnwrappedNoiseIsBelowATLSPin(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	listener := newHalfWrappedHost(t, guard, libp2p.Security(noise.ID, noise.New))
	key := generateIdentity(t)
	_, pin := learnTLSPin(t, guard, listener, key)

	stripped := newHostWithKey(t, key, libp2p.Security(noise.ID, noise.New))
	// The dialer can be done before the listener refuses.
	_ = connectHosts(stripped, listener)
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1, Refused: 1, SuiteWeakened: 1})
	requirePin(t, guard, stripped.ID(), pin)

	// A peer without a pin connects as over wrapped Noise.
	stranger := newHostWith(t, libp2p.Security(noise.ID, noise.New))
	requireConnect(t, stranger, listener)
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 2, Refused: 1, SuiteWeakened: 1})
	if pin, ok := guard.Pin(stranger.ID()); ok {
		t.Fatalf("a classical session made the pin %+v", pin)
	}
	// Only a BP-T handshake can miss an offer.
	if events := guard.DrainTransportEvents(); len(events) != 0 {
		t.Fatalf("sessions without BP-T left the events %+v", events)
	}
}

// copiedKey has the public key of another peer and cannot sign with it, like
// somebody who has seen that key.
type copiedKey struct {
	ic.PrivKey
	public ic.PubKey
}

func (k copiedKey) GetPublic() ic.PubKey { return k.public }

// Over plaintext anybody can claim to be a peer whose public key they know.
func TestPlaintextCannotPassForAPinnedPeer(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	listener := newHalfWrappedHost(t, guard, libp2p.Security(insecure.ID, insecure.NewWithIdentity))
	key := generateIdentity(t)
	victim, pin := learnTLSPin(t, guard, listener, key)

	attacker := newHostWith(t, libp2p.Security(insecure.ID, func(id protocol.ID) *insecure.Transport {
		return insecure.NewWithIdentity(id, victim.ID(), copiedKey{public: key.GetPublic()})
	}))
	_ = connectHosts(attacker, listener)
	requireGuardStatsEventually(t, guard, GuardStats{Accepted: 1, Refused: 1, SuiteUnknown: 1, SuiteWeakened: 1})
	for _, conn := range listener.Network().ConnsToPeer(victim.ID()) {
		if conn.ConnState().Security == insecure.ID {
			t.Errorf("the listener kept a plaintext connection as the pinned peer: %s", conn)
		}
	}
	requirePin(t, guard, victim.ID(), pin)
}

// go-libp2p names the security protocol of a relayed connection only to the
// peer that has accepted it. The line of the peer that has dialed says unknown.
func TestUnwrappedNoiseBehindARelayIsBelowATLSPin(t *testing.T) {
	stock := libp2p.Security(noise.ID, noise.New)
	forgotten := func(guard *Guard) libp2p.Option {
		return libp2p.ChainOptions(libp2p.Security(libp2ptls.ID, TLSConstructor(guard)), stock)
	}
	pin := picr.Pin{Level: 3, LastRefreshed: testTime - 1}
	for _, forgetful := range []string{"dialer", "listener"} {
		t.Run(forgetful, func(t *testing.T) {
			log := new(testLog)
			dialerGuard := newTestGuard(t, picr.DefaultPinPolicy(), WithLogger(log.logger()))
			listenerGuard := newTestGuard(t, picr.DefaultPinPolicy(), WithLogger(log.logger()))
			dialerSecurity, listenerSecurity := forgotten(dialerGuard), stock
			// The first session of each host is the one with the relay.
			guard, want := dialerGuard, GuardStats{Accepted: 1, Refused: 1, SuiteUnknown: 1, SuiteWeakened: 1}
			named := "unknown"
			if forgetful == "listener" {
				dialerSecurity, listenerSecurity = stock, forgotten(listenerGuard)
				guard, want = listenerGuard, GuardStats{Accepted: 1, Refused: 1, SuiteWeakened: 1}
				named = string(noise.ID)
			}
			dialer := newQUICRelayedHost(t, dialerGuard, dialerSecurity)
			listener := newQUICRelayedHost(t, listenerGuard, listenerSecurity)
			other := listener.ID()
			if forgetful == "listener" {
				other = dialer.ID()
			}
			if !guard.RestorePin(other, pin) {
				t.Fatal("restore failed")
			}

			_ = dialOverQUICRelay(t, dialer, listener, func() {})
			requireGuardStatsEventually(t, guard, want)
			requirePin(t, guard, other, pin)
			// The line comes after the counters.
			var lines []map[string]any
			for deadline := time.Now().Add(5 * time.Second); len(lines) == 0 && time.Now().Before(deadline); {
				time.Sleep(5 * time.Millisecond)
				lines = log.find(refusedSession)
			}
			if len(lines) != 1 || lines[0]["protocol"] != named {
				t.Errorf("refusal lines %v; want one with protocol %q", lines, named)
			}
		})
	}
}

// foreignKey is a public key type that is not from go-libp2p.
type foreignKey struct{ ic.PubKey }

type fakeForeignKeyConn struct{ fakeUpgradedConn }

func (c *fakeForeignKeyConn) RemotePublicKey() ic.PubKey { return foreignKey{} }

// What the name of a security protocol says decides whether a learned pin
// applies to a session that no guard has judged.
func TestSuiteOfAnUnwrappedProtocol(t *testing.T) {
	address := mustTestMultiaddr(t, "/ip4/127.0.0.1/tcp/4001")
	named := func(security protocol.ID, transport string) network.Conn {
		return &fakeUpgradedConn{remote: address, state: network.ConnectionState{Security: security, Transport: transport}}
	}
	wrap := func(constructor func(*Guard) SecurityConstructor, id protocol.ID) *Guard {
		guard := newTestGuard(t, picr.DefaultPinPolicy())
		if _, err := constructor(guard)(id, generateIdentity(t), nil); err != nil {
			t.Fatal(err)
		}
		return guard
	}
	wrapsNoise, wrapsTLS := wrap(NoiseConstructor, noise.ID), wrap(TLSConstructor, libp2ptls.ID)
	foreign := &fakeForeignKeyConn{fakeUpgradedConn{remote: address, state: network.ConnectionState{Security: "/private/1.0.0", Transport: "tcp"}}}

	for _, tc := range []struct {
		name  string
		guard *Guard
		conn  network.Conn
		want  SuiteReport
	}{
		{"Noise", wrapsTLS, named(noise.ID, "tcp"), SuiteRan(picr.GroupX25519)},
		{"hybrid Noise", wrapsTLS, named("/noise-mlkem768-hfs/0.1.0", "tcp"), SuiteRan(picr.GroupX25519MLKEM768)},
		{"TLS", wrapsNoise, named(libp2ptls.ID, "tcp"), SuiteUnobservable()},
		{"TLS that another guard wraps", wrapsTLS, named(libp2ptls.ID, "tcp"), SuiteUnobservable()},
		{"plaintext", wrapsTLS, named(insecure.ID, "tcp"), SuiteMissing()},
		{"unknown protocol", wrapsNoise, named("/private/1.0.0", "tcp"), SuiteMissing()},
		{"unknown protocol with a key of its own type", wrapsTLS, foreign, SuiteUnobservable()},
		{"relay, TLS wrapped", wrapsTLS, named("", "p2p-circuit"), SuiteMissing()},
		{"relay, TLS not wrapped", wrapsNoise, named("", "p2p-circuit"), SuiteUnobservable()},
		{"WebRTC", wrapsTLS, named("", "webrtc-direct"), SuiteUnobservable()},
		{"transport without a name", wrapsTLS, named("", ""), SuiteUnobservable()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.guard.unwrappedSuite(tc.conn); got != tc.want {
				t.Fatalf("suite %+v; want %+v", got, tc.want)
			}
		})
	}
}

type fakeClaimConn struct {
	fakeUpgradedConn
	claimed peer.ID
}

func (c *fakeClaimConn) RemotePeer() peer.ID { return c.claimed }

// A session of an unknown protocol is held against every pin of the peer that
// it claims, and changes nothing, not even an expired pin.
func TestUnguardedSessionIsHeldAgainstThePins(t *testing.T) {
	const (
		note   = " (no guard wraps its security protocol)"
		advice = "wrap every security protocol, and leave out those that do not prove who the peer is, such as plaintext"
	)
	plain, binding, unknown := picr.DefaultPinPolicy(), picr.DefaultPinPolicy(), picr.DefaultPinPolicy()
	plain.MaxAge = 10
	binding.OnBindingLost = picr.ActionRefuse
	unknown.OnUnknownSuite = picr.ActionRefuse
	floor := picr.DefaultPinPolicy()
	floor.GlobalMinPQLevel = 1
	pin := &picr.Pin{Level: 3, LastRefreshed: testTime - 1}
	for _, tc := range []struct {
		name   string
		policy picr.PinPolicy
		pin    *picr.Pin
		static uint8
		want   GuardStats
		reason string
		advice string
	}{
		{"no pin", plain, nil, 0, GuardStats{Accepted: 1, SuiteUnknown: 1}, "", ""},
		{"learned pin", plain, pin, 0, GuardStats{Refused: 1, SuiteUnknown: 1, SuiteWeakened: 1},
			"level 0 is below the learned pin 3" + note, advice},
		{"learned pin of level 1", plain, &picr.Pin{Level: 1, LastRefreshed: testTime - 1}, 0,
			GuardStats{Refused: 1, SuiteUnknown: 1, SuiteWeakened: 1}, "level 0 is below the learned pin 1" + note, advice},
		{"learned pin, report only", picr.ReportOnlyPolicy(), pin, 0, GuardStats{Accepted: 1, SuiteUnknown: 1, SuiteWeakened: 1},
			"level 0 is below the learned pin 3" + note, "the default policy would refuse this session"},
		{"static pin, report only", picr.ReportOnlyPolicy(), nil, 1, GuardStats{Refused: 1, SuiteUnknown: 1, BelowStaticPin: 1},
			"level 0 is below the static pin 1" + note, "a reset does not help against a static pin"},
		{"binding", binding, &picr.Pin{Binding: true, LastRefreshed: testTime - 1}, 0, GuardStats{Refused: 1, SuiteUnknown: 1, BindingLost: 1},
			"the session has no binding, but earlier sessions had one", advice},
		{"global floor", floor, nil, 0, GuardStats{Refused: 1, SuiteUnknown: 1, BelowGlobalFloor: 1},
			"level 0 is below the global floor 1" + note, "a reset does not help against the global floor"},
		{"unknown suite", unknown, nil, 0, GuardStats{Refused: 1, SuiteUnknown: 1},
			"the suite is unknown" + note, "a reset does not help: the policy refuses unknown suites"},
		{"expired pin", plain, &picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime - 10}, 0,
			GuardStats{Accepted: 1, SuiteUnknown: 1}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := new(testLog)
			guard := newTestGuard(t, tc.policy, WithLogger(log.logger()))
			conn := &fakeClaimConn{claimed: randomPeerID(t), fakeUpgradedConn: fakeUpgradedConn{
				remote: mustTestMultiaddr(t, "/ip4/127.0.0.1/tcp/4001"),
				state:  network.ConnectionState{Security: insecure.ID, Transport: "tcp"},
			}}
			if tc.pin != nil && !guard.RestorePin(conn.claimed, *tc.pin) {
				t.Fatal("restore failed")
			}
			if err := guard.SetStaticPin(conn.claimed, tc.static); err != nil {
				t.Fatal(err)
			}
			before := guard.ExportPins()

			outcome := guard.observeUpgraded(conn)
			if got := guard.Stats(); got != tc.want {
				t.Fatalf("stats %+v; want %+v", got, tc.want)
			}
			if refused := outcome.Verdict == picr.VerdictRefuse; refused != (tc.want.Refused == 1) {
				t.Fatalf("verdict %v", outcome.Verdict)
			}
			if after := guard.ExportPins(); !reflect.DeepEqual(after, before) {
				t.Fatalf("pins %+v; want %+v", after, before)
			}
			if got := guard.DrainEvents(); !reflect.DeepEqual(got, outcome.Events) {
				t.Fatalf("queued events %+v; want %+v", got, outcome.Events)
			}
			lines := log.find("")
			if tc.reason == "" {
				if len(lines) != 0 {
					t.Fatalf("got the lines %v, want none", lines)
				}
			} else {
				if len(lines) != 1 {
					t.Fatalf("got the lines %v, want one", lines)
				}
				message := "picr: refused session"
				if tc.want.Accepted == 1 {
					message = "picr: weaker session accepted"
				}
				requireLine(t, lines[0], message, conn.claimed, string(insecure.ID), tc.reason, tc.advice, 0)
			}
			if tc.static > 0 {
				if err := guard.SetStaticPin(conn.claimed, 0); err != nil {
					t.Fatal(err)
				}
				if guard.observeUpgraded(conn).Verdict != picr.VerdictAccept {
					t.Fatal("a static pin that was taken back still refuses")
				}
			}
		})
	}
}
