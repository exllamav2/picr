package picrlibp2p

import (
	"errors"
	"sync/atomic"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

// newQUICAndTCPHost returns a dialing host that speaks both QUIC and TCP.
// Its TCP security wrappers and its QUIC gater share one guard, so a pin
// learned over QUIC is the same pin the TCP handshakes consult.
func newQUICAndTCPHost(t *testing.T, key crypto.PrivKey, guard *Guard) host.Host {
	t.Helper()
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatalf("new gater: %v", err)
	}
	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1", "/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, TLSConstructor(guard)),
		libp2p.Security(noise.ID, NoiseConstructor(guard)),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	)
	if err != nil {
		t.Fatalf("new QUIC and TCP host: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Close()
	})
	return h
}

// learnQUICPinThenDialTCP learns a hybrid pin for the listener over real
// QUIC, closes that session and the QUIC listener, and then dials the same
// peer over TCP with the given listener security setup. The TCP listener uses
// a fresh guard so that only the dialer's decision is under test. It returns
// the dialer, the dialer guard, the listener peer ID, and the TCP dial error.
func learnQUICPinThenDialTCP(t *testing.T, policy picr.PinPolicy, setup securitySetup, options ...GuardOption) (host.Host, *Guard, peer.ID, error) {
	t.Helper()
	listenerKey := generateIdentity(t)
	dialerKey := generateIdentity(t)
	listenerID := peerIDFromKey(t, listenerKey)

	quicListenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("QUIC listener guard: %v", err)
	}
	dialerGuard, err := NewGuard(policy, options...)
	if err != nil {
		t.Fatalf("dialer guard: %v", err)
	}

	quicListener := newQUICHost(t, listenerKey, quicListenerGuard, nil)
	dialer := newQUICAndTCPHost(t, dialerKey, dialerGuard)
	requireConnect(t, dialer, quicListener)
	requireQUICConnState(t, dialer, listenerID)
	requirePinLevel(t, dialerGuard, listenerID, 3)
	suite, ok := firstRaisedSuite(dialerGuard.DrainEvents(), listenerID)
	if !ok {
		t.Fatal("no QUIC Raised event with a suite")
	}
	if suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("first QUIC group 0x%04x; want X25519MLKEM768 0x11ec", suite)
	}

	if err := dialer.Network().ClosePeer(listenerID); err != nil {
		t.Fatalf("close QUIC connection: %v", err)
	}
	waitNotConnected(t, dialer, listenerID)
	if err := quicListener.Close(); err != nil {
		t.Fatalf("close QUIC listener: %v", err)
	}
	// The QUIC address is still in the peerstore from the first dial. Clear
	// it so the TCP attempt cannot succeed over QUIC.
	dialer.Peerstore().ClearAddrs(listenerID)

	tcpListenerGuard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatalf("TCP listener guard: %v", err)
	}
	tcpListener := newGuardedHost(t, listenerKey, tcpListenerGuard, setup)
	err = connectHosts(dialer, tcpListener)
	return dialer, dialerGuard, listenerID, err
}

func isSuiteWeakened(event picr.FindingEvent, pinned, actual uint8, action picr.Action) bool {
	finding, ok := event.Finding.(picr.SuiteWeakened)
	return ok && finding.Pinned == pinned && finding.Actual == actual && event.Action == action
}

func TestQUICPinThenTCP(t *testing.T) {
	setGODEBUGValue(t, "tlsmlkem", "1")

	t.Run("NoiseOnlyRefused", func(t *testing.T) {
		_, guard, listenerID, err := learnQUICPinThenDialTCP(t, picr.DefaultPinPolicy(), noiseOnly)
		t.Logf("TCP+Noise dial result: %v", err)
		if err == nil {
			t.Fatal("TCP Noise connection succeeded despite the learned QUIC hybrid pin")
		}
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("dial error does not unwrap to ErrRefused: %v", err)
		}
		events := guard.DrainEvents()
		if !hasFinding(events, listenerID, func(event picr.FindingEvent) bool {
			return isSuiteWeakened(event, 3, 0, picr.ActionRefuse)
		}) {
			t.Fatalf("audit events lack refused SuiteWeakened finding: %#v", events)
		}
		suite, ok := firstSuite(events, listenerID)
		if !ok {
			t.Fatalf("refusal audit events carry no suite: %#v", events)
		}
		t.Logf("TCP Noise group observed by gater: 0x%04x", suite)
		if suite != picr.GroupX25519 {
			t.Fatalf("TCP Noise group 0x%04x; want classical X25519 0x001d", suite)
		}
		requirePinLevel(t, guard, listenerID, 3)
	})

	t.Run("TLSHybridAccepted", func(t *testing.T) {
		// A session at the pinned level raises no event, so the suite that
		// ran is read from a recording mapper instead of the audit log.
		var mappedSuite atomic.Uint32
		mapper := func(protocolID protocol.ID, conn sec.SecureConn) SuiteReport {
			report := DefaultSuiteMapper(protocolID, conn)
			if suite, measured := report.Measured(); measured {
				mappedSuite.Store(uint32(suite))
			}
			return report
		}
		dialer, guard, listenerID, err := learnQUICPinThenDialTCP(t, picr.DefaultPinPolicy(), tlsOnly, WithSuiteMapper(mapper))
		if err != nil {
			t.Fatalf("TCP TLS hybrid dial refused: %v", err)
		}
		requireConnState(t, dialer, listenerID, libp2ptls.ID)
		events := guard.DrainEvents()
		if hasFinding(events, listenerID, func(event picr.FindingEvent) bool {
			_, ok := event.Finding.(picr.SuiteWeakened)
			return ok
		}) {
			t.Fatalf("hybrid TLS session raised a SuiteWeakened finding: %#v", events)
		}
		suite := picr.SuiteID(mappedSuite.Load())
		t.Logf("TCP TLS group observed by wrapper: 0x%04x", suite)
		if suite != picr.GroupX25519MLKEM768 {
			t.Fatalf("TCP TLS group 0x%04x; want X25519MLKEM768 0x11ec", suite)
		}
		requirePinLevel(t, guard, listenerID, 3)
	})

	t.Run("ReportOnlyAcceptsAndLogs", func(t *testing.T) {
		log := new(testLog)
		policy := picr.DefaultPinPolicy()
		policy.OnWeakened = picr.ActionLog
		dialer, guard, listenerID, err := learnQUICPinThenDialTCP(t, policy, noiseOnly, WithLogger(log.logger()))
		if err != nil {
			t.Fatalf("report-only TCP Noise dial refused: %v", err)
		}
		requireConnState(t, dialer, listenerID, noise.ID)
		events := guard.DrainEvents()
		if !hasFinding(events, listenerID, func(event picr.FindingEvent) bool {
			return isSuiteWeakened(event, 3, 0, picr.ActionLog)
		}) {
			t.Fatalf("report-only policy did not log SuiteWeakened: %#v", events)
		}
		lines := log.find("")
		if len(lines) != 1 {
			t.Fatalf("got the lines %v, want one", lines)
		}
		requireLine(t, lines[0], "picr: weaker session accepted", listenerID, noise.ID,
			"level 0 is below the learned pin 3", "the default policy would refuse this session", 0)
		requirePinLevel(t, guard, listenerID, 3)
	})
}
