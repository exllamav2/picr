package picrlibp2p

import (
	"crypto/tls"
	"net"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
)

type fakeSecureConn struct {
	net.Conn
	localPeer  peer.ID
	remotePeer peer.ID
}

func (c *fakeSecureConn) LocalPeer() peer.ID {
	return c.localPeer
}

func (c *fakeSecureConn) RemotePeer() peer.ID {
	return c.remotePeer
}

func (c *fakeSecureConn) RemotePublicKey() ic.PubKey {
	return nil
}

func (c *fakeSecureConn) ConnState() network.ConnectionState {
	return network.ConnectionState{}
}

type fakeTLSConn struct {
	fakeSecureConn
	curve tls.CurveID
}

func (c *fakeTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{CurveID: c.curve}
}

// fakeNetConn is a network.Conn that is not a quic-go connection: As reports
// no target, so quicConn treats it as non-QUIC.
var fakeQUICAddr = ma.StringCast("/ip4/127.0.0.1/udp/4001/quic-v1")

type fakeNetConn struct {
	network.Conn
	remote     peer.ID
	remoteAddr ma.Multiaddr
}

func (c *fakeNetConn) ConnState() network.ConnectionState {
	return network.ConnectionState{Transport: "quic-v1"}
}

func (c *fakeNetConn) RemotePeer() peer.ID {
	return c.remote
}

func (c *fakeNetConn) RemoteMultiaddr() ma.Multiaddr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return fakeQUICAddr
}

func (c *fakeNetConn) As(target any) bool {
	return false
}

// A real *quic.Conn is a concrete quic-go struct with no test constructor,
// so the QUIC CurveID path is tested through tlsStateSuite, which
// QUICGroupSuite applies to quic.ConnectionState.TLS, and through a guard
// whose QUIC mapper reports the suite.

func newFakeSecureConn(remote peer.ID) *fakeSecureConn {
	return &fakeSecureConn{remotePeer: remote}
}

func newFakeTLSConn(remote peer.ID, curve tls.CurveID) *fakeTLSConn {
	return &fakeTLSConn{
		fakeSecureConn: fakeSecureConn{remotePeer: remote},
		curve:          curve,
	}
}

func requireMeasuredReport(t *testing.T, report SuiteReport, want picr.SuiteID) {
	t.Helper()
	got, measured := report.Measured()
	if !measured || got != want {
		t.Fatalf("report = %#v; want measured suite 0x%04x", report, want)
	}
}

func requireMissingReport(t *testing.T, report SuiteReport) {
	t.Helper()
	if suite, measured := report.Measured(); measured || report.Unobservable() {
		t.Fatalf("report = %#v (suite 0x%04x); want missing", report, suite)
	}
}

func requireUnobservableReport(t *testing.T, report SuiteReport) {
	t.Helper()
	if !report.Unobservable() {
		t.Fatalf("report = %#v; want unobservable", report)
	}
}

func TestDefaultSuiteMapper(t *testing.T) {
	remote := randomPeerID(t)
	plain := newFakeSecureConn(remote)

	requireMeasuredReport(t, DefaultSuiteMapper("/noise", plain), picr.GroupX25519)
	requireMeasuredReport(t, DefaultSuiteMapper("/noise-mlkem768-hfs/0.1.0", plain), picr.GroupX25519MLKEM768)
	for _, protocolID := range []string{
		"/noise-mlkem768-hfs/0.2.0",
		"/noise-mlkem768-hfs/0.3.0",
	} {
		requireMissingReport(t, DefaultSuiteMapper(protocol.ID(protocolID), plain))
	}

	tlsConn := newFakeTLSConn(remote, tls.X25519MLKEM768)
	requireMeasuredReport(t, DefaultSuiteMapper(libp2ptls.ID, tlsConn), picr.GroupX25519MLKEM768)
	requireUnobservableReport(t, DefaultSuiteMapper(libp2ptls.ID, plain))
	// CurveID 0 is a report that no key exchange group ran. It is measured
	// suite 0, which is unknown and level 0, not a transport that cannot report.
	zeroCurve := newFakeTLSConn(remote, 0)
	requireMeasuredReport(t, DefaultSuiteMapper(libp2ptls.ID, zeroCurve), 0)
	requireMissingReport(t, DefaultSuiteMapper("/future-security/1.0", plain))
}

func TestTLSGroupSuiteReadsPromotedConnectionState(t *testing.T) {
	remote := randomPeerID(t)
	conn := newFakeTLSConn(remote, tls.SecP384r1MLKEM1024)
	requireMeasuredReport(t, TLSGroupSuite(conn), picr.GroupSECP384R1MLKEM1024)
	requireUnobservableReport(t, TLSGroupSuite(newFakeSecureConn(remote)))
}

func TestQUICGroupSuiteUnobservableOnlyWithoutQUIC(t *testing.T) {
	requireUnobservableReport(t, QUICGroupSuite(nil))
	requireUnobservableReport(t, QUICGroupSuite(&fakeNetConn{remote: randomPeerID(t)}))

	// CurveID 0 is a reported state with no key exchange group. It is suite 0,
	// matching TLSGroupSuite, not unobservable.
	requireMeasuredReport(t, tlsStateSuite(tls.ConnectionState{CurveID: 0}), 0)
	requireMeasuredReport(t, tlsStateSuite(tls.ConnectionState{CurveID: tls.X25519MLKEM768}), 0x11ec)
}

func TestUnreportedQUICGroupPreservesBoundPin(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.OnBindingLost = picr.ActionRefuse
	guard := newTestGuard(t, policy, WithQUICSuiteMapper(
		func(network.Conn) SuiteReport { return SuiteUnobservable() },
	))
	id := randomPeerID(t)
	pin := picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime - 1}
	if !guard.RestorePin(id, pin) {
		t.Fatal("restore failed")
	}

	// No group was observable. A reported group of zero would instead
	// trigger both weakening and binding loss against this live pin.
	outcome := guard.observeUpgraded(&fakeNetConn{remote: id})
	if outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("unobservable QUIC session refused: %#v", outcome.Events)
	}
	want := GuardStats{Accepted: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
	if got, ok := guard.Pin(id); !ok || got != pin {
		t.Fatalf("unobservable QUIC session changed pin to %+v", got)
	}
}

func TestReportedZeroQUICGroupAfterPinIsRefused(t *testing.T) {
	var reported picr.SuiteID
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithQUICSuiteMapper(
		func(network.Conn) SuiteReport {
			return SuiteRan(reported)
		},
	))
	peerID := randomPeerID(t)
	conn := &fakeNetConn{remote: peerID}

	reported = picr.GroupX25519MLKEM768
	pinned := guard.observeUpgraded(conn)
	if pinned.Verdict != picr.VerdictAccept {
		t.Fatalf("pinning verdict %s; want Accept", pinned.Verdict)
	}

	// The QUIC connection reports CurveID 0: no key exchange group ran. It is
	// suite 0, level 0 against the live level 3 pin, so it is refused.
	reported = 0
	outcome := guard.observeUpgraded(conn)
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("reported zero QUIC group verdict %s; want Refuse: %#v", outcome.Verdict, outcome.Events)
	}
	weakened := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding == picr.SuiteWeakened{Pinned: 3, Actual: 0}
	}
	if !hasFinding(outcome.Events, peerID, weakened) {
		t.Fatalf("outcome lacks SuiteWeakened{3,0}: %#v", outcome.Events)
	}
	for _, event := range outcome.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			t.Fatalf("reported zero QUIC group produced TransportUnobserved: %#v", outcome.Events)
		}
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d after refused zero QUIC group; want 3", got)
	}
}

func TestUnreportedTLSGroupAfterPinNotRefused(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	pinned := guard.observe(newFakeTLSConn(peerID, tls.CurveID(picr.GroupX25519MLKEM768)), libp2ptls.ID)
	if pinned.Verdict != picr.VerdictAccept {
		t.Fatalf("pinning verdict %s; want Accept", pinned.Verdict)
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d after 0x11ec; want 3", got)
	}

	// The connection exposes no TLS state, so the runtime cannot report which
	// group ran. The session is unobservable and must not be refused.
	outcome := guard.observe(newFakeSecureConn(peerID), libp2ptls.ID)
	if outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("unreported group verdict %s; want Accept: %#v", outcome.Verdict, outcome.Events)
	}
	weakened := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteWeakened)
		return ok
	}
	if hasFinding(outcome.Events, peerID, weakened) {
		t.Fatalf("unreported group produced SuiteWeakened: %#v", outcome.Events)
	}
	unobserved := false
	for _, event := range outcome.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			unobserved = true
		}
	}
	if !unobserved {
		t.Fatalf("outcome lacks TransportUnobserved: %#v", outcome.Events)
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d after unobservable session; want 3", got)
	}
}

func TestReportedWeakerTLSGroupAfterPinIsRefused(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	pinned := guard.observe(newFakeTLSConn(peerID, tls.CurveID(picr.GroupX25519MLKEM768)), libp2ptls.ID)
	if pinned.Verdict != picr.VerdictAccept {
		t.Fatalf("pinning verdict %s; want Accept", pinned.Verdict)
	}

	// X25519 is reported and is weaker than the live level 3 pin.
	outcome := guard.observe(newFakeTLSConn(peerID, tls.CurveID(picr.GroupX25519)), libp2ptls.ID)
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("reported weaker group verdict %s; want Refuse: %#v", outcome.Verdict, outcome.Events)
	}
	weakened := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteWeakened)
		return ok
	}
	if !hasFinding(outcome.Events, peerID, weakened) {
		t.Fatalf("outcome lacks SuiteWeakened: %#v", outcome.Events)
	}
}

func TestReportedZeroTLSGroupAfterPinIsRefused(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	pinned := guard.observe(newFakeTLSConn(peerID, tls.CurveID(picr.GroupX25519MLKEM768)), libp2ptls.ID)
	if pinned.Verdict != picr.VerdictAccept {
		t.Fatalf("pinning verdict %s; want Accept", pinned.Verdict)
	}

	// CurveID 0 is reported: no key exchange group ran. It is suite 0, which
	// is level 0 and weaker than the live level 3 pin, so it is refused. The
	// session is observed, not unobservable.
	outcome := guard.observe(newFakeTLSConn(peerID, 0), libp2ptls.ID)
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("reported zero group verdict %s; want Refuse: %#v", outcome.Verdict, outcome.Events)
	}
	weakened := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding == picr.SuiteWeakened{Pinned: 3, Actual: 0}
	}
	if !hasFinding(outcome.Events, peerID, weakened) {
		t.Fatalf("outcome lacks SuiteWeakened{3,0}: %#v", outcome.Events)
	}
	for _, event := range outcome.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			t.Fatalf("reported zero group produced TransportUnobserved: %#v", outcome.Events)
		}
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d after refused zero group; want 3", got)
	}
}

func TestReportedUnknownTLSGroupAfterPinIsRefused(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	pinned := guard.observe(newFakeTLSConn(peerID, tls.CurveID(picr.GroupX25519MLKEM768)), libp2ptls.ID)
	if pinned.Verdict != picr.VerdictAccept {
		t.Fatalf("pinning verdict %s; want Accept", pinned.Verdict)
	}

	// 0x9999 is reported but not in the registry: an unknown suite at level 0,
	// which is weaker than the live level 3 pin, so it is refused.
	outcome := guard.observe(newFakeTLSConn(peerID, tls.CurveID(0x9999)), libp2ptls.ID)
	unknown := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteUnknown)
		return ok
	}
	if !hasFinding(outcome.Events, peerID, unknown) {
		t.Fatalf("outcome lacks SuiteUnknown: %#v", outcome.Events)
	}
	for _, event := range outcome.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			t.Fatalf("unknown reported group produced TransportUnobserved: %#v", outcome.Events)
		}
	}
	weakened := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteWeakened)
		return ok
	}
	if !hasFinding(outcome.Events, peerID, weakened) {
		t.Fatalf("outcome lacks SuiteWeakened: %#v", outcome.Events)
	}
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("unknown reported group verdict %s; want Refuse: %#v", outcome.Verdict, outcome.Events)
	}
}

func TestCustomSuiteMapperDistinguishesMissingFromUnobservable(t *testing.T) {
	report := SuiteReport{} // the zero value is the strict missing answer
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(
		func(protocol.ID, sec.SecureConn) SuiteReport { return report },
	))
	peerID := randomPeerID(t)
	pin := picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime - 1}
	if !guard.RestorePin(peerID, pin) {
		t.Fatal("restore failed")
	}
	conn := newFakeSecureConn(peerID)

	missing := guard.observe(conn, "/private-security/1.0")
	if missing.Verdict != picr.VerdictRefuse {
		t.Fatalf("missing suite verdict %s; want Refuse against the live pin: %#v", missing.Verdict, missing.Events)
	}
	for _, event := range missing.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			t.Fatalf("missing suite produced TransportUnobserved: %#v", missing.Events)
		}
	}

	report = SuiteUnobservable()
	unobservable := guard.observe(conn, "/private-security/1.0")
	if unobservable.Verdict != picr.VerdictAccept {
		t.Fatalf("unobservable suite verdict %s; want Accept: %#v", unobservable.Verdict, unobservable.Events)
	}
	unobserved := false
	for _, event := range unobservable.Events {
		if _, ok := event.Kind.(picr.TransportUnobserved); ok {
			unobserved = true
		}
	}
	if !unobserved {
		t.Fatalf("unobservable outcome lacks TransportUnobserved: %#v", unobservable.Events)
	}
	if got, ok := guard.Pin(peerID); !ok || got != pin {
		t.Fatalf("unobservable session changed pin to %+v, %t", got, ok)
	}
}
