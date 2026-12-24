package picrlibp2p

import (
	"crypto/tls"
	"errors"
	"sync"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

const testTime picr.Time = 1_000_000

const (
	hybridNoiseProtocol = "/noise-mlkem768-hfs/0.1.0"
	plainNoiseProtocol  = "/noise"
)

func newTestGuard(t *testing.T, policy picr.PinPolicy, options ...GuardOption) *Guard {
	t.Helper()
	options = append([]GuardOption{WithClock(func() picr.Time { return testTime })}, options...)
	guard, err := NewGuard(policy, options...)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	return guard
}

func observeForTest(guard *Guard, peerID peer.ID, protocolID string) picr.Outcome[peer.ID] {
	return guard.observe(newFakeSecureConn(peerID), protocol.ID(protocolID))
}

func hasFinding(events []picr.AuditEvent[peer.ID], peerID peer.ID, match func(picr.FindingEvent) bool) bool {
	for _, event := range events {
		if event.Peer != peerID {
			continue
		}
		finding, ok := event.Kind.(picr.FindingEvent)
		if ok && match(finding) {
			return true
		}
	}
	return false
}

func TestLearnedFloorAndRefuseDecision(t *testing.T) {
	// The hybrid Noise protocol id is unit-test plumbing here. The real
	// cryptographic evidence test uses TLS in integration_test.go.
	policy := picr.DefaultPinPolicy()
	policy.OnWeakened = picr.ActionRefuse
	guard := newTestGuard(t, policy)
	peerID := randomPeerID(t)

	first := observeForTest(guard, peerID, hybridNoiseProtocol)
	if first.Verdict != picr.VerdictAccept {
		t.Fatalf("first verdict %s; want Accept", first.Verdict)
	}
	pin, ok := guard.Pin(peerID)
	if !ok {
		t.Fatal("hybrid session did not create a pin")
	}
	if pin.Level != 3 || pin.Binding {
		t.Fatalf("pin is level %d binding %t; want level 3 binding false", pin.Level, pin.Binding)
	}
	advice := guard.BeforeDial(peerID)
	if advice.RequiredPQLevel != 3 || advice.BindingExpected {
		t.Fatalf("advice is level %d binding %t; want level 3 binding false", advice.RequiredPQLevel, advice.BindingExpected)
	}

	lowered := observeForTest(guard, peerID, plainNoiseProtocol)
	if lowered.Verdict != picr.VerdictRefuse {
		t.Fatalf("lowered verdict %s; want Refuse", lowered.Verdict)
	}
	want := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.SuiteWeakened)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(lowered.Events, peerID, want) {
		t.Fatalf("lowered outcome lacks refused SuiteWeakened finding: %#v", lowered.Events)
	}

	drained := guard.DrainEvents()
	if len(drained) != len(first.Events)+len(lowered.Events) {
		t.Fatalf("drained %d events; want %d", len(drained), len(first.Events)+len(lowered.Events))
	}
}

func TestPlainNoiseIsNotEvidence(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, plainNoiseProtocol)
	if outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("verdict %s; want Accept", outcome.Verdict)
	}
	if _, ok := guard.Pin(peerID); ok {
		t.Fatal("plain Noise created a pin")
	}
	if got := guard.RequiredPQLevel(peerID); got != 0 {
		t.Fatalf("required level %d; want 0", got)
	}
}

func TestStaticPinRefusesBelowFloor(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 3); err != nil {
		t.Fatalf("set static pin: %v", err)
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d; want 3", got)
	}

	outcome := observeForTest(guard, peerID, plainNoiseProtocol)
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("verdict %s; want Refuse", outcome.Verdict)
	}
	want := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.BelowStaticPin)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(outcome.Events, peerID, want) {
		t.Fatalf("outcome lacks refused BelowStaticPin finding: %#v", outcome.Events)
	}
}

func TestLevelZeroTakesAStaticPinBack(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	for _, test := range []struct {
		level uint8
		want  picr.Verdict
	}{{3, picr.VerdictRefuse}, {0, picr.VerdictAccept}} {
		if err := guard.SetStaticPin(peerID, test.level); err != nil {
			t.Fatalf("set static pin %d: %v", test.level, err)
		}
		if got := guard.RequiredPQLevel(peerID); got != test.level {
			t.Fatalf("required level %d; want %d", got, test.level)
		}
		if outcome := observeForTest(guard, peerID, plainNoiseProtocol); outcome.Verdict != test.want {
			t.Fatalf("static pin %d: verdict %s; want %s", test.level, outcome.Verdict, test.want)
		}
	}
}

func TestStaticPinAboveTheMaximumIsRefused(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 2); err != nil {
		t.Fatalf("set static pin: %v", err)
	}
	if err := guard.SetStaticPin(peerID, picr.MaxPQLevel+1); !errors.Is(err, picr.ErrStaticPinAboveMax) {
		t.Fatalf("error %v; want ErrStaticPinAboveMax", err)
	}
	if got := guard.RequiredPQLevel(peerID); got != 2 {
		t.Fatalf("required level %d; want 2", got)
	}
}

func TestTheDefaultClockIsTheSystemTime(t *testing.T) {
	guard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		t.Fatal(err)
	}
	peerID := randomPeerID(t)
	before := picr.Time(time.Now().Unix())
	observeForTest(guard, peerID, hybridNoiseProtocol)
	after := picr.Time(time.Now().Unix())
	if pin, ok := guard.Pin(peerID); !ok || pin.LastRefreshed < before || pin.LastRefreshed > after {
		t.Fatalf("pin %+v (%t); want a time from %d to %d", pin, ok, before, after)
	}
}

func TestTheDefaultClockNeverGoesBack(t *testing.T) {
	readings := []int64{-5, 1, 1_100_000, 900_000, 1_100_005}
	next := 0
	clock := monotonicClock(func() int64 {
		next++
		return readings[next-1]
	})
	for i, want := range []picr.Time{0, 1, 1_100_000, 1_100_000, 1_100_005} {
		if got := clock(); got != want {
			t.Errorf("reading %d: got %d, want %d", readings[i], got, want)
		}
	}
}

func TestExportRestoreRoundTrip(t *testing.T) {
	original := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	observeForTest(original, peerID, hybridNoiseProtocol)

	exported := original.ExportPins()
	if len(exported) != 1 {
		t.Fatalf("exported %d pins; want 1", len(exported))
	}
	fresh := newTestGuard(t, picr.DefaultPinPolicy())
	if !fresh.RestorePin(peerID, exported[peerID]) {
		t.Fatal("restore rejected an exported pin")
	}
	if got := fresh.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("restored required level %d; want 3", got)
	}
}

func TestBindingExpectedPassthrough(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if guard.BindingExpected(peerID) {
		t.Fatal("empty store unexpectedly expects binding")
	}
	pin := picr.Pin{Level: 0, Binding: true, LastRefreshed: testTime}
	if !guard.RestorePin(peerID, pin) {
		t.Fatal("restore rejected a binding pin")
	}
	if !guard.BindingExpected(peerID) {
		t.Fatal("restored binding pin is not expected")
	}
	advice := guard.BeforeDial(peerID)
	if !advice.BindingExpected {
		t.Fatal("dial advice is not expecting binding")
	}
}

func TestCustomSuiteMapperIsUsed(t *testing.T) {
	// This label is unit-test plumbing only. No hybrid cryptography runs here.
	mapper := func(protocolID protocol.ID, _ sec.SecureConn) SuiteReport {
		if protocolID != "/private-security/1.0" {
			return SuiteMissing()
		}
		return SuiteRan(picr.GroupX25519MLKEM768)
	}
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(mapper))
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, "/private-security/1.0")
	if outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("verdict %s; want Accept", outcome.Verdict)
	}
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d; want 3", got)
	}
}

func TestUnknownProtocolReportsUnknownSuite(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	want := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteUnknown)
		return ok
	}
	if !hasFinding(outcome.Events, peerID, want) {
		t.Fatalf("outcome lacks SuiteUnknown: %#v", outcome.Events)
	}
	for _, event := range outcome.Events {
		if event.Suite != nil {
			t.Errorf("an event names the suite %#x; want none", *event.Suite)
		}
	}
	if _, ok := guard.Pin(peerID); ok {
		t.Fatal("unknown suite created a pin")
	}
}

func TestUnknownSuiteActionRefusesSession(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.OnUnknownSuite = picr.ActionRefuse
	guard := newTestGuard(t, policy)
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("verdict %s; want Refuse", outcome.Verdict)
	}
	want := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteUnknown)
		return ok && event.Action == picr.ActionRefuse
	}
	if !hasFinding(outcome.Events, peerID, want) {
		t.Fatalf("outcome lacks refused SuiteUnknown finding: %#v", outcome.Events)
	}
	if _, ok := guard.Pin(peerID); ok {
		t.Fatal("unknown suite created a pin")
	}
}

func TestGlobalFloorRefusesUnknownSuite(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1
	guard := newTestGuard(t, policy)
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("verdict %s; want Refuse", outcome.Verdict)
	}
	wantFloor := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.BelowGlobalFloor)
		return ok && finding.Floor == 1 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(outcome.Events, peerID, wantFloor) {
		t.Fatalf("outcome lacks refused BelowGlobalFloor finding: %#v", outcome.Events)
	}
	wantUnknown := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteUnknown)
		return ok && event.Action == picr.ActionLog
	}
	if !hasFinding(outcome.Events, peerID, wantUnknown) {
		t.Fatalf("outcome lacks logged SuiteUnknown finding: %#v", outcome.Events)
	}
}

func TestStaticPinRefusesUnknownSuite(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 3); err != nil {
		t.Fatalf("set static pin: %v", err)
	}

	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("verdict %s; want Refuse", outcome.Verdict)
	}
	wantPin := func(event picr.FindingEvent) bool {
		finding, ok := event.Finding.(picr.BelowStaticPin)
		return ok && finding.Pinned == 3 && finding.Actual == 0 && event.Action == picr.ActionRefuse
	}
	if !hasFinding(outcome.Events, peerID, wantPin) {
		t.Fatalf("outcome lacks refused BelowStaticPin finding: %#v", outcome.Events)
	}
	wantUnknown := func(event picr.FindingEvent) bool {
		_, ok := event.Finding.(picr.SuiteUnknown)
		return ok && event.Action == picr.ActionLog
	}
	if !hasFinding(outcome.Events, peerID, wantUnknown) {
		t.Fatalf("outcome lacks logged SuiteUnknown finding: %#v", outcome.Events)
	}
}

func TestAcceptedUnknownSessionConsumesExpiredPin(t *testing.T) {
	now := testTime
	policy := picr.DefaultPinPolicy()
	policy.MaxAge = 10
	guard := newTestGuard(t, policy, WithClock(func() picr.Time { return now }))
	peerID := randomPeerID(t)

	observeForTest(guard, peerID, hybridNoiseProtocol)
	pin, ok := guard.Pin(peerID)
	if !ok || pin.Level != 3 {
		t.Fatalf("pin after hybrid session is %#v, %t; want level 3", pin, ok)
	}

	now = testTime + 10
	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	if outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("verdict %s; want Accept", outcome.Verdict)
	}
	expired := false
	unknown := false
	for _, event := range outcome.Events {
		if event.Peer != peerID {
			continue
		}
		if kind, ok := event.Kind.(picr.Expired); ok && kind.Level == 3 && !kind.Binding {
			expired = true
		}
		if kind, ok := event.Kind.(picr.FindingEvent); ok {
			if _, ok := kind.Finding.(picr.SuiteUnknown); ok && kind.Action == picr.ActionLog {
				unknown = true
			}
		}
	}
	if !expired {
		t.Fatalf("outcome lacks Expired event for the level 3 pin: %#v", outcome.Events)
	}
	if !unknown {
		t.Fatalf("outcome lacks logged SuiteUnknown finding: %#v", outcome.Events)
	}
	if _, ok := guard.Pin(peerID); ok {
		t.Fatal("accepted unknown session did not consume the expired pin")
	}
	if exported := guard.ExportPins(); len(exported) != 0 {
		t.Fatalf("exported %d pins after expiry consumption; want 0", len(exported))
	}
}

func TestRefusedUnknownSessionPreservesExpiredPin(t *testing.T) {
	now := testTime
	policy := picr.DefaultPinPolicy()
	policy.MaxAge = 10
	guard := newTestGuard(t, policy, WithClock(func() picr.Time { return now }))
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 3); err != nil {
		t.Fatalf("set static pin: %v", err)
	}

	observeForTest(guard, peerID, hybridNoiseProtocol)
	pin, ok := guard.Pin(peerID)
	if !ok || pin.Level != 3 {
		t.Fatalf("pin after hybrid session is %#v, %t; want level 3", pin, ok)
	}

	now = testTime + 10
	outcome := observeForTest(guard, peerID, "/future-security/1.0")
	if outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("verdict %s; want Refuse", outcome.Verdict)
	}
	expired := false
	staticPin := false
	for _, event := range outcome.Events {
		if event.Peer != peerID {
			continue
		}
		if kind, ok := event.Kind.(picr.Expired); ok && kind.Level == 3 && !kind.Binding {
			expired = true
		}
		if kind, ok := event.Kind.(picr.FindingEvent); ok {
			if finding, ok := kind.Finding.(picr.BelowStaticPin); ok && finding.Pinned == 3 && finding.Actual == 0 && kind.Action == picr.ActionRefuse {
				staticPin = true
			}
		}
	}
	if !expired {
		t.Fatalf("outcome lacks Expired event for the level 3 pin: %#v", outcome.Events)
	}
	if !staticPin {
		t.Fatalf("outcome lacks refused BelowStaticPin finding: %#v", outcome.Events)
	}
	exported := guard.ExportPins()
	retained, ok := exported[peerID]
	if !ok || retained.Level != 3 {
		t.Fatalf("exported pin after refusal is %#v, %t; want level 3 retained", retained, ok)
	}
}

func TestResetQueuesAuditEvent(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	observeForTest(guard, peerID, hybridNoiseProtocol)
	_ = guard.DrainEvents()

	event, ok := guard.Reset(peerID)
	if !ok {
		t.Fatal("reset did not find the pin")
	}
	if _, ok := event.Kind.(picr.Reset); !ok {
		t.Fatalf("reset event kind %T; want picr.Reset", event.Kind)
	}
	drained := guard.DrainEvents()
	if len(drained) != 1 {
		t.Fatalf("drained %d reset events; want 1", len(drained))
	}
	if _, ok := guard.Pin(peerID); ok {
		t.Fatal("pin survived reset")
	}
}

func TestGuardRejectsUnsetAction(t *testing.T) {
	unset := map[string]func(*picr.PinPolicy){
		"OnWeakened":     func(p *picr.PinPolicy) { p.OnWeakened = picr.ActionUnset },
		"OnBindingLost":  func(p *picr.PinPolicy) { p.OnBindingLost = picr.ActionUnset },
		"OnUnknownSuite": func(p *picr.PinPolicy) { p.OnUnknownSuite = picr.ActionUnset },
	}
	for name, mutate := range unset {
		policy := picr.DefaultPinPolicy()
		mutate(&policy)
		guard, err := NewGuard(policy, WithClock(func() picr.Time { return testTime }))
		if guard != nil {
			t.Fatalf("%s unset: NewGuard returned a guard", name)
		}
		if !errors.Is(err, picr.ErrInvalidAction) {
			t.Fatalf("%s unset: NewGuard error = %v, want picr.ErrInvalidAction", name, err)
		}
	}

	literal := picr.PinPolicy{MaxAge: 180 * picr.Day, Capacity: 100_000}
	if _, err := NewGuard(literal); !errors.Is(err, picr.ErrInvalidAction) {
		t.Fatalf("zero-value literal: NewGuard error = %v, want picr.ErrInvalidAction", err)
	}

	for name, policy := range map[string]picr.PinPolicy{
		"EnforcePolicy":    picr.EnforcePolicy(),
		"ReportOnlyPolicy": picr.ReportOnlyPolicy(),
	} {
		if _, err := NewGuard(policy, WithClock(func() picr.Time { return testTime })); err != nil {
			t.Fatalf("%s: NewGuard error = %v, want nil", name, err)
		}
	}
}

// With one of these, the guard would crash or block at its first session.
func TestGuardRejectsUnusableOptions(t *testing.T) {
	for name, option := range map[string]GuardOption{
		"no registry":          WithRegistry(nil),
		"no suite mapper":      WithSuiteMapper(nil),
		"no QUIC suite mapper": WithQUICSuiteMapper(nil),
		"no clock":             WithClock(nil),
		"audit capacity 0":     WithAuditCapacity(0),
		"audit capacity -1":    WithAuditCapacity(-1),
	} {
		if _, err := NewGuard(picr.DefaultPinPolicy(), option); err == nil {
			t.Errorf("%s: NewGuard returned no error", name)
		}
	}
	// An option that a program leaves out changes nothing.
	if _, err := NewGuard(picr.DefaultPinPolicy(), nil); err != nil {
		t.Errorf("a missing option: %v", err)
	}
}

func TestAuditChannelFullDropsOldestEvents(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithAuditCapacity(1))
	firstPeer := randomPeerID(t)
	secondPeer := randomPeerID(t)

	observeForTest(guard, firstPeer, "/future-security/1.0")
	observeForTest(guard, secondPeer, "/future-security/1.0")

	if got := guard.DroppedEvents(); got != 1 {
		t.Fatalf("dropped event count %d; want 1", got)
	}
	drained := guard.DrainEvents()
	if len(drained) != 1 {
		t.Fatalf("drained %d events; want bounded capacity 1", len(drained))
	}
	if drained[0].Peer != secondPeer {
		t.Fatal("the queued event was not the newest audit event")
	}
	if got := guard.DroppedEvents(); got != 1 {
		t.Fatalf("dropped event count changed after drain to %d", got)
	}
}

func TestAuditDrainDoesNotResetDroppedCount(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithAuditCapacity(2))
	peers := []peer.ID{randomPeerID(t), randomPeerID(t), randomPeerID(t), randomPeerID(t)}
	for _, p := range peers[:3] {
		observeForTest(guard, p, "/future-security/1.0")
	}
	if got := guard.DroppedEvents(); got != 1 {
		t.Fatalf("dropped event count %d; want 1", got)
	}
	_ = guard.DrainEvents()
	observeForTest(guard, peers[3], "/future-security/1.0")
	if got := guard.DroppedEvents(); got != 1 {
		t.Fatalf("dropped event count %d after drain; want 1", got)
	}
}

func TestAuditQueueKeepsNewestEventsInOrder(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithAuditCapacity(3))
	var peers []peer.ID
	for range 10 {
		p := randomPeerID(t)
		peers = append(peers, p)
		observeForTest(guard, p, "/future-security/1.0")
	}
	if got := guard.DroppedEvents(); got != 7 {
		t.Fatalf("dropped event count %d; want 7", got)
	}
	drained := guard.DrainEvents()
	if len(drained) != 3 {
		t.Fatalf("drained %d events; want 3", len(drained))
	}
	for i, event := range drained {
		if event.Peer != peers[7+i] {
			t.Fatalf("drained event %d is for the wrong peer; want the newest three in order", i)
		}
	}
}

func TestRefusedErrorHasTheTextOfAllFourLanguages(t *testing.T) {
	peerID := randomPeerID(t)
	weakened := picr.SuiteWeakened{Pinned: 3, Actual: 0}
	for _, test := range []struct {
		findings []picr.FindingEvent
		reason   string
	}{
		{[]picr.FindingEvent{{Finding: weakened, Action: picr.ActionRefuse}},
			"level 0 is below the learned pin 3 [SuiteWeakened]"},
		// A finding that the policy only logs did not refuse the session.
		{[]picr.FindingEvent{
			{Finding: picr.SuiteUnknown{}, Action: picr.ActionLog},
			{Finding: picr.BelowGlobalFloor{Floor: 1, Actual: 0}, Action: picr.ActionRefuse},
			{Finding: weakened, Action: picr.ActionRefuse},
			{Finding: picr.BindingLost{}, Action: picr.ActionLog},
		}, "level 0 is below the global floor 1 (the suite is unknown); " +
			"level 0 is below the learned pin 3 (the suite is unknown) [BelowGlobalFloor, SuiteWeakened]"},
		{[]picr.FindingEvent{{Finding: picr.SuiteUnknown{}, Action: picr.ActionRefuse}},
			"the suite is unknown [SuiteUnknown]"},
	} {
		outcome := picr.Outcome[peer.ID]{Verdict: picr.VerdictRefuse}
		for _, finding := range test.findings {
			outcome.Events = append(outcome.Events, picr.AuditEvent[peer.ID]{Peer: peerID, Kind: finding})
		}
		err := &RefusedError{Peer: peerID, Protocol: plainNoiseProtocol, Outcome: outcome}
		if !errors.Is(err, ErrRefused) {
			t.Error("RefusedError does not match ErrRefused")
		}
		want := "picr pin store refused session with " + peerID.String() + " negotiated as /noise: " + test.reason
		if got := err.Error(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestGuardStatsAcrossRefusalsAndExpiry(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1
	policy.MaxAge = 10
	now := testTime
	guard := newTestGuard(t, policy, WithClock(func() picr.Time { return now }), WithAuditCapacity(1))
	id := randomPeerID(t)
	pin := picr.Pin{Level: 3, Binding: true, LastRefreshed: now}
	if !guard.RestorePin(id, pin) {
		t.Fatal("restore failed")
	}

	// The global floor refuses even when the TLS group is unobservable.
	for i := 0; i < 2; i++ {
		if got := guard.observe(newFakeSecureConn(id), libp2ptls.ID); got.Verdict != picr.VerdictRefuse {
			t.Fatalf("unobservable TLS verdict = %s", got.Verdict)
		}
	}
	if err := guard.SetStaticPin(id, 2); err != nil {
		t.Fatal(err)
	}
	// Both retries see the same pin. Refusal cannot consume expiry.
	for _, now = range []picr.Time{testTime, testTime + policy.MaxAge} {
		for i := 0; i < 2; i++ {
			if got := observeForTest(guard, id, plainNoiseProtocol); got.Verdict != picr.VerdictRefuse {
				t.Fatalf("Noise verdict at %d = %s", now, got.Verdict)
			}
		}
	}
	if guard.DroppedEvents() == 0 || guard.ExportPins()[id] != pin {
		t.Fatal("expected audit loss and an unchanged pin")
	}
	want := GuardStats{
		Refused: 6, BelowGlobalFloor: 6, BelowStaticPin: 4,
		SuiteUnknown: 2, TransportUnobserved: 2,
		SuiteWeakened: 2, BindingLost: 2,
		PostExpiryBelowPrior: 2, PostExpiryBindingLost: 2,
	}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
}

func TestGuardStats(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.OnWeakened = picr.ActionRefuse
	guard := newTestGuard(t, policy)
	peerID := randomPeerID(t)

	// Accepted session that creates a hybrid pin.
	if outcome := observeForTest(guard, peerID, hybridNoiseProtocol); outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("hybrid verdict %s; want Accept", outcome.Verdict)
	}
	// Refused weakened session after the hybrid pin.
	if outcome := observeForTest(guard, peerID, plainNoiseProtocol); outcome.Verdict != picr.VerdictRefuse {
		t.Fatalf("weakened verdict %s; want Refuse", outcome.Verdict)
	}
	want := GuardStats{Accepted: 1, Refused: 1, SuiteWeakened: 1}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats after refusal %+v; want %+v", got, want)
	}

	// A TLS session whose connection exposes no TLS state (the group cannot
	// be reported) after a TLS pin is accepted and counted as unobserved, not
	// as a weakening. A reported CurveID 0 would instead be level 0 and refused.
	tlsPeer := randomPeerID(t)
	if outcome := guard.observe(newFakeTLSConn(tlsPeer, tls.CurveID(picr.GroupX25519MLKEM768)), libp2ptls.ID); outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("TLS pin verdict %s; want Accept", outcome.Verdict)
	}
	if outcome := guard.observe(newFakeSecureConn(tlsPeer), libp2ptls.ID); outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("unreported group verdict %s; want Accept", outcome.Verdict)
	}
	// The unreported group is also flagged SuiteUnknown, which is logged
	// under the default policy and does not refuse.
	want = GuardStats{Accepted: 3, Refused: 1, SuiteWeakened: 1, SuiteUnknown: 1, TransportUnobserved: 1}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats after unobserved session %+v; want %+v", got, want)
	}

	// Counter updates from several goroutines. Peers are created on the
	// test goroutine because randomPeerID may call t.Fatal.
	const workers = 8
	const perWorker = 10
	peers := make([][]peer.ID, workers)
	for w := range peers {
		for i := 0; i < perWorker; i++ {
			peers[w] = append(peers[w], randomPeerID(t))
		}
	}
	var wg sync.WaitGroup
	for w := range peers {
		wg.Add(1)
		go func(ids []peer.ID) {
			defer wg.Done()
			for _, id := range ids {
				if outcome := observeForTest(guard, id, hybridNoiseProtocol); outcome.Verdict != picr.VerdictAccept {
					t.Errorf("concurrent hybrid verdict %s; want Accept", outcome.Verdict)
				}
				if outcome := observeForTest(guard, id, plainNoiseProtocol); outcome.Verdict != picr.VerdictRefuse {
					t.Errorf("concurrent weakened verdict %s; want Refuse", outcome.Verdict)
				}
				_ = guard.Stats()
			}
		}(peers[w])
	}
	wg.Wait()

	total := uint64(workers * perWorker)
	want = GuardStats{
		Accepted:            3 + total,
		Refused:             1 + total,
		SuiteWeakened:       1 + total,
		SuiteUnknown:        1,
		TransportUnobserved: 1,
	}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats after concurrent sessions %+v; want %+v", got, want)
	}
}
