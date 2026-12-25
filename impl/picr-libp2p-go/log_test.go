package picrlibp2p

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

// testLog keeps the lines of a guard.
type testLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *testLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}

func (l *testLog) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, nil))
}

// find returns the lines whose message contains part.
func (l *testLog) find(part string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var found []map[string]any
	for decoder := json.NewDecoder(bytes.NewReader(l.data.Bytes())); ; {
		var line map[string]any
		if err := decoder.Decode(&line); errors.Is(err, io.EOF) {
			return found
		} else if err != nil {
			panic(err)
		}
		if message, _ := line["msg"].(string); strings.Contains(message, part) {
			found = append(found, line)
		}
	}
}

func requireLine(t *testing.T, line map[string]any, message string, peerID peer.ID, protocol, reason, advice string, leftOut int) {
	t.Helper()
	delete(line, "time")
	want := map[string]any{
		"level": "WARN", "msg": message, "peer": peerID.String(),
		"protocol": protocol, "reason": reason, "advice": advice, "left_out": float64(leftOut),
	}
	if !maps.Equal(line, want) {
		t.Errorf("got the line %v, want %v", line, want)
	}
}

func TestRefusedSessionsAreLogged(t *testing.T) {
	plain, strict := picr.DefaultPinPolicy(), picr.DefaultPinPolicy()
	floor, unknown := picr.DefaultPinPolicy(), picr.DefaultPinPolicy()
	binding := picr.DefaultPinPolicy()
	floor.GlobalMinPQLevel = 1
	unknown.OnUnknownSuite = picr.ActionRefuse
	binding.OnWeakened = picr.ActionLog
	binding.OnBindingLost = picr.ActionRefuse
	strict.GlobalMinPQLevel = 1
	strict.OnBindingLost = picr.ActionRefuse
	strict.OnUnknownSuite = picr.ActionRefuse
	pin := &picr.Pin{Level: 3, LastRefreshed: testTime}
	bound := &picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime}
	for _, test := range []struct {
		name     string
		policy   picr.PinPolicy
		pin      *picr.Pin
		static   uint8
		protocol string
		reason   string
		advice   string
	}{
		{"learned pin", plain, pin, 0, plainNoiseProtocol,
			"level 0 is below the learned pin 3",
			"if the peer changed on purpose, call Reset(peer)"},
		{"learned pin, lost binding only logged", plain, bound, 0, plainNoiseProtocol,
			"level 0 is below the learned pin 3",
			"if the peer changed on purpose, call Reset(peer)"},
		// A reset would give up the pin of a peer that has only moved to a suite
		// that this registry does not know yet.
		{"learned pin, unknown suite", plain, pin, 0, "/private/1.0.0",
			"level 0 is below the learned pin 3 (the suite is unknown)",
			"add the suite to the registry if it is strong enough"},
		{"lost binding", strict, &picr.Pin{Binding: true, LastRefreshed: testTime}, 0, hybridNoiseProtocol,
			"the session has no binding, but earlier sessions had one",
			"if the peer changed on purpose, call Reset(peer)"},
		// The unknown suite is not why this session is refused.
		{"lost binding, unknown suite", binding, bound, 0, "/private/1.0.0",
			"the session has no binding, but earlier sessions had one",
			"if the peer changed on purpose, call Reset(peer)"},
		{"global floor and learned pin, unknown suite", floor, pin, 0, "/private/1.0.0",
			"level 0 is below the global floor 1 (the suite is unknown); " +
				"level 0 is below the learned pin 3 (the suite is unknown)",
			"a reset does not help against the global floor"},
		{"unknown suite", unknown, nil, 0, "/private/1.0.0",
			"the suite is unknown",
			"a reset does not help: the policy refuses unknown suites"},
		{"unknown suite and learned pin", unknown, pin, 0, "/private/1.0.0",
			"the suite is unknown; level 0 is below the learned pin 3",
			"a reset does not help: the policy refuses unknown suites"},
		{"static pin", plain, nil, 2, plainNoiseProtocol,
			"level 0 is below the static pin 2",
			"a reset does not help against a static pin"},
		{"static pin, transport that cannot report", plain, pin, 2, "/tls/1.0.0",
			"level 0 is below the static pin 2 (the transport cannot report its key exchange)",
			"a reset does not help against a static pin"},
		{"global floor and learned pin", floor, pin, 0, plainNoiseProtocol,
			"level 0 is below the global floor 1; level 0 is below the learned pin 3",
			"a reset does not help against the global floor"},
		{"everything", strict, bound, 2, "/private/1.0.0",
			"the suite is unknown; level 0 is below the global floor 1; level 0 is below the static pin 2; " +
				"level 0 is below the learned pin 3; the session has no binding, but earlier sessions had one",
			"a reset does not help against a static pin"},
	} {
		t.Run(test.name, func(t *testing.T) {
			log := new(testLog)
			guard := newTestGuard(t, test.policy, WithLogger(log.logger()))
			peerID := randomPeerID(t)
			if test.pin != nil && !guard.RestorePin(peerID, *test.pin) {
				t.Fatal("restore refused the pin")
			}
			if err := guard.SetStaticPin(peerID, test.static); err != nil {
				t.Fatal(err)
			}
			requireVerdict(t, guard, peerID, test.protocol, picr.VerdictRefuse)
			lines := log.find("")
			if len(lines) != 1 {
				t.Fatalf("got the lines %v, want one", lines)
			}
			requireLine(t, lines[0], "picr: refused session", peerID, test.protocol, test.reason, test.advice, 0)
		})
	}
}

func TestWeakerAcceptedSessionsAreLogged(t *testing.T) {
	for protocol, reason := range map[string]string{
		plainNoiseProtocol: "level 0 is below the learned pin 3",
		"/private/1.0.0":   "level 0 is below the learned pin 3 (the suite is unknown)",
	} {
		log := new(testLog)
		guard := newTestGuard(t, picr.ReportOnlyPolicy(), WithLogger(log.logger()))
		peerID := randomPeerID(t)
		// The session loses the binding too. That is not in the line.
		if !guard.RestorePin(peerID, picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime}) {
			t.Fatal("restore refused the pin")
		}
		requireVerdict(t, guard, peerID, protocol, picr.VerdictAccept)
		lines := log.find("")
		if len(lines) != 1 {
			t.Fatalf("%s: got the lines %v, want one", protocol, lines)
		}
		requireLine(t, lines[0], "picr: weaker session accepted", peerID, protocol, reason,
			"the default policy would refuse this session", 0)
	}
}

// The counters show that each session had the finding.
func TestOtherAcceptedSessionsAreNotLogged(t *testing.T) {
	policy := picr.ReportOnlyPolicy()
	policy.MaxAge = 10
	bound := &picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime}
	expired := &picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime - 10}
	for _, test := range []struct {
		name     string
		pin      *picr.Pin
		protocol string
		want     GuardStats
	}{
		{"first contact", nil, plainNoiseProtocol, GuardStats{Accepted: 1}},
		{"lost binding", bound, hybridNoiseProtocol, GuardStats{Accepted: 1, BindingLost: 1}},
		{"unknown suite", nil, "/private/1.0.0", GuardStats{Accepted: 1, SuiteUnknown: 1}},
		{"expired pin", expired, plainNoiseProtocol, GuardStats{Accepted: 1, PostExpiryBelowPrior: 1, PostExpiryBindingLost: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			log := new(testLog)
			guard := newTestGuard(t, policy, WithLogger(log.logger()))
			peerID := randomPeerID(t)
			if test.pin != nil && !guard.RestorePin(peerID, *test.pin) {
				t.Fatal("restore refused the pin")
			}
			requireVerdict(t, guard, peerID, test.protocol, picr.VerdictAccept)
			if got := guard.Stats(); got != test.want {
				t.Errorf("got the counters %+v, want %+v", got, test.want)
			}
			if lines := log.find(""); len(lines) != 0 {
				t.Errorf("got the lines %v, want none", lines)
			}
		})
	}
}

// The lines about accepted sessions must never use up the line of a refusal.
func TestWeakerSessionsHaveTheirOwnLimits(t *testing.T) {
	policy := picr.ReportOnlyPolicy()
	policy.OnUnknownSuite = picr.ActionRefuse
	type kind struct {
		message string
		connect func(*Guard, peer.ID)
	}
	weaker := kind{"picr: weaker session accepted", func(guard *Guard, peerID peer.ID) {
		guard.RestorePin(peerID, picr.Pin{Level: 3, LastRefreshed: testTime})
		requireVerdict(t, guard, peerID, plainNoiseProtocol, picr.VerdictAccept)
	}}
	refused := kind{"picr: refused session", func(guard *Guard, peerID peer.ID) {
		requireVerdict(t, guard, peerID, "/private/1.0.0", picr.VerdictRefuse)
	}}
	// requireLines wants this many lines of a kind, and leftOut in the last one.
	requireLines := func(log *testLog, kind kind, want, leftOut int) {
		t.Helper()
		lines := log.find(kind.message)
		if len(lines) != want || lines[want-1]["left_out"] != float64(leftOut) {
			t.Fatalf("got %d lines %q, want %d and %d left out in the last of %v", len(lines), kind.message, want, leftOut, lines)
		}
	}

	log := new(testLog)
	guard := newTestGuard(t, policy, WithLogger(log.logger()))
	peerID := randomPeerID(t)
	connect := func() {
		for range 3 {
			weaker.connect(guard, peerID)
			refused.connect(guard, peerID)
		}
	}
	connect()
	requireLines(log, weaker, 1, 0)
	requireLines(log, refused, 1, 0)
	guard.Reset(peerID)
	connect()
	requireLines(log, weaker, 2, 2)
	requireLines(log, refused, 2, 2)

	for _, kinds := range [][2]kind{{weaker, refused}, {refused, weaker}} {
		log := new(testLog)
		guard := newTestGuard(t, policy, WithLogger(log.logger()))
		for range 101 {
			kinds[0].connect(guard, randomPeerID(t))
		}
		requireLines(log, kinds[0], 100, 0)
		kinds[1].connect(guard, randomPeerID(t))
		requireLines(log, kinds[1], 1, 0)
	}
}

func TestRefusedNegotiationsAreLogged(t *testing.T) {
	log := new(testLog)
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithLogger(log.logger()))
	noReset := "a reset does not help against a refused negotiation check"
	for kind, want := range map[NegotiationErrorKind][2]string{
		NegotiationMismatch:         {"both peers support /b, but the connection was secured with /noise", noReset},
		NegotiationNoCommonProtocol: {"the peers list no common security protocol, but the connection was secured with /noise", noReset},
		NegotiationMalformed:        {"malformed message: detail", noReset},
		NegotiationUnexpected:       {"unexpected answer: detail", noReset},
		NegotiationAbsent:           {"the peer does not run the check", "update the peer or do not require the check"},
	} {
		peerID := randomPeerID(t)
		guard.recordNegotiation(peerID, plainNoiseProtocol, false, &NegotiationError{
			Kind: kind, Peer: peerID, Ran: plainNoiseProtocol, Expected: "/b", Detail: "detail",
		})
		lines := log.find("")
		if len(lines) == 0 {
			t.Fatalf("%s: no line", kind)
		}
		requireLine(t, lines[len(lines)-1], "picr: refused negotiation check", peerID, plainNoiseProtocol, want[0], want[1], 0)
	}
	before := len(log.find(""))
	guard.recordNegotiation(randomPeerID(t), plainNoiseProtocol, true, nil)
	guard.recordNegotiation(randomPeerID(t), plainNoiseProtocol, false, nil)
	guard.recordNegotiation(randomPeerID(t), plainNoiseProtocol, false, errors.New("connection reset"))
	if got := len(log.find("")); got != before {
		t.Fatalf("%d lines for checks that refused nothing", got-before)
	}
}

func TestRefusalLinesAreLimited(t *testing.T) {
	log := new(testLog)
	policy := picr.DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1 // a reset does not end these refusals
	guard := newTestGuard(t, policy, WithLogger(log.logger()))
	refuse := func(peerID peer.ID, times int) {
		t.Helper()
		for range times {
			requireVerdict(t, guard, peerID, plainNoiseProtocol, picr.VerdictRefuse)
		}
	}
	// age makes the last line of a peer older.
	age := func(peerID peer.ID, by time.Duration) {
		guard.refusals.lines[peerID] = guard.refusals.lines[peerID].Add(-by)
	}
	requireLines := func(want int, peerID peer.ID, leftOut int) {
		t.Helper()
		lines := log.find("refused session")
		if len(lines) != want {
			t.Fatalf("got %d lines, want %d", len(lines), want)
		}
		requireLine(t, lines[want-1], "picr: refused session", peerID, plainNoiseProtocol,
			"level 0 is below the global floor 1", "a reset does not help against the global floor", leftOut)
	}

	first := randomPeerID(t)
	refuse(first, 5)
	requireLines(1, first, 0)
	age(first, 10*time.Minute-time.Second)
	refuse(first, 1)
	requireLines(1, first, 0)
	age(first, time.Second)
	refuse(first, 1)
	requireLines(2, first, 5)

	// A reset allows the next line, also when it finds no pin.
	guard.Reset(first)
	refuse(first, 2)
	requireLines(3, first, 0)

	// A hundred peers in ten minutes.
	second := randomPeerID(t)
	refuse(second, 1)
	requireLines(4, second, 1)
	var last peer.ID
	for range 98 {
		last = randomPeerID(t)
		refuse(last, 1)
	}
	requireLines(102, last, 0)
	refuse(randomPeerID(t), 3)
	requireLines(102, last, 0)
	// The oldest line makes room when its time is over.
	age(first, 10*time.Minute)
	late := randomPeerID(t)
	refuse(late, 1)
	requireLines(103, late, 3)

	// Strangers must not hide the downgrade of a peer that the operator named.
	named := randomPeerID(t)
	if err := guard.SetStaticPin(named, 3); err != nil {
		t.Fatal(err)
	}
	refuse(randomPeerID(t), 1)
	refuse(named, 4)
	lines := log.find("refused session")
	if len(lines) != 104 {
		t.Fatalf("got %d lines, want one more for the named peer", len(lines))
	}
	requireLine(t, lines[103], "picr: refused session", named, plainNoiseProtocol,
		"level 0 is below the global floor 1; level 0 is below the static pin 3", "a reset does not help against a static pin", 1)
	if got := len(guard.refusals.lines); got != 101 {
		t.Fatalf("the limiter remembers %d peers, want 101", got)
	}
	if got := guard.Stats().Refused; got != 5+1+1+2+99+3+1+1+4 {
		t.Fatalf("the counter has %d refusals", got)
	}
}

// lockingHandler uses the guard while it writes a line.
type lockingHandler struct {
	slog.Handler
	use func()
}

func (h lockingHandler) Handle(context.Context, slog.Record) error {
	h.use()
	return nil
}

func TestTheGuardIsUnlockedWhileItLogs(t *testing.T) {
	path := newPinFile(t)
	var guard *Guard
	lines := 0
	handler := lockingHandler{Handler: slog.NewTextHandler(io.Discard, nil), use: func() {
		lines++
		_, _, _ = guard.Stats(), guard.PinFileStatus(), guard.Flush()
	}}
	guard = openTestGuard(t, path, WithLogger(slog.New(handler)))
	peerID := randomPeerID(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		observeForTest(guard, peerID, hybridNoiseProtocol)
		observeForTest(guard, peerID, "/tls/1.0.0")
		observeForTest(guard, peerID, plainNoiseProtocol)
		guard.recordNegotiation(randomPeerID(t), plainNoiseProtocol, false, &NegotiationError{Kind: NegotiationAbsent})
		if _, err := picr.SavePins(path, map[string]picr.Pin{peerID.String(): {Level: 1}}, picr.PinSnapshotStamp{}); err != nil {
			t.Error(err)
		}
		guard.Reset(peerID)
		if err := guard.Flush(); !errors.Is(err, picr.ErrPinSnapshotChanged) {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the guard holds a lock while it writes a line")
	}
	if lines != 4 {
		t.Fatalf("got %d lines, want 4", lines)
	}
}

func TestAFullStoreIsLogged(t *testing.T) {
	log := new(testLog)
	policy := picr.DefaultPinPolicy()
	policy.Capacity = 1
	guard := newTestGuard(t, policy, WithLogger(log.logger()))
	observeForTest(guard, "first", hybridNoiseProtocol)
	if lines := log.find(""); len(lines) != 0 {
		t.Fatalf("got the lines %v before a peer was turned away, want none", lines)
	}
	observeForTest(guard, "second", hybridNoiseProtocol)
	observeForTest(guard, "third", hybridNoiseProtocol)
	lines := log.find("")
	if len(lines) != 1 {
		t.Fatalf("got the lines %v, want one for two peers", lines)
	}
	delete(lines[0], "time")
	want := map[string]any{
		"level": "WARN", "msg": "picr: pin store is full", "pins": 1.0,
		"advice": "new peers get no pin: raise the capacity of the pin policy",
	}
	if !maps.Equal(lines[0], want) {
		t.Errorf("got the line %v, want %v", lines[0], want)
	}

	guard.mu.Lock()
	written := guard.lastStoreFull
	early := guard.storeFullDue(written.Add(time.Hour - time.Nanosecond))
	due := guard.storeFullDue(written.Add(time.Hour))
	guard.lastStoreFull = written.Add(-time.Hour)
	guard.mu.Unlock()
	if early || !due {
		t.Errorf("due before an hour: %t, after an hour: %t, want false and true", early, due)
	}
	observeForTest(guard, "fourth", hybridNoiseProtocol)
	if lines := log.find("picr: pin store is full"); len(lines) != 2 {
		t.Errorf("got %d lines an hour later, want 2", len(lines))
	}
}

// requireUnseen checks that the log has one line about an unseen key exchange for
// each of these protocols, and no other line.
func requireUnseen(t *testing.T, log *testLog, protocols ...string) {
	t.Helper()
	lines := log.find("")
	if len(lines) != len(protocols) {
		t.Fatalf("got the lines %v, want one for each of %v", lines, protocols)
	}
	for i, line := range lines {
		delete(line, "time")
		want := map[string]any{
			"level": "WARN", "msg": "picr: cannot see the key exchange", "protocol": protocols[i],
			"advice": "no learned pin is made or checked for such sessions, see 'What the guard sees' in the README",
		}
		if !maps.Equal(line, want) {
			t.Errorf("got the line %v, want %v", line, want)
		}
	}
}

func TestUnseenKeyExchangesAreLogged(t *testing.T) {
	log := new(testLog)
	guard := newTestGuard(t, picr.ReportOnlyPolicy(), WithLogger(log.logger()))
	pinned, named := randomPeerID(t), randomPeerID(t)
	if !guard.RestorePin(pinned, picr.Pin{Level: 3, Binding: true, LastRefreshed: testTime}) {
		t.Fatal("restore refused the pin")
	}
	if err := guard.SetStaticPin(named, 1); err != nil {
		t.Fatal(err)
	}

	// A refused session has a line of its own, and does not use up this one.
	requireVerdict(t, guard, named, "/tls/1.0.0", picr.VerdictRefuse)
	if lines := log.find(""); len(lines) != 1 || lines[0]["msg"] != "picr: refused session" {
		t.Fatalf("got the lines %v, want one about the refused session", lines)
	}
	log.data.Reset()

	requireVerdict(t, guard, pinned, "/tls/1.0.0", picr.VerdictAccept)
	requireUnseen(t, log, "/tls/1.0.0")
	want := GuardStats{Accepted: 1, Refused: 1, BelowStaticPin: 1, SuiteUnknown: 2, TransportUnobserved: 2}
	if got := guard.Stats(); got != want {
		t.Errorf("got the counters %+v, want %+v", got, want)
	}
}

// The line is about the installation and not about a peer. The host chooses the
// names of the protocols, so their number has a limit.
func TestUnseenLinesAreLimited(t *testing.T) {
	log := new(testLog)
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithLogger(log.logger()),
		WithSuiteMapper(func(protocol.ID, sec.SecureConn) SuiteReport { return SuiteUnobservable() }))
	var want []string
	for i := range 20 {
		name := fmt.Sprintf("/private/%d", i)
		if i < 16 {
			want = append(want, name)
		}
		for range 2 {
			requireVerdict(t, guard, randomPeerID(t), name, picr.VerdictAccept)
		}
		requireUnseen(t, log, want...)
	}
}

func TestLoggerOption(t *testing.T) {
	if _, err := NewGuard(picr.DefaultPinPolicy(), WithLogger(nil)); err == nil {
		t.Fatal("a nil logger was accepted")
	}
	// Without the option the guard follows slog.SetDefault, also later.
	early, late := new(testLog), new(testLog)
	previous, output, flags := slog.Default(), log.Writer(), log.Flags()
	defer func() {
		slog.SetDefault(previous)
		// SetDefault has sent the log package to the new logger. It does not send it back.
		log.SetOutput(output)
		log.SetFlags(flags)
	}()
	slog.SetDefault(early.logger())
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	if err := guard.SetStaticPin("peer", 3); err != nil {
		t.Fatal(err)
	}
	slog.SetDefault(late.logger())
	requireVerdict(t, guard, "peer", plainNoiseProtocol, picr.VerdictRefuse)
	if got := [2]int{len(early.find("")), len(late.find("refused session"))}; got != [2]int{0, 1} {
		t.Fatalf("lines in the early and in the late logger: %v, want 0 and 1", got)
	}
}

func TestPinsAheadOfTheClockAreLogged(t *testing.T) {
	path, peerID := newPinFile(t), randomPeerID(t)
	guard := openTestGuard(t, path)
	observeForTest(guard, peerID, hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	log := new(testLog)
	openTestGuard(t, path, WithLogger(log.logger()))
	learned := guard.ExportPins()[peerID].LastRefreshed
	openTestGuard(t, path, WithLogger(log.logger()), WithClock(func() picr.Time { return learned }))
	if lines := log.find(""); len(lines) != 0 {
		t.Fatalf("got the lines %v with a right clock, want none", lines)
	}
	openTestGuard(t, path, WithLogger(log.logger()), WithClock(func() picr.Time { return 60 }))
	lines := log.find("picr: stored pins are ahead of the clock")
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["pins"] != 1.0 || lines[0]["path"] != guard.PinFileStatus().Path {
		t.Fatalf("got the lines %v, want one", lines)
	}
}

func TestProtocolOfALine(t *testing.T) {
	for _, test := range []struct {
		state network.ConnectionState
		want  protocol.ID
	}{
		{network.ConnectionState{Security: "/noise", Transport: "tcp"}, "/noise"},
		{network.ConnectionState{Transport: "webtransport"}, "webtransport"},
		{network.ConnectionState{}, "native"},
	} {
		if got := protocolName(&fakeUpgradedConn{state: test.state}); got != test.want {
			t.Errorf("%+v is called %q, want %q", test.state, got, test.want)
		}
	}
}

func TestRefusedNativeConnectionsAreLogged(t *testing.T) {
	for _, test := range []struct {
		protocol string
		reason   string
		newHost  func(guard *Guard) host.Host
	}{
		{"quic-v1", "level 3 is below the static pin 5", func(guard *Guard) host.Host {
			return newQUICHost(t, generateIdentity(t), guard, nil)
		}},
		{"webrtc-direct", "level 0 is below the static pin 5 (the transport cannot report its key exchange)", func(guard *Guard) host.Host {
			return newWebRTCHost(t, generateIdentity(t), guard, true)
		}},
	} {
		t.Run(test.protocol, func(t *testing.T) {
			log := new(testLog)
			guard := newTestGuard(t, picr.DefaultPinPolicy(), WithLogger(log.logger()))
			node, remote := test.newHost(guard), test.newHost(newTestGuard(t, picr.DefaultPinPolicy()))
			if err := guard.SetStaticPin(remote.ID(), 5); err != nil {
				t.Fatal(err)
			}
			if err := connectHosts(node, remote); err == nil {
				t.Fatal("the session is below the static pin")
			}
			lines := log.find("")
			if len(lines) != 1 {
				t.Fatalf("got the lines %v, want one", lines)
			}
			requireLine(t, lines[0], "picr: refused session", remote.ID(), test.protocol,
				test.reason, "a reset does not help against a static pin", 0)
		})
	}
}
