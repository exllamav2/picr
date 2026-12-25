package picrlibp2p

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	// A peer gets a line of one kind at most once in this time.
	logInterval = 10 * time.Minute
	// Only so many peers get a line in that time. New identities are free, so
	// without a limit an attacker could fill the log.
	logPeers = 100
	// The line about a full pin store comes at most once in this time.
	storeFullInterval = time.Hour
	// Only so many security protocols get the line about a key exchange that the
	// guard cannot see. The host chooses their names.
	unseenProtocols = 16
)

// WithLogger sends the log lines of the guard to logger. Without it they go to
// slog.Default().
//
// The guard writes a warning for a refused session, at most one per peer in 10
// minutes and for at most 100 peers in that time. Peers below their static pin
// do not count for the second limit. If the policy only logs weaker sessions,
// each accepted session below the learned pin gets a warning too, with the same
// limits but counted apart. Audit events and GuardStats also have the sessions
// that these limits leave out. The guard warns that its pin store is full when a
// new peer gets no pin for that reason, at most once in an hour. When it accepts
// a session and cannot see the key exchange, it warns once for each security
// protocol. It also writes about problems with its pin file.
func WithLogger(logger *slog.Logger) GuardOption {
	return func(guard *Guard) error {
		if logger == nil {
			return errors.New("picr logger must not be nil")
		}
		guard.logger = logger
		return nil
	}
}

// log returns the logger. The default is read at every line, because a host may
// set it after it has made the guard.
func (g *Guard) log() *slog.Logger {
	if g.logger != nil {
		return g.logger
	}
	return slog.Default()
}

// lineLimit limits the lines of one kind: about refusals, or about weaker
// sessions that were accepted. It belongs to Guard.mu.
type lineLimit struct {
	// lines has the time of the last line of each peer.
	lines map[peer.ID]time.Time
	// leftOut counts the lines that were left out since the last line.
	leftOut uint64
}

// allow reports whether this peer gets a line now, and how many lines were left
// out since the last one. The number of peers does not count for a named peer.
func (l *lineLimit) allow(peerID peer.ID, named bool, now time.Time) (leftOut uint64, ok bool) {
	if len(l.lines) >= logPeers {
		for other, last := range l.lines {
			if now.Sub(last) >= logInterval {
				delete(l.lines, other)
			}
		}
	}
	last, seen := l.lines[peerID]
	recent := seen && now.Sub(last) < logInterval
	if recent || (!seen && !named && len(l.lines) >= logPeers) {
		l.leftOut++
		return 0, false
	}
	l.lines[peerID] = now
	leftOut, l.leftOut = l.leftOut, 0
	return leftOut, true
}

// logLine writes the line about a session or a negotiation check, unless the
// limit leaves it out. The caller must not hold Guard.mu, so a slow log does not
// hold up other handshakes.
func (g *Guard) logLine(limit *lineLimit, message string, peerID peer.ID, protocolID protocol.ID, reason, advice string) {
	// The operator has named the peers with a static pin. They always get their
	// line. Otherwise strangers could use up the lines and hide the one that
	// matters.
	named := advice == adviceStaticPin
	g.mu.Lock()
	leftOut, ok := limit.allow(peerID, named, time.Now())
	g.mu.Unlock()
	if !ok {
		return
	}
	g.log().Warn(message,
		"peer", peerID.String(),
		"protocol", string(protocolID),
		"reason", reason,
		"advice", advice,
		"left_out", leftOut)
}

// logStoreFull writes that the pin store is full when a session got no pin for
// that reason, at most once in storeFullInterval. The caller must not hold
// Guard.mu.
func (g *Guard) logStoreFull(events []picr.AuditEvent[peer.ID]) {
	if !hasKind(events, picr.StoreFull{}) {
		return
	}
	g.mu.Lock()
	due := g.storeFullDue(time.Now())
	pins := g.store.Len()
	g.mu.Unlock()
	if due {
		g.log().Warn(storeFullLine, "pins", pins, "advice", adviceStoreFull)
	}
}

// storeFullDue reports whether the line about a full pin store is due, and if so
// notes it as written. It belongs to Guard.mu.
func (g *Guard) storeFullDue(now time.Time) bool {
	if !g.lastStoreFull.IsZero() && now.Sub(g.lastStoreFull) < storeFullInterval {
		return false
	}
	g.lastStoreFull = now
	return true
}

// logUnseen writes that the guard cannot see the key exchange of an accepted
// session, once for each security protocol. Such sessions make no learned pin
// and are held against none, and nothing else in the log would say so. The caller
// must not hold Guard.mu.
func (g *Guard) logUnseen(protocolID protocol.ID, events []picr.AuditEvent[peer.ID]) {
	if !hasKind(events, picr.TransportUnobserved{}) {
		return
	}
	g.mu.Lock()
	due := !g.unseen[protocolID] && len(g.unseen) < unseenProtocols
	if due {
		g.unseen[protocolID] = true
	}
	g.mu.Unlock()
	if due {
		g.log().Warn(unseenLine, "protocol", string(protocolID), "advice", adviceUnseen)
	}
}

func hasKind(events []picr.AuditEvent[peer.ID], kind picr.EventKind) bool {
	return slices.ContainsFunc(events, func(event picr.AuditEvent[peer.ID]) bool {
		return event.Kind == kind
	})
}

// The texts are the same in the guards of all four languages.
const (
	refusedSession     = "picr: refused session"
	refusedNegotiation = "picr: refused negotiation check"
	weakerSession      = "picr: weaker session accepted"
	storeFullLine      = "picr: pin store is full"
	unseenLine         = "picr: cannot see the key exchange"

	noteUnobserved   = " (the transport cannot report its key exchange)"
	noteUnknownSuite = " (the suite is unknown)"
	noteUnguarded    = " (no guard wraps its security protocol)"

	adviceReset        = "if the peer changed on purpose, call Reset(peer)"
	adviceRegistry     = "add the suite to the registry if it is strong enough"
	adviceUnguarded    = "wrap every security protocol, and leave out those that do not prove who the peer is, such as plaintext"
	adviceStaticPin    = "a reset does not help against a static pin"
	adviceGlobalFloor  = "a reset does not help against the global floor"
	adviceUnknownSuite = "a reset does not help: the policy refuses unknown suites"
	adviceNegotiation  = "a reset does not help against a refused negotiation check"
	adviceCheckAbsent  = "update the peer or do not require the check"
	adviceAccepted     = "the default policy would refuse this session"
	adviceStoreFull    = "new peers get no pin: raise the capacity of the pin policy"
	adviceUnseen       = "no learned pin is made or checked for such sessions, see 'What the guard sees' in the README"
)

// describeRefusal gives the reason and the advice for a session that the pin
// store refused. Findings that the policy only logs are no reason. They can
// explain one: an unknown suite has level 0, whatever it is. So has a session
// without a guard, and a reset could let an attacker in there.
func describeRefusal(events []picr.AuditEvent[peer.ID]) (reason, advice string) {
	var refusing []picr.Finding
	note := ""
	for _, event := range events {
		switch kind := event.Kind.(type) {
		case picr.FindingEvent:
			if kind.Action == picr.ActionRefuse {
				refusing = append(refusing, kind.Finding)
			} else if kind.Finding == (picr.SuiteUnknown{}) {
				note = noteUnknownSuite
			}
		case picr.TransportUnobserved:
			note = noteUnobserved
		case picr.Unauthenticated:
			note = noteUnguarded
		}
	}
	advice = adviceReset
	if note == noteUnguarded {
		advice = adviceUnguarded
	}
	// The store reports its findings in this order. Of the first three the last
	// one counts, because it holds even if the others are solved.
	var reasons []string
	for _, finding := range refusing {
		switch finding := finding.(type) {
		case picr.SuiteUnknown:
			reasons = append(reasons, "the suite is unknown"+note)
			advice = adviceUnknownSuite
		case picr.BelowGlobalFloor:
			reasons = append(reasons, fmt.Sprintf("level %d is below the global floor %d%s", finding.Actual, finding.Floor, note))
			advice = adviceGlobalFloor
		case picr.BelowStaticPin:
			reasons = append(reasons, fmt.Sprintf("level %d is below the static pin %d%s", finding.Actual, finding.Pinned, note))
			advice = adviceStaticPin
		case picr.SuiteWeakened:
			reasons = append(reasons, belowLearnedPin(finding, note))
			if note == noteUnknownSuite && advice == adviceReset {
				advice = adviceRegistry
			}
		case picr.BindingLost:
			reasons = append(reasons, "the session has no binding, but earlier sessions had one")
		}
	}
	return strings.Join(reasons, "; "), advice
}

// describeWeaker gives the reason for the line about a session that the pin
// store accepted although it is below the learned pin. It is empty for any other
// session. The counters and the audit events have the findings of other kinds.
func describeWeaker(events []picr.AuditEvent[peer.ID]) (reason string) {
	note := ""
	for _, event := range events {
		if event.Kind == (picr.Unauthenticated{}) {
			note = noteUnguarded
		}
		kind, ok := event.Kind.(picr.FindingEvent)
		if !ok {
			continue
		}
		switch finding := kind.Finding.(type) {
		case picr.SuiteUnknown:
			note = noteUnknownSuite
		case picr.SuiteWeakened:
			reason = belowLearnedPin(finding, note)
		}
	}
	return reason
}

func belowLearnedPin(finding picr.SuiteWeakened, note string) string {
	return fmt.Sprintf("level %d is below the learned pin %d%s", finding.Actual, finding.Pinned, note)
}
