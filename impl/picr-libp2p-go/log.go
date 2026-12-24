package picrlibp2p

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	// A peer gets a line about a refusal at most once in this time.
	refusalLogInterval = 10 * time.Minute
	// Only so many peers get a line in that time. New identities are free, so
	// without a limit an attacker could fill the log.
	refusalLogPeers = 100
)

// WithLogger sends the log lines of the guard to logger. Without it they go to
// slog.Default().
//
// The guard writes a warning for a refused session, at most one per peer in 10
// minutes and for at most 100 peers in that time. Peers below their static pin
// do not count for the second limit. The guard also writes about problems with
// its pin file. Audit events and GuardStats have every refusal.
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

// refusalLog limits the lines about refused sessions. It belongs to Guard.mu.
type refusalLog struct {
	// lines has the time of the last line of each peer.
	lines map[peer.ID]time.Time
	// leftOut counts the refusals without a line since the last line.
	leftOut uint64
}

// allow reports whether a refusal of this peer gets a line now, and how many
// refusals got none since the last line. The number of peers does not count for
// a named peer.
func (l *refusalLog) allow(peerID peer.ID, named bool, now time.Time) (leftOut uint64, ok bool) {
	if len(l.lines) >= refusalLogPeers {
		for other, last := range l.lines {
			if now.Sub(last) >= refusalLogInterval {
				delete(l.lines, other)
			}
		}
	}
	last, seen := l.lines[peerID]
	recent := seen && now.Sub(last) < refusalLogInterval
	if recent || (!seen && !named && len(l.lines) >= refusalLogPeers) {
		l.leftOut++
		return 0, false
	}
	l.lines[peerID] = now
	leftOut, l.leftOut = l.leftOut, 0
	return leftOut, true
}

// logRefusal writes the line about a refused session or negotiation check. The
// caller must not hold Guard.mu, so a slow log does not hold up other handshakes.
func (g *Guard) logRefusal(message string, peerID peer.ID, protocolID protocol.ID, reason, advice string) {
	// The operator has named the peers with a static pin. They always get their
	// line. Otherwise strangers could use up the lines and hide the one that
	// matters.
	named := advice == adviceStaticPin
	g.mu.Lock()
	leftOut, ok := g.refusals.allow(peerID, named, time.Now())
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

// The texts are the same in the guards of all four languages.
const (
	refusedSession     = "picr: refused session"
	refusedNegotiation = "picr: refused negotiation check"

	noteUnobserved   = " (the transport cannot report its key exchange)"
	noteUnknownSuite = " (the suite is unknown)"

	adviceReset        = "if the peer changed on purpose, call Reset(peer)"
	adviceRegistry     = "add the suite to the registry if it is strong enough"
	adviceStaticPin    = "a reset does not help against a static pin"
	adviceGlobalFloor  = "a reset does not help against the global floor"
	adviceUnknownSuite = "a reset does not help: the policy refuses unknown suites"
	adviceNegotiation  = "a reset does not help against a refused negotiation check"
	adviceCheckAbsent  = "update the peer or do not require the check"
)

// describeRefusal gives the reason and the advice for a session that the pin
// store refused. Findings that the policy only logs are no reason. They can
// explain one: an unknown suite has level 0, whatever it is.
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
		}
	}
	advice = adviceReset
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
			reasons = append(reasons, fmt.Sprintf("level %d is below the learned pin %d%s", finding.Actual, finding.Pinned, note))
			if note == noteUnknownSuite && advice == adviceReset {
				advice = adviceRegistry
			}
		case picr.BindingLost:
			reasons = append(reasons, "the session has no binding, but earlier sessions had one")
		}
	}
	return strings.Join(reasons, "; "), advice
}
