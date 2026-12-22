package picrlibp2p

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

// DefaultAuditCapacity is the number of audit events held for the host
// before new events are dropped.
const DefaultAuditCapacity = 1024

// SuiteMapper resolves the suite that actually ran on one secured
// connection. The boolean is false when the protocol or connection cannot
// report a suite. A custom mapper must report what actually ran. Reporting
// a stronger suite is pin store poisoning.
type SuiteMapper func(protocolID protocol.ID, conn sec.SecureConn) (picr.SuiteID, bool)

// QUICSuiteMapper resolves the suite that actually ran on one upgraded
// QUIC-family connection. The boolean is false when the connection cannot
// report a suite. A custom mapper must report what actually ran. Reporting
// a stronger suite is pin store poisoning.
type QUICSuiteMapper func(conn network.Conn) (picr.SuiteID, bool)

// DialAdvice is what a dialer should know before connecting to a peer.
type DialAdvice struct {
	// RequiredPQLevel is the lowest PQ level this peer may run at without
	// a level finding (BelowGlobalFloor, BelowStaticPin, SuiteWeakened).
	RequiredPQLevel uint8
	// BindingExpected reports whether this peer is expected to bind its
	// offers.
	BindingExpected bool
}

// GuardStats counts session verdicts and findings seen by a guard. Accepted
// and Refused count sessions. Each finding field counts finding events, so
// one session can increase several fields. TransportUnobserved counts
// sessions whose transport could not report a suite, whether they were
// accepted or refused; such a session never touches the learned record.
// Stats are not audit events and are never dropped.
type GuardStats struct {
	Accepted              uint64
	Refused               uint64
	BelowGlobalFloor      uint64
	BelowStaticPin        uint64
	SuiteWeakened         uint64
	SuiteUnknown          uint64
	BindingLost           uint64
	PostExpiryBelowPrior  uint64
	PostExpiryBindingLost uint64
	TransportUnobserved   uint64
}

// Guard is shared access to the pin store used by every wrapped security
// transport. It is safe for concurrent use. The pin store key is peer.ID,
// which is itself a string type in go-libp2p.
//
// Audit events are exposed on a bounded channel. When the channel is full,
// the oldest queued event is dropped and DroppedEvents increases, so the
// newest events are kept. The refusal decision does not wait for a consumer.
type Guard struct {
	mu         sync.Mutex
	store      *picr.PinStore[peer.ID]
	registry   *picr.SuiteRegistry
	mapper     SuiteMapper
	quicMapper QUICSuiteMapper
	clock      func() picr.Time

	events        chan picr.AuditEvent[peer.ID]
	droppedEvents atomic.Uint64
	stats         GuardStats
}

// GuardOption configures a Guard at construction time.
type GuardOption func(*Guard) error

// WithRegistry uses a non-standard suite registry. Configure private use
// entries in the registry rather than relabeling standard suites.
func WithRegistry(registry *picr.SuiteRegistry) GuardOption {
	return func(guard *Guard) error {
		if registry == nil {
			return errors.New("picr suite registry must not be nil")
		}
		guard.registry = registry
		return nil
	}
}

// WithSuiteMapper uses a custom security protocol mapping. It is intended
// for private protocols and tests. The mapper must report the suite that
// actually ran, never the strongest suite that was offered. It must be safe
// for concurrent use.
func WithSuiteMapper(mapper SuiteMapper) GuardOption {
	return func(guard *Guard) error {
		if mapper == nil {
			return errors.New("picr suite mapper must not be nil")
		}
		guard.mapper = mapper
		return nil
	}
}

// WithQUICSuiteMapper uses a custom QUIC-family suite mapping. It is
// intended for private TLS groups and tests. The mapper must report the
// suite that actually ran, never the strongest suite that was offered. It
// must be safe for concurrent use.
func WithQUICSuiteMapper(mapper QUICSuiteMapper) GuardOption {
	return func(guard *Guard) error {
		if mapper == nil {
			return errors.New("picr QUIC suite mapper must not be nil")
		}
		guard.quicMapper = mapper
		return nil
	}
}

// WithClock uses a custom clock. The clock must not move backwards,
// including across restarts when pins are persisted. Calls through one
// guard are serialized by the guard mutex. It must not call back into
// the guard.
func WithClock(clock func() picr.Time) GuardOption {
	return func(guard *Guard) error {
		if clock == nil {
			return errors.New("picr clock must not be nil")
		}
		guard.clock = clock
		return nil
	}
}

// WithAuditCapacity sets the bounded audit channel capacity. When it is
// full, the oldest queued event is dropped and counted by DroppedEvents.
func WithAuditCapacity(capacity int) GuardOption {
	return func(guard *Guard) error {
		if capacity <= 0 {
			return fmt.Errorf("picr audit capacity must be above zero, got %d", capacity)
		}
		guard.events = make(chan picr.AuditEvent[peer.ID], capacity)
		return nil
	}
}

// NewGuard creates a guard with the standard registry, the default
// go-libp2p protocol mapping, and a system-time clock that does not move
// backwards within this process.
func NewGuard(policy picr.PinPolicy, options ...GuardOption) (*Guard, error) {
	store, err := picr.NewPinStore[peer.ID](policy)
	if err != nil {
		return nil, err
	}
	guard := &Guard{
		store:      store,
		registry:   picr.StandardRegistry(),
		mapper:     DefaultSuiteMapper,
		quicMapper: DefaultQUICSuiteMapper,
		clock:      monotonicSystemClock(),
		events:     make(chan picr.AuditEvent[peer.ID], DefaultAuditCapacity),
	}
	for _, option := range options {
		if option == nil {
			continue
		}
		if err := option(guard); err != nil {
			return nil, err
		}
	}
	return guard, nil
}

// BeforeDial queries the store before dialing, as in spec section 7.4.
func (g *Guard) BeforeDial(peerID peer.ID) DialAdvice {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	return DialAdvice{
		RequiredPQLevel: g.store.RequiredPQLevel(peerID, now),
		BindingExpected: g.store.BindingExpected(peerID, now),
	}
}

// RequiredPQLevel is the lowest PQ level this peer may run at without a level
// finding. It is a passthrough to the guarded pin store.
func (g *Guard) RequiredPQLevel(peerID peer.ID) uint8 {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	return g.store.RequiredPQLevel(peerID, now)
}

// BindingExpected reports whether this peer is expected to bind its offer.
// It is a passthrough to the guarded pin store.
func (g *Guard) BindingExpected(peerID peer.ID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	return g.store.BindingExpected(peerID, now)
}

// Pin returns the live pin for this peer, if any.
func (g *Guard) Pin(peerID peer.ID) (picr.Pin, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	return g.store.Pin(peerID, now)
}

// SetStaticPin configures that this peer must always run at least level.
// A violation always refuses. Static pins never expire and survive Reset.
func (g *Guard) SetStaticPin(peerID peer.ID, level uint8) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.store.SetStaticPin(peerID, level)
}

// Reset forgets everything learned about this peer. Static pins are
// operator configuration and are left alone. The boolean is false when
// there was no record. A reset event is subject to the same bounded audit
// queue behavior as session events.
func (g *Guard) Reset(peerID peer.ID) (picr.AuditEvent[peer.ID], bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	event, ok := g.store.Reset(peerID, now)
	if ok {
		g.enqueueLocked([]picr.AuditEvent[peer.ID]{event})
	}
	return event, ok
}

// ExportPins returns a copy of all records for persistence across
// restarts. It can include stale records not yet removed by lazy expiry.
func (g *Guard) ExportPins() map[peer.ID]picr.Pin {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.store.Pins()
}

// RestorePin loads one persisted pin. Restoration trusts the storage it
// reads from, as in spec section 7.5.
func (g *Guard) RestorePin(peerID peer.ID, pin picr.Pin) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	return g.store.Restore(peerID, pin, now)
}

// Events returns the bounded audit event channel. Events are in store
// observation order, but a full channel drops the oldest queued event.
func (g *Guard) Events() <-chan picr.AuditEvent[peer.ID] {
	return g.events
}

// DrainEvents removes and returns every audit event currently queued. It
// never blocks, so events produced concurrently may remain queued.
func (g *Guard) DrainEvents() []picr.AuditEvent[peer.ID] {
	var out []picr.AuditEvent[peer.ID]
	for {
		select {
		case event := <-g.events:
			out = append(out, event)
		default:
			return out
		}
	}
}

// DroppedEvents returns how many audit events were dropped because the
// bounded channel was full. It counts evictions of the oldest queued event
// and is cumulative: draining the channel does not reset it.
func (g *Guard) DroppedEvents() uint64 {
	return g.droppedEvents.Load()
}

// Stats returns a copy of the session and finding counters. The copy is
// taken under the guard mutex, so all fields describe the same set of
// observed sessions. Counting never changes a verdict.
func (g *Guard) Stats() GuardStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}

func (s *GuardStats) record(outcome picr.Outcome[peer.ID]) {
	if outcome.Verdict == picr.VerdictRefuse {
		s.Refused++
	} else {
		s.Accepted++
	}
	for _, event := range outcome.Events {
		switch kind := event.Kind.(type) {
		case picr.FindingEvent:
			switch kind.Finding.(type) {
			case picr.BelowGlobalFloor:
				s.BelowGlobalFloor++
			case picr.BelowStaticPin:
				s.BelowStaticPin++
			case picr.SuiteWeakened:
				s.SuiteWeakened++
			case picr.SuiteUnknown:
				s.SuiteUnknown++
			case picr.BindingLost:
				s.BindingLost++
			case picr.PostExpiryBelowPrior:
				s.PostExpiryBelowPrior++
			case picr.PostExpiryBindingLost:
				s.PostExpiryBindingLost++
			}
		case picr.TransportUnobserved:
			s.TransportUnobserved++
		}
	}
}

func (g *Guard) observe(conn sec.SecureConn, protocolID protocol.ID) picr.Outcome[peer.ID] {
	return g.observeBinding(conn, protocolID, false)
}

// observeBinding is observe for a session whose binding result the caller
// has decided. bindingVerified must be true only when the offers were
// verified with picr.Verify (bind.go). The plain transports pass false.
func (g *Guard) observeBinding(conn sec.SecureConn, protocolID protocol.ID, bindingVerified bool) picr.Outcome[peer.ID] {
	suite, known := g.mapper(protocolID, conn)
	return g.observeBindingSuite(conn, protocolID, bindingVerified, suite, known)
}

func (g *Guard) observeBindingSuite(conn sec.SecureConn, protocolID protocol.ID, bindingVerified bool, suite picr.SuiteID, known bool) picr.Outcome[peer.ID] {
	unobservable := !known && groupUnobservable(protocolID)
	return g.observeSession(conn.RemotePeer(), suitePointer(suite, known), unobservable, bindingVerified)
}

func (g *Guard) observeQUIC(conn network.Conn) picr.Outcome[peer.ID] {
	suite, known := g.quicMapper(conn)
	// QUIC-family connections always negotiate a TLS group, so a mapper that
	// reports none cannot tell which group ran.
	return g.observeSession(conn.RemotePeer(), suitePointer(suite, known), !known, false)
}

func (g *Guard) observeSession(peerID peer.ID, suite *picr.SuiteID, unobservable, bindingVerified bool) picr.Outcome[peer.ID] {
	g.mu.Lock()
	defer g.mu.Unlock()
	session := picr.Session{
		Time:                  g.now(),
		IdentityAuthenticated: true,
		Suite:                 suite,
		Unobservable:          unobservable,
		// Only the BP-T Noise profile sets this, after picr.Verify passes.
		// The other transports carry no PICR offer, so they pass false.
		BindingVerified: bindingVerified,
	}
	outcome := g.store.Observe(peerID, session, g.registry)
	g.stats.record(outcome)
	g.enqueueLocked(outcome.Events)
	return outcome
}

func suitePointer(suite picr.SuiteID, known bool) *picr.SuiteID {
	if !known {
		return nil
	}
	return &suite
}

// enqueueLocked queues events in order. When the channel is full, the
// oldest queued event is discarded and counted so the newest events survive.
// It is called with g.mu held, so this is the only producer and the loop
// terminates once the consumer has made room.
func (g *Guard) enqueueLocked(events []picr.AuditEvent[peer.ID]) {
	for _, event := range events {
		for {
			select {
			case g.events <- event:
			default:
				select {
				case <-g.events:
					g.droppedEvents.Add(1)
				default:
				}
				continue
			}
			break
		}
	}
}

func (g *Guard) now() picr.Time {
	return g.clock()
}

func monotonicSystemClock() func() picr.Time {
	var last atomic.Uint64
	return func() picr.Time {
		now := time.Now().Unix()
		var current uint64
		if now > 0 {
			current = uint64(now)
		}
		for {
			previous := last.Load()
			if current <= previous {
				return previous
			}
			if last.CompareAndSwap(previous, current) {
				return current
			}
		}
	}
}
