package picrlibp2p

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

// DefaultAuditCapacity is the number of audit events held for the host
// before new events are dropped.
const DefaultAuditCapacity = 1024

type suiteReportKind uint8

const (
	suiteReportMissing suiteReportKind = iota
	suiteReportMeasured
	suiteReportUnobservable
)

// SuiteReport is the three-answer result of a suite mapper: the suite was
// measured, the transport measured no usable suite, or the transport can
// never tell. The zero value is SuiteMissing, the strict answer.
type SuiteReport struct {
	kind  suiteReportKind
	suite picr.SuiteID
}

// SuiteRan reports the suite measured for this session. The suite may be 0
// or otherwise absent from the registry; that is still evidence and can
// refuse a session against a learned pin.
func SuiteRan(suite picr.SuiteID) SuiteReport {
	return SuiteReport{kind: suiteReportMeasured, suite: suite}
}

// SuiteMissing reports that no usable suite was measured for a transport
// that can in principle report one. It is level 0 evidence, not
// unobservability. This is the zero value of SuiteReport.
func SuiteMissing() SuiteReport {
	return SuiteReport{kind: suiteReportMissing}
}

// SuiteUnobservable reports that this transport can never tell which suite
// ran. The session checks floors and static pins but neither reads nor
// writes the learned record.
func SuiteUnobservable() SuiteReport {
	return SuiteReport{kind: suiteReportUnobservable}
}

// Measured returns the suite and whether one was measured.
func (r SuiteReport) Measured() (picr.SuiteID, bool) {
	return r.suite, r.kind == suiteReportMeasured
}

// Unobservable reports whether the transport can never tell.
func (r SuiteReport) Unobservable() bool {
	return r.kind == suiteReportUnobservable
}

// SuiteMapper resolves the suite evidence of one secured connection. A
// custom mapper must report what actually ran. Reporting a stronger suite is
// pin store poisoning; reporting SuiteUnobservable for a measurable transport
// disables learned-pin enforcement for it.
type SuiteMapper func(protocolID protocol.ID, conn sec.SecureConn) SuiteReport

// QUICSuiteMapper resolves the suite evidence of one upgraded QUIC-family
// connection. A custom mapper must report what actually ran. Reporting a
// stronger suite is pin store poisoning; reporting SuiteUnobservable for a
// measurable transport disables learned-pin enforcement for it.
type QUICSuiteMapper func(conn network.Conn) SuiteReport

// DialAdvice is what a dialer should know before connecting to a peer.
type DialAdvice struct {
	// RequiredPQLevel is the lowest PQ level this peer may run at without
	// a level finding (BelowGlobalFloor, BelowStaticPin, SuiteWeakened).
	RequiredPQLevel uint8
	// BindingExpected reports whether this peer is expected to bind its
	// offers.
	BindingExpected bool
}

// TransportAuditKind is a transport-level state the pin store does not
// infer itself.
type TransportAuditKind uint8

const (
	// TransportAuditBindingAbsent means a BP-T handshake completed without
	// a remote picr_offer. This is the named BindingAbsent policy state of
	// spec/bp-t-noise.md section 6: visible, unbound, and distinct from a
	// learned-pin BindingLost finding.
	TransportAuditBindingAbsent TransportAuditKind = iota + 1
	// TransportAuditNegotiationAbsent means that the peer does not run the
	// negotiation check of spec/bp-c-libp2p.md.
	TransportAuditNegotiationAbsent
	// TransportAuditNegotiationRefused means that the negotiation check
	// refused the connection. TransportAuditEvent.Negotiation has the reason.
	TransportAuditNegotiationRefused
)

func (k TransportAuditKind) String() string {
	switch k {
	case TransportAuditBindingAbsent:
		return "BindingAbsent"
	case TransportAuditNegotiationAbsent:
		return "NegotiationAbsent"
	case TransportAuditNegotiationRefused:
		return "NegotiationRefused"
	default:
		return fmt.Sprintf("TransportAuditKind(%d)", uint8(k))
	}
}

// TransportAuditEvent is transport evidence outside the pin store's audit
// vocabulary. Suite is owned by the event; mutating it does not rewrite the
// guard or any other delivered event. Events of the negotiation check have no
// Suite.
type TransportAuditEvent struct {
	// Peer is the authenticated remote peer.
	Peer peer.ID
	// Protocol is the security protocol of the session.
	Protocol protocol.ID
	// Time is when it happened, on the clock of the guard.
	Time picr.Time
	// Suite is the suite that ran, or nil.
	Suite *picr.SuiteID
	// BindingVerified reports whether the offers of both peers were verified.
	BindingVerified bool
	// Kind says what happened.
	Kind TransportAuditKind
	// Negotiation is set only for TransportAuditNegotiationRefused.
	Negotiation *NegotiationError
}

// GuardStats has counters of what a guard has seen since it was made. One
// session can increase several of them. Unlike the audit events, they are never
// dropped.
type GuardStats struct {
	// Accepted counts sessions that the pin store accepted.
	Accepted uint64
	// Refused counts sessions that the pin store refused.
	Refused uint64
	// BelowGlobalFloor counts sessions below the global floor of the policy.
	BelowGlobalFloor uint64
	// BelowStaticPin counts sessions below the static pin of the peer.
	BelowStaticPin uint64
	// SuiteWeakened counts sessions below the learned level of the peer.
	SuiteWeakened uint64
	// SuiteUnknown counts sessions with a suite that the registry does not know,
	// or with none.
	SuiteUnknown uint64
	// BindingLost counts unbound sessions of peers that have bound their offers
	// before.
	BindingLost uint64
	// PostExpiryBelowPrior counts sessions below the level of an expired pin.
	PostExpiryBelowPrior uint64
	// PostExpiryBindingLost counts unbound sessions of peers that had bound
	// their offers before the pin expired.
	PostExpiryBindingLost uint64
	// TransportUnobserved counts sessions whose transport cannot report the
	// suite, accepted or refused. Such a session never changes a pin.
	TransportUnobserved uint64
	// StoreFull counts sessions that would have pinned a new peer when the store
	// was full. The next weaker session of such a peer is not noticed.
	StoreFull uint64
	// NegotiationVerified counts negotiation checks that passed. The check is in
	// spec/bp-c-libp2p.md.
	NegotiationVerified uint64
	// NegotiationAbsent counts connections that went on although the peer does
	// not run the negotiation check.
	NegotiationAbsent uint64
	// NegotiationRefused counts negotiation checks that refused the connection.
	// They are not in Refused, because the pin store never sees such a session. An
	// exchange that ends with a connection error is not counted at all.
	NegotiationRefused uint64
}

// Guard is shared access to the pin store used by every wrapped security
// transport. It is safe for concurrent use. The pin store key is peer.ID,
// which is itself a string type in go-libp2p.
//
// Audit events are exposed on bounded channels. When a channel is full, the
// oldest queued event is dropped and its drop counter increases, so the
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

	transportEvents        chan TransportAuditEvent
	droppedTransportEvents atomic.Uint64

	stats GuardStats

	// observed counts, for each mark, the sessions that the wrapped security
	// transport has judged and the gater has not seen yet.
	observed map[any]int
	// wrapsTLS is true once this guard has wrapped a TLS transport.
	wrapsTLS atomic.Bool

	// static has the static pins of the store, which gives none back. A session
	// without a guard is held against them.
	static map[peer.ID]uint8

	// logger is nil for slog.Default().
	logger *slog.Logger
	// Lines about accepted weaker sessions have a limit of their own, so they
	// never use up the line of a refusal.
	refusals, weaker lineLimit
	// lastStoreFull is when the guard last wrote that its pin store is full.
	lastStoreFull time.Time
	// unseen has the security protocols that got the line about a key exchange
	// that the guard cannot see.
	unseen map[protocol.ID]bool

	// file is nil without a pin file. It is set before the guard is shared.
	file *pinFile
}

// GuardOption configures a Guard at construction time.
type GuardOption func(*Guard) error

// WithRegistry uses a copy of a non-standard suite registry. Configure
// private use entries before constructing the guard rather than relabeling
// standard suites.
func WithRegistry(registry *picr.SuiteRegistry) GuardOption {
	return func(guard *Guard) error {
		if registry == nil {
			return errors.New("picr suite registry must not be nil")
		}
		copied := *registry
		guard.registry = &copied
		return nil
	}
}

// WithSuiteMapper uses a custom security protocol mapping. It is intended
// for private protocols and tests. The mapper must report the suite that
// actually ran, never the strongest suite that was offered. It must be safe
// for concurrent use.
//
// Only a missing suite for /tls/1.0.0 is unobservable. For any other
// protocol it is an unknown suite at level 0, so a live learned pin refuses
// the session by default.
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

// WithClock uses a custom clock. The clock should not move backwards while
// the guard runs. Calls through one guard are serialized by the guard mutex. It
// must not call back into the guard.
func WithClock(clock func() picr.Time) GuardOption {
	return func(guard *Guard) error {
		if clock == nil {
			return errors.New("picr clock must not be nil")
		}
		guard.clock = clock
		return nil
	}
}

// WithAuditCapacity sets the bounded pin-store and transport audit channel
// capacity. When either is full, its oldest queued event is dropped and
// counted by that stream's drop counter.
func WithAuditCapacity(capacity int) GuardOption {
	return func(guard *Guard) error {
		if capacity <= 0 {
			return fmt.Errorf("picr audit capacity must be above zero, got %d", capacity)
		}
		guard.events = make(chan picr.AuditEvent[peer.ID], capacity)
		guard.transportEvents = make(chan TransportAuditEvent, capacity)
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
		store:           store,
		registry:        picr.StandardRegistry(),
		mapper:          DefaultSuiteMapper,
		quicMapper:      DefaultQUICSuiteMapper,
		clock:           monotonicSystemClock(),
		events:          make(chan picr.AuditEvent[peer.ID], DefaultAuditCapacity),
		transportEvents: make(chan TransportAuditEvent, DefaultAuditCapacity),
		observed:        make(map[any]int),
		static:          make(map[peer.ID]uint8),
		refusals:        lineLimit{lines: make(map[peer.ID]time.Time)},
		weaker:          lineLimit{lines: make(map[peer.ID]time.Time)},
		unseen:          make(map[protocol.ID]bool),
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

// sessionMark identifies the handshake that made conn. The Noise and TLS
// handshakes of go-libp2p make a new public key object for every session, and
// the upgraded network.Conn returns the same object as the secure connection.
// A transport of your own may use one object for sessions that overlap, so the
// guard counts the marks.
//
// The mark is a weak pointer to that object. The address alone would not do: Go
// can give the address of a dead key to the key of another session before the
// cleanup of the dead one has run.
//
// The mark is nil for a key type that is not from go-libp2p. The gater then
// judges the session once more, as one that nothing has observed.
func sessionMark(conn network.ConnSecurity) any {
	switch key := conn.RemotePublicKey().(type) {
	case *crypto.Ed25519PublicKey:
		return weak.Make(key)
	case *crypto.Secp256k1PublicKey:
		return weak.Make(key)
	case *crypto.ECDSAPublicKey:
		return weak.Make(key)
	case *crypto.RsaPublicKey:
		return weak.Make(key)
	default:
		return nil
	}
}

// markObserved tells the gater that the wrapped security transport has judged
// this session. The mark stays until the gater takes it or the key is gone.
func (g *Guard) markObserved(conn sec.SecureConn) {
	mark := sessionMark(conn)
	if mark == nil {
		return
	}
	g.mu.Lock()
	g.observed[mark]++
	g.mu.Unlock()
	switch key := conn.RemotePublicKey().(type) {
	case *crypto.Ed25519PublicKey:
		runtime.AddCleanup(key, g.forgetObserved, mark)
	case *crypto.Secp256k1PublicKey:
		runtime.AddCleanup(key, g.forgetObserved, mark)
	case *crypto.ECDSAPublicKey:
		runtime.AddCleanup(key, g.forgetObserved, mark)
	case *crypto.RsaPublicKey:
		runtime.AddCleanup(key, g.forgetObserved, mark)
	}
}

func (g *Guard) forgetObserved(mark any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.observed, mark)
}

// takeObserved reports whether the wrapped security transport has judged this
// session, and uses up one mark.
func (g *Guard) takeObserved(conn network.Conn) bool {
	mark := sessionMark(conn)
	if mark == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	sessions := g.observed[mark]
	if sessions > 1 {
		g.observed[mark] = sessions - 1
	} else {
		delete(g.observed, mark)
	}
	return sessions > 0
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

// SetStaticPin configures that this peer must always run at least level. A
// session below it is always refused. Static pins never expire, survive Reset and
// are not in the pin file, so set them at every start. Level 0 takes one back.
func (g *Guard) SetStaticPin(peerID peer.ID, level uint8) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.store.SetStaticPin(peerID, level); err != nil {
		return err
	}
	if level == 0 {
		delete(g.static, peerID)
	} else {
		g.static[peerID] = level
	}
	return nil
}

// Reset forgets everything learned about this peer. Static pins are
// operator configuration and are left alone. The boolean is false when
// there was no record. A reset event is subject to the same bounded audit
// queue behavior as session events. With a pin file the reset is saved like any
// other change, or at once by Flush.
func (g *Guard) Reset(peerID peer.ID) (picr.AuditEvent[peer.ID], bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	event, ok := g.store.Reset(peerID, now)
	if ok {
		g.enqueueLocked([]picr.AuditEvent[peer.ID]{event})
		g.pinsChangedLocked(true)
	}
	// The next refusal or weaker session of this peer is news.
	delete(g.refusals.lines, peerID)
	delete(g.weaker.lines, peerID)
	return event, ok
}

// ExportPins returns a copy of all records, for a host that keeps them in its
// own storage. OpenGuard does it with a file. The copy can include stale records
// not yet removed by lazy expiry.
func (g *Guard) ExportPins() map[peer.ID]picr.Pin {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.store.Pins()
}

// RestorePin loads one persisted pin. Restoration trusts the storage it
// reads from, as in spec section 7.5. It returns false and changes nothing for
// a pin that no store could have, and for a peer.ID that is not a peer ID.
func (g *Guard) RestorePin(peerID peer.ID, pin picr.Pin) bool {
	// OpenGuard would refuse the whole file because of such a record.
	if _, ok := peerOfRecord(peerID.String()); !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.store.Restore(peerID, pin) {
		return false
	}
	g.pinsChangedLocked(true)
	return true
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

// TransportEvents returns the bounded transport-level audit channel.
// BP-T Noise uses it for the named BindingAbsent state, which is not a
// learned-pin BindingLost finding and therefore cannot be represented by
// the pin store event vocabulary. The negotiation check uses it for peers
// that do not run the check and for connections that it refused.
func (g *Guard) TransportEvents() <-chan TransportAuditEvent {
	return g.transportEvents
}

// DrainTransportEvents removes and returns every queued transport-level
// audit event. It never blocks, so events produced concurrently may remain
// queued.
func (g *Guard) DrainTransportEvents() []TransportAuditEvent {
	var out []TransportAuditEvent
	for {
		select {
		case event := <-g.transportEvents:
			out = append(out, event)
		default:
			return out
		}
	}
}

// DroppedTransportEvents returns how many transport-level audit events were
// dropped because their bounded channel was full.
func (g *Guard) DroppedTransportEvents() uint64 {
	return g.droppedTransportEvents.Load()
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
		case picr.StoreFull:
			s.StoreFull++
		}
	}
}

// sessionAt is what a host knows about a session. The guard adds the time while
// it holds its lock, so that sessions reach the store in the order of their
// times.
type sessionAt func(now picr.Time) picr.Session

func boundSession(binding picr.VerifiedBinding) sessionAt {
	return func(now picr.Time) picr.Session { return picr.SessionBound(now, binding) }
}

// session is a sessionAt for the answer of a mapper.
func (r SuiteReport) session(now picr.Time) picr.Session {
	if r.Unobservable() {
		return picr.SessionUnobservable(now)
	}
	return picr.SessionUnbound(now, suitePointer(r.Measured()))
}

// observe judges a connection that a wrapped security transport has secured.
func (g *Guard) observe(conn sec.SecureConn, protocolID protocol.ID) picr.Outcome[peer.ID] {
	var session sessionAt
	bindingAbsent := false
	if reporter, ok := conn.(bindingReporter); ok {
		if binding := reporter.verifiedBinding(); binding != (picr.VerifiedBinding{}) {
			return g.observeSession(conn.RemotePeer(), protocolID, boundSession(binding), false)
		}
		if suite, known := reporter.validatedSuite(); known {
			session = SuiteRan(suite).session
		}
		bindingAbsent = reporter.bindingOfferAbsent()
	}
	if session == nil {
		session = g.mapper(protocolID, conn).session
	}
	return g.observeSession(conn.RemotePeer(), protocolID, session, bindingAbsent)
}

// observeUpgraded judges a connection that no wrapped security transport has
// judged. A direct QUIC or WebTransport connection reports its TLS group. Any
// other connection shows at most the name of its security protocol.
func (g *Guard) observeUpgraded(conn network.Conn) picr.Outcome[peer.ID] {
	peerID, name := conn.RemotePeer(), protocolName(conn)
	if directQUICFamilyConn(conn) {
		return g.observeSession(peerID, name, g.quicMapper(conn).session, false)
	}
	report := g.unwrappedSuite(conn)
	if report == SuiteMissing() {
		return g.observeUnguarded(peerID, name)
	}
	return g.observeSession(peerID, name, report.session, false)
}

// unwrappedSuite is what the name of a security protocol says when no guard has
// judged the session. SuiteMissing means that a protocol ran which nobody knows.
// An attacker who changes the negotiation can lead to such a protocol, and to
// Noise, so neither may pass as unobservable.
func (g *Guard) unwrappedSuite(conn network.Conn) SuiteReport {
	state := conn.ConnState()
	switch {
	case conn.RemotePublicKey() != nil && sessionMark(conn) == nil:
		// A key type that is not from go-libp2p has no mark, so this guard may
		// have judged the session already.
		return SuiteUnobservable()
	case state.Security != "":
		// TLS is unobservable here, because its group does not show.
		return DefaultSuiteMapper(state.Security, nil)
	case state.Transport == relayedTransport && g.wrapsTLS.Load():
		// go-libp2p hides the protocol of a relayed connection from the peer
		// that dialed it. It was not TLS, which this guard judges itself.
		return SuiteMissing()
	default:
		return SuiteUnobservable()
	}
}

// observeUnguarded judges a session of a security protocol that no guard wraps
// and that DefaultSuiteMapper does not know, such as plaintext. Nobody can say
// whether it proves who the peer is, and go-libp2p hands it on as the peer that
// it claims. So it is held against the pins of that peer as a session of level 0
// without a binding, and it changes nothing (spec section 7.6).
func (g *Guard) observeUnguarded(peerID peer.ID, protocolID protocol.ID) picr.Outcome[peer.ID] {
	outcome := g.judgeUnguarded(peerID)
	g.logOutcome(peerID, protocolID, outcome)
	return outcome
}

func (g *Guard) judgeUnguarded(peerID peer.ID) picr.Outcome[peer.ID] {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	outcome := g.store.ObserveUnauthenticated(peerID, picr.SessionUnbound(now, nil), g.registry)
	flag := func(finding picr.Finding, action picr.Action) {
		if action == picr.ActionRefuse {
			outcome.Verdict = picr.VerdictRefuse
		}
		outcome.Events = append(outcome.Events, picr.AuditEvent[peer.ID]{
			Peer: peerID,
			Time: now,
			Kind: picr.FindingEvent{Finding: finding, Action: action},
		})
	}
	policy := g.store.Policy()
	pin, _ := g.store.Pin(peerID, now)
	if level := g.static[peerID]; level > 0 {
		flag(picr.BelowStaticPin{Pinned: level}, picr.ActionRefuse)
	}
	if pin.Level > 0 {
		flag(picr.SuiteWeakened{Pinned: pin.Level}, policy.OnWeakened)
	}
	if pin.Binding {
		flag(picr.BindingLost{}, policy.OnBindingLost)
	}
	g.stats.record(outcome)
	g.enqueueLocked(outcome.Events)
	return outcome
}

// protocolName is the security protocol of a connection for the log. QUIC,
// WebTransport and WebRTC have none, so their own name stands for it. go-libp2p
// hides the protocol of a relayed connection from the peer that dialed it.
func protocolName(conn network.Conn) protocol.ID {
	state := conn.ConnState()
	switch {
	case state.Security != "":
		return state.Security
	case state.Transport == relayedTransport:
		return "unknown"
	case state.Transport != "":
		return protocol.ID(state.Transport)
	default:
		return "native"
	}
}

func (g *Guard) observeSession(peerID peer.ID, protocolID protocol.ID, at sessionAt, bindingAbsent bool) picr.Outcome[peer.ID] {
	outcome := g.judgeSession(peerID, protocolID, at, bindingAbsent)
	g.logOutcome(peerID, protocolID, outcome)
	return outcome
}

func (g *Guard) logOutcome(peerID peer.ID, protocolID protocol.ID, outcome picr.Outcome[peer.ID]) {
	g.logStoreFull(outcome.Events)
	if outcome.Verdict == picr.VerdictRefuse {
		reason, advice := describeRefusal(outcome.Events)
		g.logLine(&g.refusals, refusedSession, peerID, protocolID, reason, advice)
		return
	}
	g.logUnseen(protocolID, outcome.Events)
	if reason := describeWeaker(outcome.Events); reason != "" {
		g.logLine(&g.weaker, weakerSession, peerID, protocolID, reason, adviceAccepted)
	}
}

func (g *Guard) judgeSession(peerID peer.ID, protocolID protocol.ID, at sessionAt, bindingAbsent bool) picr.Outcome[peer.ID] {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	session := at(now)
	before, _ := g.store.Pin(peerID, now)
	// All these transports authenticate the peer. Transport asks for that.
	outcome := g.store.Observe(peerID, session, g.registry)
	g.noteOutcomeLocked(peerID, before, outcome, now)
	if bindingAbsent {
		g.enqueueTransportAuditLocked(TransportAuditEvent{
			Peer:            peerID,
			Protocol:        protocolID,
			Time:            now,
			Suite:           suitePointer(session.Suite()),
			BindingVerified: session.BindingVerified(),
			Kind:            TransportAuditBindingAbsent,
		})
	}
	g.stats.record(outcome)
	g.enqueueLocked(outcome.Events)
	return outcome
}

// recordNegotiation counts one result of the negotiation check and reports it
// on the transport audit channel. Errors other than NegotiationError are
// connection failures, which are neither.
func (g *Guard) recordNegotiation(peerID peer.ID, protocolID protocol.ID, verified bool, err error) {
	var refused *NegotiationError
	if err != nil && !errors.As(err, &refused) {
		return
	}
	if refused != nil {
		// This runs after the unlock below.
		advice := adviceNegotiation
		if refused.Kind == NegotiationAbsent {
			advice = adviceCheckAbsent
		}
		defer g.logLine(&g.refusals, refusedNegotiation, peerID, protocolID, refused.reason(), advice)
	}
	event := TransportAuditEvent{Peer: peerID, Protocol: protocolID}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case refused != nil:
		g.stats.NegotiationRefused++
		copied := *refused
		event.Kind, event.Negotiation = TransportAuditNegotiationRefused, &copied
	case verified:
		g.stats.NegotiationVerified++
		return
	default:
		g.stats.NegotiationAbsent++
		event.Kind = TransportAuditNegotiationAbsent
	}
	event.Time = g.now()
	g.enqueueTransportAuditLocked(event)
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
		event = cloneAuditEvent(event)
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

func (g *Guard) enqueueTransportAuditLocked(event TransportAuditEvent) {
	for {
		select {
		case g.transportEvents <- event:
			return
		default:
			select {
			case <-g.transportEvents:
				g.droppedTransportEvents.Add(1)
			default:
			}
		}
	}
}

func cloneSuiteID(suite *picr.SuiteID) *picr.SuiteID {
	if suite == nil {
		return nil
	}
	value := *suite
	return &value
}

func cloneAuditEvent(event picr.AuditEvent[peer.ID]) picr.AuditEvent[peer.ID] {
	event.Suite = cloneSuiteID(event.Suite)
	return event
}

func (g *Guard) now() picr.Time {
	return g.clock()
}

func monotonicSystemClock() func() picr.Time {
	return monotonicClock(func() int64 { return time.Now().Unix() })
}

// monotonicClock repeats the latest time while read goes back.
func monotonicClock(read func() int64) func() picr.Time {
	var last atomic.Uint64
	return func() picr.Time {
		var current uint64
		if now := read(); now > 0 {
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
