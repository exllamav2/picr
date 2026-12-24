package picrlibp2p

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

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
	Peer            peer.ID
	Protocol        protocol.ID
	Time            picr.Time
	Suite           *picr.SuiteID
	BindingVerified bool
	Kind            TransportAuditKind
	// Negotiation is set only for TransportAuditNegotiationRefused.
	Negotiation *NegotiationError
}

// GuardStats counts session verdicts and findings seen by a guard. Accepted
// and Refused count sessions. Each finding field counts finding events, so
// one session can increase several fields. TransportUnobserved counts
// sessions whose transport could not report a suite, whether they were
// accepted or refused; such a session never touches the learned record.
//
// The Negotiation fields count the results of the negotiation check of
// spec/bp-c-libp2p.md. A refused check is not in Refused, because the pin store
// never sees that session. An exchange that ends with a connection error is not
// counted.
//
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
	NegotiationVerified   uint64
	NegotiationAbsent     uint64
	NegotiationRefused    uint64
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

	// observedKeys marks handshakes already observed by a wrapped security
	// transport. network.Conn returns the same remote public key object that
	// its secure connection returned, so the gater can use that object identity
	// to avoid a second observation. Entries are removed when the gater takes
	// them, or later by a cleanup attached to the key object when the connection
	// is garbage-collected without reaching the gater. The token prevents a
	// stale cleanup or a recycled address from erasing or reusing a newer mark.
	observedKeys      map[observedKey]uint64
	nextObservedToken atomic.Uint64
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
		observedKeys:    make(map[observedKey]uint64),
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

type observedKey struct {
	keyType reflect.Type
	ptr     uintptr
}

type observedKeyCleanup struct {
	guard *Guard
	key   observedKey
	token uint64
}

func cleanupObservedKey(arg observedKeyCleanup) {
	arg.guard.mu.Lock()
	if arg.guard.observedKeys[arg.key] == arg.token {
		delete(arg.guard.observedKeys, arg.key)
	}
	arg.guard.mu.Unlock()
}

func publicKeyObservationKey(key crypto.PubKey) (observedKey, bool) {
	if key == nil {
		return observedKey{}, false
	}
	value := reflect.ValueOf(key)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return observedKey{}, false
	}
	return observedKey{keyType: value.Type(), ptr: value.Pointer()}, true
}

// markObserved records that the wrapped security upgrade has already judged
// the connection that owns conn's remote public key object. go-libp2p keeps
// that object in the upgraded network.Conn, so the gater can consume the mark
// without knowing which transport or relay path carried the connection.
//
// The key object is a fresh pointer in the standard Noise and TLS handshakes.
// runtime.AddCleanup supports the standard libp2p public-key implementations
// without replacing any cleanup the key type may already have. An unknown key
// implementation can still be marked and taken; if the connection never reaches
// this guard's gater its entry lasts until process exit. Custom key types in
// go-libp2p use the same small set of protobuf key types, so this fallback is
// not part of the standard transport path.
func (g *Guard) markObserved(conn sec.SecureConn) {
	if conn == nil {
		return
	}
	publicKey := conn.RemotePublicKey()
	key, ok := publicKeyObservationKey(publicKey)
	if !ok {
		return
	}
	token := g.nextObservedToken.Add(1)
	g.mu.Lock()
	g.observedKeys[key] = token
	g.mu.Unlock()

	arg := observedKeyCleanup{guard: g, key: key, token: token}
	switch key := publicKey.(type) {
	case *crypto.Ed25519PublicKey:
		runtime.AddCleanup(key, cleanupObservedKey, arg)
	case *crypto.RsaPublicKey:
		runtime.AddCleanup(key, cleanupObservedKey, arg)
	case *crypto.ECDSAPublicKey:
		runtime.AddCleanup(key, cleanupObservedKey, arg)
	case *crypto.Secp256k1PublicKey:
		runtime.AddCleanup(key, cleanupObservedKey, arg)
	}
}

// takeObserved consumes the wrapped-upgrade mark of conn. It is atomic under
// the guard mutex, so two gater calls cannot both consume one mark.
func (g *Guard) takeObserved(conn network.Conn) bool {
	if conn == nil {
		return false
	}
	key, ok := publicKeyObservationKey(conn.RemotePublicKey())
	if !ok {
		return false
	}
	g.mu.Lock()
	_, found := g.observedKeys[key]
	if found {
		delete(g.observedKeys, key)
	}
	g.mu.Unlock()
	return found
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
	return g.observeBindingReport(conn, protocolID, bindingVerified, g.mapper(protocolID, conn))
}

func (g *Guard) observeBindingReport(conn sec.SecureConn, protocolID protocol.ID, bindingVerified bool, report SuiteReport) picr.Outcome[peer.ID] {
	suite, measured := report.Measured()
	absent := false
	if reporter, ok := conn.(bindingAbsentReporter); ok {
		absent = reporter.bindingOfferAbsent()
	}
	return g.observeSession(conn.RemotePeer(), protocolID, suitePointer(suite, measured), report.Unobservable(), bindingVerified, absent)
}

// observeUpgraded judges one network connection that no wrapped security
// upgrade reported. Direct QUIC-family connections can expose their negotiated
// TLS group. Every other transport is unobservable at this hook, because its
// security evidence is either internal to the transport or no longer exposed
// after the upgrade finished.
func (g *Guard) observeUpgraded(conn network.Conn) picr.Outcome[peer.ID] {
	if directQUICFamilyConn(conn) {
		report := g.quicMapper(conn)
		suite, measured := report.Measured()
		return g.observeSession(conn.RemotePeer(), "", suitePointer(suite, measured), report.Unobservable(), false, false)
	}
	return g.observeSession(conn.RemotePeer(), "", nil, true, false, false)
}

func (g *Guard) observeSession(peerID peer.ID, protocolID protocol.ID, suite *picr.SuiteID, unobservable, bindingVerified, bindingAbsent bool) picr.Outcome[peer.ID] {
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
	if bindingAbsent {
		g.enqueueTransportAuditLocked(TransportAuditEvent{
			Peer:            peerID,
			Protocol:        protocolID,
			Time:            session.Time,
			Suite:           cloneSuiteID(session.Suite),
			BindingVerified: session.BindingVerified,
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
	event := TransportAuditEvent{Peer: peerID, Protocol: protocolID}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case refused != nil:
		g.stats.NegotiationRefused++
		reason := *refused
		event.Kind, event.Negotiation = TransportAuditNegotiationRefused, &reason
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
