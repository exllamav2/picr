package picr

import (
	"math"
	"reflect"
)

// Time is seconds on the host's clock. It is an alias for uint64,
// matching the Rust type alias.
type Time = uint64

// Day is one day in seconds.
const Day Time = 86_400

// Action is what the store does with a finding. The zero value is
// ActionUnset, not a usable action, so an omitted policy field cannot
// silently mean log-only operation.
type Action int

const (
	ActionUnset Action = iota
	ActionLog
	ActionRefuse
)

func (a Action) String() string {
	switch a {
	case ActionUnset:
		return "Unset"
	case ActionLog:
		return "Log"
	case ActionRefuse:
		return "Refuse"
	default:
		return "InvalidAction"
	}
}

func validAction(action Action) bool {
	return action == ActionLog || action == ActionRefuse
}

// Verdict is whether the session may proceed.
type Verdict int

const (
	VerdictAccept Verdict = iota
	VerdictRefuse
)

func (v Verdict) String() string {
	switch v {
	case VerdictAccept:
		return "Accept"
	case VerdictRefuse:
		return "Refuse"
	default:
		return "InvalidVerdict"
	}
}

// PinPolicy configures a PinStore.
type PinPolicy struct {
	// GlobalMinPQLevel is never accepted below this level, from anyone.
	// Zero means no global floor. A violation always refuses.
	GlobalMinPQLevel uint8
	// OnWeakened applies when a live pin says the peer reached a higher
	// level than this session, bound or not.
	OnWeakened Action
	// OnBindingLost applies when a live pin says the peer has bound its
	// offer before, and this time it did not.
	OnBindingLost Action
	// OnUnknownSuite applies when the transport ran a suite the registry
	// does not know, or could not report which suite ran.
	OnUnknownSuite Action
	// MaxAge is how long a pin may go unrefreshed before it expires.
	MaxAge Time
	// Capacity is the maximum number of records held. Live pins are never
	// evicted; new peers are simply not pinned when the store remains full.
	Capacity int
}

// DefaultPinPolicy returns the reference defaults: refusal for a live
// pinned-peer weakening, logging for unknown-suite and binding-loss
// findings, a 180 day pin lifetime, and 100,000 records.
func DefaultPinPolicy() PinPolicy {
	return PinPolicy{
		GlobalMinPQLevel: 0,
		OnWeakened:       ActionRefuse,
		OnBindingLost:    ActionLog,
		OnUnknownSuite:   ActionLog,
		MaxAge:           180 * Day,
		Capacity:         100_000,
	}
}

// EnforcePolicy returns the enforcing posture. It is exactly the reference
// default: live pinned-peer weakening refuses, while unknown-suite and
// binding-loss findings are logged. Refusing those broader findings is a
// separate deliberate opt-in because they can describe transport visibility
// or mixed migration rather than measured weakness.
func EnforcePolicy() PinPolicy {
	return DefaultPinPolicy()
}

// ReportOnlyPolicy returns an explicit measurement posture: every
// configurable finding is logged and the session is allowed to proceed.
// Global floors and static pins still refuse.
func ReportOnlyPolicy() PinPolicy {
	policy := DefaultPinPolicy()
	policy.OnWeakened = ActionLog
	policy.OnBindingLost = ActionLog
	policy.OnUnknownSuite = ActionLog
	return policy
}

// Validate checks the policy configuration.
func (p PinPolicy) Validate() error {
	if !validAction(p.OnWeakened) {
		return &InvalidActionError{Field: "on_weakened", Action: p.OnWeakened}
	}
	if !validAction(p.OnBindingLost) {
		return &InvalidActionError{Field: "on_binding_lost", Action: p.OnBindingLost}
	}
	if !validAction(p.OnUnknownSuite) {
		return &InvalidActionError{Field: "on_unknown_suite", Action: p.OnUnknownSuite}
	}
	if p.GlobalMinPQLevel > MaxPQLevel {
		return &GlobalMinAboveMaxError{Level: p.GlobalMinPQLevel}
	}
	if p.MaxAge == 0 {
		return &ZeroMaxAgeError{}
	}
	if p.Capacity <= 0 {
		return &ZeroCapacityError{}
	}
	return nil
}

// Session is what the transport reports about one completed handshake.
// Every field is a security assertion by the host.
type Session struct {
	Time Time
	// IdentityAuthenticated records whether the transport proved the peer
	// identity this session is keyed under.
	IdentityAuthenticated bool
	// Suite is the suite that actually ran, or nil if the session reported
	// none. A transport class that can never report a suite must set
	// Unobservable instead of leaving Suite nil.
	Suite *SuiteID
	// BindingVerified records that both offers were carried in the
	// authenticated transcript and Verify passed. Set it from Verify's
	// result, never from the mere presence of an offer.
	BindingVerified bool
	// Unobservable records that the transport cannot tell which suite ran
	// for this class of session. It is a statement about the host's
	// transport, not about the peer. An unobservable session ignores Suite
	// and BindingVerified, and it neither reads nor writes the peer's
	// learned record (spec section 7.2 rule 8).
	//
	// Go silently drops Suite and BindingVerified when Unobservable is set.
	// Python and TypeScript reject such malformed input before issuing
	// a verdict. Neither approach uses the inconsistent claims.
	Unobservable bool
}

// Finding is the reason a session is suspicious. The concrete types are
// BelowGlobalFloor, BelowStaticPin, SuiteWeakened, SuiteUnknown,
// BindingLost, PostExpiryBelowPrior, and PostExpiryBindingLost.
type Finding interface {
	picrFinding()
}

// BelowGlobalFloor means the session is below the global floor.
type BelowGlobalFloor struct {
	Floor  uint8
	Actual uint8
}

func (BelowGlobalFloor) picrFinding() {}

// BelowStaticPin means the session is below this peer's static pin.
type BelowStaticPin struct {
	Pinned uint8
	Actual uint8
}

func (BelowStaticPin) picrFinding() {}

// SuiteWeakened means a live pin says the peer reached a higher level
// and this unbound session is below it.
type SuiteWeakened struct {
	Pinned uint8
	Actual uint8
}

func (SuiteWeakened) picrFinding() {}

// SuiteUnknown means the transport ran a suite the registry does not
// know, or could not report which suite ran.
type SuiteUnknown struct{}

func (SuiteUnknown) picrFinding() {}

// BindingLost means a live pin says offers were bound and verified and
// this session is unbound.
type BindingLost struct{}

func (BindingLost) picrFinding() {}

// PostExpiryBelowPrior means the pin had expired and this unbound
// session is below what it said. It is informational: always logged,
// never refused, and best effort.
type PostExpiryBelowPrior struct {
	Prior  uint8
	Actual uint8
}

func (PostExpiryBelowPrior) picrFinding() {}

// PostExpiryBindingLost means the expired pin said the peer bound its
// offer and this session is unbound. It is informational and best effort.
type PostExpiryBindingLost struct{}

func (PostExpiryBindingLost) picrFinding() {}

// EventKind is the kind of one audit event. The concrete types are
// FindingEvent, Raised, BindingPinned, SuiteChanged, Expired, Reset,
// StoreFull, Unauthenticated, and TransportUnobserved.
type EventKind interface {
	picrEventKind()
}

// FindingEvent records a finding and the action policy assigned to it.
type FindingEvent struct {
	Finding Finding
	Action  Action
}

func (FindingEvent) picrEventKind() {}

// Raised records the pin watermark moving up.
type Raised struct {
	From uint8
	To   uint8
}

func (Raised) picrEventKind() {}

// BindingPinned records that this peer has completed a bound, verified
// handshake.
type BindingPinned struct{}

func (BindingPinned) picrEventKind() {}

// SuiteChanged records that the suite last vouching for the pin's level
// changed. Audit only: the session's own suite is the new value, From is
// the suite the pin had recorded. Never fired for a suite the registry
// does not know, and never on a refused session.
type SuiteChanged struct {
	From SuiteID
}

func (SuiteChanged) picrEventKind() {}

// Expired records expiry of a stored pin.
type Expired struct {
	Level   uint8
	Binding bool
}

func (Expired) picrEventKind() {}

// Reset records an operator reset of a stored pin.
type Reset struct {
	Level   uint8
	Binding bool
}

func (Reset) picrEventKind() {}

// StoreFull records that a new peer could not be pinned because every
// record is live and the store is at capacity.
type StoreFull struct{}

func (StoreFull) picrEventKind() {}

// Unauthenticated records that the session identity was not
// authenticated, so no per-peer state was read or written.
type Unauthenticated struct{}

func (Unauthenticated) picrEventKind() {}

// TransportUnobserved records that the transport cannot tell which suite
// ran for this session. It is an observation about the transport, not a
// finding about the peer, and the learned record was neither read nor
// written.
type TransportUnobserved struct{}

func (TransportUnobserved) picrEventKind() {}

// AuditEvent is one audit record. Suite and BindingVerified describe
// the session that triggered it; for store maintenance events Suite is
// nil and BindingVerified is false.
type AuditEvent[K comparable] struct {
	Peer            K
	Time            Time
	Suite           *SuiteID
	BindingVerified bool
	Kind            EventKind
}

// Outcome is the verdict and audit trail for one observed session.
type Outcome[K comparable] struct {
	Verdict Verdict
	Events  []AuditEvent[K]
}

// Pin is a stored record. At least one of Level > 0 or Binding holds.
type Pin struct {
	// Level is the watermark: the highest PQ level this peer has run.
	Level uint8
	// Binding records a completed handshake with offers bound and verified.
	Binding bool
	// LastRefreshed is the last session that met the pin's level. It only
	// ever moves forward.
	LastRefreshed Time
	// LastSuite is the suite that last vouched for the current level: the
	// suite of the most recent session that created or refreshed the pin.
	// Audit data, not a security fact: a session at the pin's level can be
	// attacker-influenced just like the level itself. Nil only on a record
	// restored without one.
	LastSuite *SuiteID
}

// PinStore is the per-peer learned-floor store. K is whatever identity
// the transport authenticates, such as a libp2p peer ID string.
//
// K must have reflexive equality: Go map lookup uses ==, and a key that
// is not equal to itself writes records no lookup can ever find. That
// rules out float and complex keys (NaN != NaN), structs containing
// float or complex fields, and interface types that could hold such a
// value. A string-like key such as peer.ID is recommended. NewPinStore
// rejects the float and complex kinds outright; key types that merely
// contain or can hold such values are the caller's responsibility.
//
// Construct stores with NewPinStore. Value copies share the same state.
// The store is not internally synchronized and every method may touch
// records of other peers (capacity purge), so all calls on one store
// must be serialized, for example behind a sync.Mutex. go-libp2p
// upgrades connections on many goroutines at once.
type PinStore[K comparable] struct {
	policy     PinPolicy
	pins       map[K]Pin
	staticPins map[K]uint8
	// Keep the expiry bound shared by value copies, just like the maps.
	noStaleBefore *Time
}

// NewPinStore validates policy and constructs an empty store. It also
// rejects a key type whose kind is float or complex: their NaN values
// break the reflexive equality map lookup relies on. Keys that only
// contain or can hold such values cannot be detected this cheaply; see
// the PinStore documentation.
func NewPinStore[K comparable](policy PinPolicy) (*PinStore[K], error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	key := reflect.TypeFor[K]()
	switch key.Kind() {
	case reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return nil, &NonReflexiveKeyError{Type: key.String()}
	}
	firstExpiry := Time(math.MaxUint64)
	return &PinStore[K]{
		policy:        policy,
		pins:          make(map[K]Pin),
		staticPins:    make(map[K]uint8),
		noStaleBefore: &firstExpiry,
	}, nil
}

// Policy returns a copy of the store policy.
func (s *PinStore[K]) Policy() PinPolicy {
	return s.policy
}

// SetStaticPin configures that this peer must always run at least
// level. Static pins never expire, are not affected by Reset, and a
// violation always refuses.
func (s *PinStore[K]) SetStaticPin(peer K, level uint8) error {
	if level > MaxPQLevel {
		return &StaticPinAboveMaxError{Level: level}
	}
	s.staticPins[peer] = level
	return nil
}

// ClearStaticPin removes a peer's static pin.
func (s *PinStore[K]) ClearStaticPin(peer K) {
	delete(s.staticPins, peer)
}

// Observe processes one completed handshake. Call it before any
// application data is sent or accepted, and close the connection on
// VerdictRefuse.
func (s *PinStore[K]) Observe(peer K, session Session, registry *SuiteRegistry) Outcome[K] {
	now := session.Time
	out := Outcome[K]{Verdict: VerdictAccept, Events: []AuditEvent[K]{}}
	if session.Unobservable {
		// An unobservable session has no suite and no binding, whatever the
		// host set on the fields it does not use.
		session.Suite = nil
		session.BindingVerified = false
	}
	known := false
	level := uint8(0)
	if session.Suite != nil {
		level, known = registry.PQLevel(*session.Suite)
	}
	// Verify only succeeds on a suite the registry knows, so a claimed
	// binding without one is a host bug; treat it as unbound.
	bound := session.BindingVerified && known

	if !known {
		s.flag(&out, peer, session, SuiteUnknown{}, s.policy.OnUnknownSuite)
	}
	floor := s.policy.GlobalMinPQLevel
	if level < floor {
		s.flag(&out, peer, session, BelowGlobalFloor{Floor: floor, Actual: level}, ActionRefuse)
	}
	if !session.IdentityAuthenticated {
		out.Events = append(out.Events, sessionEvent(peer, session, Unauthenticated{}))
		return out
	}

	if pinned, ok := s.staticPins[peer]; ok && level < pinned {
		s.flag(&out, peer, session, BelowStaticPin{Pinned: pinned, Actual: level}, ActionRefuse)
	}

	// An unobservable session carries no evidence about this peer. Global
	// findings above still apply, and a static pin is a host-asserted floor
	// the session cannot waive. Nothing was measured, so the learned record
	// is neither read nor written: no weaken or binding-lost finding, no
	// refresh, no expiry, and no pin is created.
	if session.Unobservable {
		out.Events = append(out.Events, sessionEvent(peer, session, TransportUnobserved{}))
		return out
	}

	// Lazy expiry. A stale record is treated as absent for every check
	// below, and deleted only if this session is accepted, so a refused
	// session changes nothing.
	record, hasRecord := s.pins[peer]
	stale := hasRecord && isStale(s.policy, record, now)
	if hasRecord {
		if stale {
			out.Events = append(out.Events, sessionEvent(peer, session, Expired{
				Level:   record.Level,
				Binding: record.Binding,
			}))
			if level < record.Level {
				s.flag(&out, peer, session, PostExpiryBelowPrior{
					Prior:  record.Level,
					Actual: level,
				}, ActionLog)
			}
			if record.Binding && !bound {
				s.flag(&out, peer, session, PostExpiryBindingLost{}, ActionLog)
			}
		} else {
			// A bound session is compared against the level too. Its offers
			// may cover only some of the choices (BP-T covers Noise, not
			// the choice between Noise and TLS), so a verified binding
			// cannot show that a lower result was the peers' own choice.
			if level < record.Level {
				s.flag(&out, peer, session, SuiteWeakened{
					Pinned: record.Level,
					Actual: level,
				}, s.policy.OnWeakened)
			}
			if record.Binding && !bound {
				s.flag(&out, peer, session, BindingLost{}, s.policy.OnBindingLost)
			}
		}
	}

	if out.Verdict == VerdictAccept {
		if stale {
			delete(s.pins, peer)
		}
		s.learn(peer, session, level, bound, &out)
	}
	return out
}

// learn records evidence from an accepted session. Evidence is a suite
// at level 1 or above, or any bound session, including a classical one.
func (s *PinStore[K]) learn(peer K, session Session, level uint8, bound bool, out *Outcome[K]) {
	now := session.Time
	if level == 0 && !bound {
		return
	}
	if _, ok := s.pins[peer]; !ok {
		if len(s.pins) >= s.policy.Capacity {
			s.purge(now, &out.Events)
		}
		if len(s.pins) >= s.policy.Capacity {
			out.Events = append(out.Events, sessionEvent(peer, session, StoreFull{}))
			return
		}
		fresh := Pin{Level: 0, Binding: false, LastRefreshed: now, LastSuite: cloneSuiteID(session.Suite)}
		if at := staleAt(s.policy, fresh); at < *s.noStaleBefore {
			*s.noStaleBefore = at
		}
		s.pins[peer] = fresh
	}

	pin := s.pins[peer]
	if level > pin.Level {
		from := pin.Level
		pin.Level = level
		out.Events = append(out.Events, sessionEvent(peer, session, Raised{From: from, To: level}))
	}
	if bound && !pin.Binding {
		pin.Binding = true
		out.Events = append(out.Events, sessionEvent(peer, session, BindingPinned{}))
	}
	if level >= pin.Level {
		if !sameSuiteID(pin.LastSuite, session.Suite) {
			// A pin restored without a LastSuite adopts one silently; only
			// a change between known suites is news.
			if pin.LastSuite != nil {
				out.Events = append(out.Events, sessionEvent(peer, session, SuiteChanged{From: *pin.LastSuite}))
			}
			pin.LastSuite = cloneSuiteID(session.Suite)
		}
		if now > pin.LastRefreshed {
			pin.LastRefreshed = now
		}
	}
	s.pins[peer] = pin
}

// purge removes every stale record and returns how many were removed.
// The noStaleBefore bound is conservative: it may cause a scan when no
// record is stale, but must never skip a scan that could find one.
func (s *PinStore[K]) purge(now Time, events *[]AuditEvent[K]) int {
	if now < *s.noStaleBefore {
		return 0
	}
	before := len(s.pins)
	next := uint64(math.MaxUint64)
	for peer, pin := range s.pins {
		if isStale(s.policy, pin, now) {
			*events = append(*events, maintenanceEvent(peer, now, Expired{
				Level:   pin.Level,
				Binding: pin.Binding,
			}))
			delete(s.pins, peer)
		} else if at := staleAt(s.policy, pin); at < next {
			next = at
		}
	}
	*s.noStaleBefore = next
	return before - len(s.pins)
}

// Reset forgets everything learned about this peer. Static pins are
// operator configuration and are left alone. The boolean is false when
// there was no record.
func (s *PinStore[K]) Reset(peer K, now Time) (AuditEvent[K], bool) {
	pin, ok := s.pins[peer]
	if !ok {
		return AuditEvent[K]{}, false
	}
	delete(s.pins, peer)
	return maintenanceEvent(peer, now, Reset{Level: pin.Level, Binding: pin.Binding}), true
}

func (s *PinStore[K]) livePin(peer K, now Time) (Pin, bool) {
	pin, ok := s.pins[peer]
	if !ok || isStale(s.policy, pin, now) {
		return Pin{}, false
	}
	return pin, true
}

// Pin returns a copy of the live pin for this peer, if any.
func (s *PinStore[K]) Pin(peer K, now Time) (Pin, bool) {
	pin, ok := s.livePin(peer, now)
	if !ok {
		return Pin{}, false
	}
	return clonePin(pin), true
}

// RequiredPQLevel is the lowest PQ level this peer may run at without a level
// finding: the maximum of the global floor, the live learned pin, and
// the static pin.
func (s *PinStore[K]) RequiredPQLevel(peer K, now Time) uint8 {
	learned := uint8(0)
	if pin, ok := s.livePin(peer, now); ok {
		learned = pin.Level
	}
	static := s.staticPins[peer]
	required := s.policy.GlobalMinPQLevel
	if learned > required {
		required = learned
	}
	if static > required {
		required = static
	}
	return required
}

// BindingExpected reports whether this peer is expected to bind its offer.
func (s *PinStore[K]) BindingExpected(peer K, now Time) bool {
	pin, ok := s.livePin(peer, now)
	return ok && pin.Binding
}

// Len returns the number of stored records, including stale records not
// yet deleted by lazy expiry or a capacity purge.
func (s *PinStore[K]) Len() int {
	return len(s.pins)
}

// IsEmpty reports whether the store has no records.
func (s *PinStore[K]) IsEmpty() bool {
	return len(s.pins) == 0
}

// Pins returns a copy of all records for persistence. It includes stale
// records that have not yet been deleted, matching the Rust iterator.
// LastSuite values are cloned so the export cannot rewrite live state.
func (s *PinStore[K]) Pins() map[K]Pin {
	out := make(map[K]Pin, len(s.pins))
	for peer, pin := range s.pins {
		out[peer] = clonePin(pin)
	}
	return out
}

// Restore loads a persisted record. It refuses a record Observe could
// never have produced (level above the maximum, neither level nor
// binding) or one that would exceed capacity. Otherwise restoring trusts
// the storage it reads from: anyone who can write it can lower pins.
//
// LastRefreshed is kept as stored, also when it is ahead of the host's
// clock. A host can start before its clock is right, and it must not lose
// its pins then. Such a pin lasts until the clock has passed that time by
// MaxAge. Reset removes it earlier.
func (s *PinStore[K]) Restore(peer K, pin Pin) bool {
	pin = clonePin(pin)
	impossible := pin.Level > MaxPQLevel || (pin.Level == 0 && !pin.Binding)
	if impossible {
		return false
	}
	if _, exists := s.pins[peer]; !exists && len(s.pins) >= s.policy.Capacity {
		return false
	}
	if at := staleAt(s.policy, pin); at < *s.noStaleBefore {
		*s.noStaleBefore = at
	}
	s.pins[peer] = pin
	return true
}

func (s *PinStore[K]) flag(out *Outcome[K], peer K, session Session, finding Finding, action Action) {
	if action == ActionRefuse {
		out.Verdict = VerdictRefuse
	}
	out.Events = append(out.Events, sessionEvent(peer, session, FindingEvent{
		Finding: finding,
		Action:  action,
	}))
}

func isStale(policy PinPolicy, pin Pin, now Time) bool {
	var age uint64
	if now >= pin.LastRefreshed {
		age = now - pin.LastRefreshed
	}
	return age >= policy.MaxAge
}

// staleAt is the earliest time pin can be stale. It saturates: a record
// whose expiry would overflow can never be stale before uint64's end,
// and MaxUint64 only makes purge scan at MaxUint64, which is conservative.
func staleAt(policy PinPolicy, pin Pin) Time {
	if math.MaxUint64-pin.LastRefreshed < policy.MaxAge {
		return math.MaxUint64
	}
	return pin.LastRefreshed + policy.MaxAge
}

func sameSuiteID(a, b *SuiteID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func cloneSuiteID(suite *SuiteID) *SuiteID {
	if suite == nil {
		return nil
	}
	value := *suite
	return &value
}

func clonePin(pin Pin) Pin {
	pin.LastSuite = cloneSuiteID(pin.LastSuite)
	return pin
}

func sessionEvent[K comparable](peer K, session Session, kind EventKind) AuditEvent[K] {
	return AuditEvent[K]{
		Peer:            peer,
		Time:            session.Time,
		Suite:           cloneSuiteID(session.Suite),
		BindingVerified: session.BindingVerified,
		Kind:            kind,
	}
}

func maintenanceEvent[K comparable](peer K, now Time, kind EventKind) AuditEvent[K] {
	return AuditEvent[K]{
		Peer:            peer,
		Time:            now,
		Suite:           nil,
		BindingVerified: false,
		Kind:            kind,
	}
}
