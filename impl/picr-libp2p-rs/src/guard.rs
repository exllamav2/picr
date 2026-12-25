use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libp2p::PeerId;
use picr_core::{
    Action, AuditEvent, AuthenticatedPeer, ConfigError, EventKind, Finding, Pin, PinPolicy,
    PinStore, Session, SuiteId, SuiteRegistry, Time, Verdict, group,
};

use crate::marks::{Marks, StreamMark};
use crate::negotiation::{Exchange, ExchangeError, NegotiationError, NegotiationErrorKind};
use crate::{RefusedError, StreamEvidence};

mod pinfile;

pub use pinfile::{PinFileOpenError, PinFileStatus};

/// How a negotiated libp2p security protocol maps to a PICR suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a mapper has only these answers")]
pub enum ProtocolSuite {
    /// The protocol id itself fixes the key exchange suite.
    Fixed(SuiteId),
    /// The suite is the TLS key exchange group negotiated by this session.
    TlsNegotiatedGroup,
    /// This mapper does not know the protocol, or a measurable transport
    /// measured no usable suite. The store treats it as level 0 evidence and
    /// reports SuiteUnknown, so a live learned pin refuses the session by
    /// default.
    Unknown,
    /// This transport can never tell which suite ran. The session checks
    /// floors and static pins, but neither reads nor writes the learned
    /// record. Do not use this merely because a suite is unknown.
    Unobservable,
}

/// The three-answer suite evidence resolved for one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum SuiteReport {
    /// This suite was measured or fixed by the authenticated protocol. Even
    /// suite 0 or a suite outside the registry is evidence.
    Ran(SuiteId),
    /// No usable suite was measured for a transport that can in principle
    /// report one. This is level 0 evidence, not unobservability.
    Missing,
    /// The transport can never tell which suite ran. The session checks
    /// floors and static pins but neither reads nor writes the learned
    /// record.
    Unobservable,
}

impl SuiteReport {
    /// The measured suite, if this report has one.
    pub fn measured(self) -> Option<SuiteId> {
        match self {
            Self::Ran(suite) => Some(suite),
            Self::Missing | Self::Unobservable => None,
        }
    }
}

pub(crate) const DEFAULT_PROTOCOL_MAPPING: &[(&str, ProtocolSuite)] = &[
    ("/noise", ProtocolSuite::Fixed(group::X25519)),
    (
        "/noise-mlkem768-hfs/0.1.0",
        ProtocolSuite::Fixed(group::X25519_MLKEM768),
    ),
    ("/tls/1.0.0", ProtocolSuite::TlsNegotiatedGroup),
];

/// The default libp2p security protocol mapping.
///
/// `/noise` is classical X25519. Only `/noise-mlkem768-hfs/0.1.0`, the
/// hybrid Noise id named by the spec draft, denotes X25519 plus
/// ML-KEM-768; the unsettled 0.2.0 and 0.3.0 draft ids are unknown.
/// `/tls/1.0.0` is resolved per session because TLS negotiates a group
/// inside TLS itself.
pub fn default_protocol_suite(protocol_id: &str) -> ProtocolSuite {
    DEFAULT_PROTOCOL_MAPPING
        .iter()
        .find_map(|(id, suite)| (*id == protocol_id).then_some(*suite))
        .unwrap_or(ProtocolSuite::Unknown)
}

/// The default number of audit events held before `drain_events()`.
pub const DEFAULT_AUDIT_CAPACITY: usize = 1024;

/// Identity of one guard. All clones of a `Guard` share it. Two guards that
/// were made separately never do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuardId(u64);

static NEXT_GUARD_ID: AtomicU64 = AtomicU64::new(1);

type ProtocolMapper = dyn Fn(&str) -> ProtocolSuite + Send + Sync;
type Clock = dyn Fn() -> Time + Send + Sync;

const LOG_INTERVAL: Duration = Duration::from_secs(10 * 60);
const LOG_PEERS: usize = 100;
// The line about a full pin store comes at most once in this time.
const STORE_FULL_INTERVAL: Duration = Duration::from_secs(60 * 60);
// Only so many security protocols get the line about a key exchange that the
// guard cannot see. The host chooses their names.
const UNSEEN_PROTOCOLS: usize = 16;
// The texts are the same in the guards of all four languages.
const STORE_FULL: &str = "picr: pin store is full";
const ADVICE_STORE_FULL: &str = "new peers get no pin: raise the capacity of the pin policy";
const UNSEEN: &str = "picr: cannot see the key exchange";
const ADVICE_UNSEEN: &str =
    "no learned pin is made or checked for such sessions, see 'What the guard sees' in the README";

// Limits the lines of one kind: about refusals, or about weaker sessions that
// were accepted. It belongs to the shared guard lock.
struct LineLimit {
    // Time of the last line of each peer.
    lines: HashMap<PeerId, Instant>,
    // Lines that were left out since the last line.
    left_out: u64,
}

impl LineLimit {
    fn new() -> Self {
        Self {
            lines: HashMap::new(),
            left_out: 0,
        }
    }

    // Report whether this peer gets a line now, and how many lines were left
    // out since the last one. The peer count does not apply to a peer the
    // operator named in a static pin.
    fn allow(&mut self, peer: PeerId, named: bool, now: Instant) -> (u64, bool) {
        if self.lines.len() >= LOG_PEERS {
            self.lines
                .retain(|_, last| now.duration_since(*last) < LOG_INTERVAL);
        }
        let recent = self
            .lines
            .get(&peer)
            .is_some_and(|last| now.duration_since(*last) < LOG_INTERVAL);
        if recent || (!self.lines.contains_key(&peer) && !named && self.lines.len() >= LOG_PEERS) {
            self.left_out = self.left_out.saturating_add(1);
            return (0, false);
        }
        self.lines.insert(peer, now);
        let left_out = self.left_out;
        self.left_out = 0;
        (left_out, true)
    }
}

struct Shared {
    store: PinStore<PeerId>,
    // The static pins of the store, which gives none back.
    static_pins: HashMap<PeerId, u8>,
    events: VecDeque<AuditEvent<PeerId>>,
    audit_capacity: usize,
    dropped_events: u64,
    stats: GuardStats,
    last_applied_time: Time,
    pin_file: Option<pinfile::PinFileShared>,
    // Lines about accepted weaker sessions have a limit of their own, so they
    // never use up the line of a refusal.
    refusals: LineLimit,
    weaker: LineLimit,
    // Time of the last line that said the pin store is full.
    last_store_full: Option<Instant>,
    // Security protocols that have had the line about a key exchange that the
    // guard cannot see.
    unseen: HashSet<String>,
}

impl Shared {
    // Report whether the line about a full pin store is due, and if so note it
    // as written.
    fn store_full_due(&mut self, now: Instant) -> bool {
        if self
            .last_store_full
            .is_some_and(|last| now.duration_since(last) < STORE_FULL_INTERVAL)
        {
            return false;
        }
        self.last_store_full = Some(now);
        true
    }

    // Report whether this security protocol gets the line about a key exchange
    // that the guard cannot see, and if so note it as written.
    fn unseen_due(&mut self, protocol: &str) -> bool {
        self.unseen.len() < UNSEEN_PROTOCOLS && self.unseen.insert(protocol.to_owned())
    }

    /// Queue one audit event. When the queue is full the oldest event is
    /// discarded and counted in `dropped_events`. A capacity of zero keeps
    /// nothing, so every event is counted as dropped.
    fn queue(&mut self, event: AuditEvent<PeerId>) {
        if self.audit_capacity == 0 {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        if self.events.len() >= self.audit_capacity {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(event);
    }

    fn apply_time(&mut self, sampled: Time) -> Time {
        self.last_applied_time = self.last_applied_time.max(sampled);
        self.last_applied_time
    }
}

/// What the dialer should know before connecting to a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DialAdvice {
    /// The lowest PQ level this peer may run at without a level finding.
    pub required_pq_level: u8,
    /// Whether this peer is expected to bind its offers.
    pub binding_expected: bool,
}

/// Session and finding counters observed by this guard.
///
/// `accepted` and `refused` count sessions. Each finding field counts
/// finding events, so one session can increase several fields.
/// `transport_unobserved` counts sessions whose transport could not report a
/// suite, whether they were accepted or refused; such a session never touches
/// the learned record. Stats are not audit events and are never dropped;
/// counting never changes a verdict.
///
/// The `negotiation` fields count the results of the negotiation check of
/// `spec/bp-c-libp2p.md`. A refused check is not in `refused`, because the pin
/// store never sees that session. An exchange that ends with a connection
/// error is not counted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GuardStats {
    /// Sessions that the pin store accepted.
    pub accepted: u64,
    /// Sessions that the pin store refused.
    pub refused: u64,
    /// Sessions below the global floor of the policy.
    pub below_global_floor: u64,
    /// Sessions below the static pin of the peer.
    pub below_static_pin: u64,
    /// Sessions below the learned level of the peer.
    pub suite_weakened: u64,
    /// Sessions with a suite that the registry does not know, or with none.
    pub suite_unknown: u64,
    /// Unbound sessions of peers that have bound their offers before.
    pub binding_lost: u64,
    /// Sessions below the level of an expired pin.
    pub post_expiry_below_prior: u64,
    /// Unbound sessions of peers that had bound their offers before the pin
    /// expired.
    pub post_expiry_binding_lost: u64,
    /// Sessions whose transport cannot report the suite.
    pub transport_unobserved: u64,
    /// Sessions that would have pinned a new peer when the store was full.
    pub store_full: u64,
    /// Negotiation checks that passed.
    pub negotiation_verified: u64,
    /// Connections that went on although the peer does not run the
    /// negotiation check.
    pub negotiation_absent: u64,
    /// Negotiation checks that refused the connection.
    pub negotiation_refused: u64,
}

impl GuardStats {
    fn record(&mut self, outcome: &picr_core::Outcome<PeerId>) {
        match outcome.verdict {
            picr_core::Verdict::Accept => self.accepted = self.accepted.saturating_add(1),
            picr_core::Verdict::Refuse => self.refused = self.refused.saturating_add(1),
        }
        for event in &outcome.events {
            match event.kind {
                picr_core::EventKind::Finding { finding, .. } => match finding {
                    picr_core::Finding::BelowGlobalFloor { .. } => {
                        self.below_global_floor = self.below_global_floor.saturating_add(1);
                    }
                    picr_core::Finding::BelowStaticPin { .. } => {
                        self.below_static_pin = self.below_static_pin.saturating_add(1);
                    }
                    picr_core::Finding::SuiteWeakened { .. } => {
                        self.suite_weakened = self.suite_weakened.saturating_add(1);
                    }
                    picr_core::Finding::SuiteUnknown => {
                        self.suite_unknown = self.suite_unknown.saturating_add(1);
                    }
                    picr_core::Finding::BindingLost => {
                        self.binding_lost = self.binding_lost.saturating_add(1);
                    }
                    picr_core::Finding::PostExpiryBelowPrior { .. } => {
                        self.post_expiry_below_prior =
                            self.post_expiry_below_prior.saturating_add(1);
                    }
                    picr_core::Finding::PostExpiryBindingLost => {
                        self.post_expiry_binding_lost =
                            self.post_expiry_binding_lost.saturating_add(1);
                    }
                },
                picr_core::EventKind::TransportUnobserved => {
                    self.transport_unobserved = self.transport_unobserved.saturating_add(1);
                }
                picr_core::EventKind::StoreFull => {
                    self.store_full = self.store_full.saturating_add(1);
                }
                _ => {}
            }
        }
    }
}

/// Shared access to the pin store used by every wrapped upgrade.
///
/// Cloning is cheap. Pass one clone to each `GuardedSecurity`, and keep
/// another one in the application for pre-dial queries, audit
/// draining, static pins, resets and persistence. Every clone shares the
/// store and event queue. The registry, protocol mapper, clock and
/// unguarded-transport observation setting are configuration on each clone,
/// so replace them before passing clones to upgrades unless divergent
/// evidence is intentional.
#[derive(Clone)]
pub struct Guard {
    shared: Arc<Mutex<Shared>>,
    registry: Arc<SuiteRegistry>,
    protocol_mapper: Arc<ProtocolMapper>,
    clock: Arc<Clock>,
    observe_unguarded_transports: bool,
    id: GuardId,
    pin_file_writer: Option<Arc<pinfile::PinFileWriter>>,
    marks: Arc<Marks>,
}

impl Guard {
    /// Create a guard with the standard suite registry, the default
    /// libp2p protocol mapping and a system-time clock that does not move
    /// backwards within this process.
    pub fn new(policy: PinPolicy) -> Result<Self, ConfigError> {
        Ok(Self {
            shared: Arc::new(Mutex::new(Shared {
                store: PinStore::new(policy)?,
                static_pins: HashMap::new(),
                events: VecDeque::new(),
                audit_capacity: DEFAULT_AUDIT_CAPACITY,
                dropped_events: 0,
                stats: GuardStats::default(),
                last_applied_time: 0,
                pin_file: None,
                refusals: LineLimit::new(),
                weaker: LineLimit::new(),
                last_store_full: None,
                unseen: HashSet::new(),
            })),
            registry: Arc::new(SuiteRegistry::standard()),
            protocol_mapper: Arc::new(default_protocol_suite),
            clock: system_clock(),
            observe_unguarded_transports: true,
            id: GuardId(NEXT_GUARD_ID.fetch_add(1, Ordering::Relaxed)),
            pin_file_writer: None,
            marks: Arc::default(),
        })
    }

    /// The identity used in stream observation marks. Every clone of this
    /// guard has the same identity because it shares the same pin store.
    pub fn guard_id(&self) -> GuardId {
        self.id
    }

    /// Bound the audit queue to `capacity` events, which defaults to
    /// `DEFAULT_AUDIT_CAPACITY`. When the queue is full the oldest event is
    /// dropped and counted; see `dropped_events()`. A capacity of zero keeps
    /// no events. The queue is shared by every clone of this guard, so
    /// configure it before cloning or accept that all clones see it.
    pub fn with_audit_capacity(self, capacity: usize) -> Self {
        {
            let mut shared = lock(&self.shared);
            shared.audit_capacity = capacity;
            let excess = shared.events.len().saturating_sub(capacity);
            for _ in 0..excess {
                shared.events.pop_front();
            }
            if excess != 0 {
                let dropped = u64::try_from(excess).unwrap_or(u64::MAX);
                shared.dropped_events = shared.dropped_events.saturating_add(dropped);
            }
        }
        self
    }

    /// Use a non-standard suite registry. Configure this before cloning
    /// the guard into upgrades.
    pub fn with_registry(mut self, registry: SuiteRegistry) -> Self {
        self.registry = Arc::new(registry);
        self
    }

    /// Control pin-store observation for authenticated transports that
    /// bypass the security-upgrade wrapper but cannot report their suite.
    /// This is on by default (spec section 7.2 rule 8): global floors,
    /// static pins and `on_unknown_suite` apply to those sessions. A
    /// nonzero global floor or static pin refuses them; the store emits
    /// `SuiteUnknown` plus `TransportUnobserved`; and the unobservable
    /// session never reads, creates, refreshes or consumes a learned pin.
    ///
    /// Passing `false` is an explicit opt-out that disables rule 8
    /// enforcement on QUIC: the pin store is not called for QUIC sessions,
    /// so floors and static pins are not applied to them.
    ///
    /// The QUIC transport constructor in this crate reads this setting.
    /// Configure it before cloning the guard into transports.
    pub fn with_observe_unguarded_transports(mut self, observe: bool) -> Self {
        self.observe_unguarded_transports = observe;
        self
    }

    /// Whether bypassing-transport helpers should observe sessions whose
    /// suite evidence is unavailable.
    pub fn observe_unguarded_transports(&self) -> bool {
        self.observe_unguarded_transports
    }

    /// Use a custom protocol-id mapping. This is primarily for private
    /// security protocols and tests. It must report the suite that
    /// actually ran; reporting anything stronger is store poisoning.
    pub fn with_protocol_mapper(
        mut self,
        mapper: impl Fn(&str) -> ProtocolSuite + Send + Sync + 'static,
    ) -> Self {
        self.protocol_mapper = Arc::new(mapper);
        self
    }

    /// Use a custom clock. The clock must not move backwards, including
    /// across restarts when pins are persisted. With a pin file, prefer
    /// `open_with_clock` so the clock is already in place while the file is
    /// inspected.
    pub fn with_clock(mut self, clock: impl Fn() -> Time + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Query the store before dialing, as in spec section 7.4.
    pub fn before_dial(&self, peer: &PeerId) -> DialAdvice {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        DialAdvice {
            required_pq_level: shared.store.required_pq_level(peer, now),
            binding_expected: shared.store.binding_expected(peer, now),
        }
    }

    /// The lowest PQ level this peer may run at without a level finding.
    pub fn required_pq_level(&self, peer: &PeerId) -> u8 {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        shared.store.required_pq_level(peer, now)
    }

    /// Whether this peer is expected to bind its offer.
    pub fn binding_expected(&self, peer: &PeerId) -> bool {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        shared.store.binding_expected(peer, now)
    }

    /// The live pin for this peer, if any.
    pub fn pin(&self, peer: &PeerId) -> Option<Pin> {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        shared.store.pin(peer, now)
    }

    /// Operator configuration: this peer must always run at least `level`. A
    /// session below it is always refused. A static pin does not expire, and
    /// [`Guard::reset`] leaves it alone. It is not in the pin file, so set it
    /// at every start. Level 0 takes it back.
    pub fn set_static_pin(&self, peer: PeerId, level: u8) -> Result<(), ConfigError> {
        let mut shared = lock(&self.shared);
        shared.store.set_static_pin(peer, level)?;
        shared.static_pins.insert(peer, level);
        Ok(())
    }

    /// Forget everything learned about this peer. Static pins are
    /// configuration and are left alone.
    pub fn reset(&self, peer: &PeerId) -> Option<AuditEvent<PeerId>> {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        let event = shared.store.reset(peer, now);
        if event.is_some() {
            pinfile::note_pin_change(&mut shared, true);
        }
        if let Some(event) = &event {
            shared.queue(event.clone());
        }
        // The next refusal or weaker session of this peer is news.
        shared.refusals.lines.remove(peer);
        shared.weaker.lines.remove(peer);
        event
    }

    /// Drain audit events in observation order. Draining is how the host
    /// persists or otherwise processes events before acting on verdicts;
    /// the wrapper has already queued the events for a refused session
    /// before it fails the upgrade. If the queue overflowed, only the
    /// newest events remain; `dropped_events()` reports the loss.
    pub fn drain_events(&self) -> Vec<AuditEvent<PeerId>> {
        lock(&self.shared).events.drain(..).collect()
    }

    /// The number of audit events discarded because the queue was full,
    /// since this guard was created. Draining does not reset it. Hosts
    /// that drain too slowly for their session rate should check it.
    pub fn dropped_events(&self) -> u64 {
        lock(&self.shared).dropped_events
    }

    /// Return a copy of the session and finding counters. The copy is
    /// taken under the guard lock, so all fields describe the same set of
    /// observed sessions. Counting never changes a verdict.
    pub fn stats(&self) -> GuardStats {
        lock(&self.shared).stats
    }

    /// Snapshot all pin records for persistence across restarts.
    pub fn export_pins(&self) -> Vec<(PeerId, Pin)> {
        lock(&self.shared)
            .store
            .iter()
            .map(|(peer, pin)| (*peer, *pin))
            .collect()
    }

    /// Restore one persisted pin. Restoration trusts the storage it
    /// reads from, as in spec section 7.5. It returns false and changes
    /// nothing for a pin that no store could have, and for a [`PeerId`]
    /// that cannot be the ID of a key.
    pub fn restore_pin(&self, peer: PeerId, pin: Pin) -> bool {
        // `Guard::open` would refuse the whole file because of such a record.
        if !pinfile::is_peer_id(&peer) {
            return false;
        }
        let mut shared = lock(&self.shared);
        let restored = shared.store.restore(peer, pin);
        if restored {
            pinfile::note_pin_change(&mut shared, true);
        }
        restored
    }

    /// Resolve the suite evidence for a protocol id and its secured stream.
    pub fn suite_for<E>(&self, protocol_id: &str, evidence: &E) -> SuiteReport
    where
        E: StreamEvidence + ?Sized,
    {
        match (self.protocol_mapper)(protocol_id) {
            ProtocolSuite::Fixed(suite) => SuiteReport::Ran(suite),
            ProtocolSuite::TlsNegotiatedGroup => evidence
                .tls_group()
                .map_or(SuiteReport::Missing, SuiteReport::Ran),
            ProtocolSuite::Unknown => SuiteReport::Missing,
            ProtocolSuite::Unobservable => SuiteReport::Unobservable,
        }
    }

    /// Observe one authenticated session whose transport can never report a
    /// key-exchange suite. Use this only after the transport itself has
    /// authenticated `peer`; never use it for plaintext or self-described
    /// identities.
    ///
    /// Call this exactly once per session. The store counts the session
    /// as level 0 for floors and reports `SuiteUnknown` plus a
    /// `TransportUnobserved` marker, but it never reads or writes the
    /// peer's learned record for it.
    ///
    /// Next to a [`Behaviour`](crate::Behaviour), use
    /// [`self_securing_transport`](crate::self_securing_transport) instead. The
    /// behaviour does not know of a session that is only observed here. It judges the
    /// session once more, and can refuse an honest peer that has a pin.
    ///
    /// This writes nothing to the log, not even for a refusal. The wrapped
    /// transports of this crate do that.
    pub fn observe_unobservable(&self, peer: &PeerId) -> picr_core::Outcome<PeerId> {
        let sampled = self.now();
        let authenticated = AuthenticatedPeer::authenticate_with(peer, |_| true)
            .expect("the self-securing transport authenticated this peer");
        let mut shared = lock(&self.shared);
        let session = picr_core::Session::unobservable(shared.apply_time(sampled));
        let outcome = shared
            .store
            .observe(&authenticated, &session, &self.registry);
        shared.stats.record(&outcome);
        for event in &outcome.events {
            shared.queue(event.clone());
        }
        outcome
    }

    pub(crate) fn observe<E>(
        &self,
        peer: &PeerId,
        protocol_id: &str,
        evidence: &E,
    ) -> picr_core::Outcome<PeerId>
    where
        E: StreamEvidence + ?Sized,
    {
        self.observe_suite(peer, self.suite_for(protocol_id, evidence))
    }

    fn observe_suite(&self, peer: &PeerId, report: SuiteReport) -> picr_core::Outcome<PeerId> {
        // The inner Noise, TLS or QUIC upgrade returned this peer identity
        // only after authenticating it. rust-libp2p 0.57.1 does not carry
        // PICR offers in those handshakes and does not surface a
        // verification result, so the session evidence is necessarily
        // unbound.
        let sampled = self.now();
        let authenticated = AuthenticatedPeer::authenticate_with(peer, |_| true)
            .expect("the inner libp2p security upgrade authenticated this peer");
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        let session = match report {
            SuiteReport::Ran(suite) => Session::unbound(now, Some(suite)),
            SuiteReport::Missing => Session::unbound(now, None),
            SuiteReport::Unobservable => Session::unobservable(now),
        };
        let before = shared.store.pin(peer, now);
        let outcome = shared
            .store
            .observe(&authenticated, &session, &self.registry);
        pinfile::note_outcome(&mut shared, peer, before, &outcome);
        shared.stats.record(&outcome);
        for event in &outcome.events {
            shared.queue(event.clone());
        }
        // Without this line a full store shows only in the counters.
        let pins_of_a_full_store = (outcome
            .events
            .iter()
            .any(|event| matches!(event.kind, picr_core::EventKind::StoreFull))
            && shared.store_full_due(Instant::now()))
        .then(|| shared.store.len());
        // A slow tracing subscriber must not hold up other handshakes.
        drop(shared);
        if let Some(pins) = pins_of_a_full_store {
            tracing::warn!(pins, advice = ADVICE_STORE_FULL, "{}", STORE_FULL);
        }
        outcome
    }

    /// Judge a connection that no wrapped upgrade has judged. Nobody can say which
    /// security protocol ran, nor whether it proves who the peer is, and libp2p
    /// hands the connection on as the peer that it claims. So it is held against
    /// the pins of that peer as a session of level 0 without a binding, and it
    /// changes nothing (spec section 7.6).
    #[allow(clippy::result_large_err)]
    pub(crate) fn check_unguarded(&self, peer: PeerId) -> Result<(), RefusedError> {
        let outcome = self.observe_unguarded(&peer);
        self.check_verdict(peer, UNKNOWN_PROTOCOL.to_owned(), outcome)
    }

    fn observe_unguarded(&self, peer: &PeerId) -> picr_core::Outcome<PeerId> {
        let sampled = self.now();
        let mut shared = lock(&self.shared);
        let now = shared.apply_time(sampled);
        let session = Session::unbound(now, None);
        let mut outcome = shared
            .store
            .observe_unauthenticated(peer, &session, &self.registry);
        let mut flag = |finding, action| {
            if action == Action::Refuse {
                outcome.verdict = Verdict::Refuse;
            }
            outcome.events.push(AuditEvent {
                peer: *peer,
                time: now,
                suite: None,
                binding_verified: false,
                kind: EventKind::Finding { finding, action },
            });
        };
        let policy = shared.store.policy();
        let (on_weakened, on_binding_lost) = (policy.on_weakened, policy.on_binding_lost);
        if let Some(&pinned) = shared.static_pins.get(peer)
            && pinned > 0
        {
            let below = Finding::BelowStaticPin { pinned, actual: 0 };
            flag(below, Action::Refuse);
        }
        if let Some(pin) = shared.store.pin(peer, now) {
            if pin.level > 0 {
                let pinned = pin.level;
                flag(Finding::SuiteWeakened { pinned, actual: 0 }, on_weakened);
            }
            if pin.binding {
                flag(Finding::BindingLost, on_binding_lost);
            }
        }
        shared.stats.record(&outcome);
        for event in &outcome.events {
            shared.queue(event.clone());
        }
        outcome
    }

    /// The marks that show `Behaviour` which connections this guard has judged.
    pub(crate) fn marks(&self) -> &Arc<Marks> {
        &self.marks
    }

    /// The mark for the stream of a session that this guard has judged and
    /// accepted.
    pub(crate) fn mark(&self, peer: PeerId) -> Option<StreamMark> {
        self.marks.add(peer)
    }

    /// Write the log line of a refused session and return the error for it. An
    /// accepted session gets a line if it is below the learned pin, or if the
    /// guard cannot see its key exchange.
    // The error is large, and a connection returns it once.
    #[allow(clippy::result_large_err)]
    pub(crate) fn check_verdict(
        &self,
        peer: PeerId,
        protocol: String,
        outcome: picr_core::Outcome<PeerId>,
    ) -> Result<(), RefusedError> {
        if outcome.verdict == Verdict::Accept {
            self.log_unseen_exchange(&protocol, &outcome);
            self.log_weaker_session(peer, &protocol, &outcome);
            return Ok(());
        }
        self.log_refused_session(peer, &protocol, &outcome);
        Err(RefusedError {
            peer,
            protocol,
            outcome,
        })
    }

    fn log_refused_session(
        &self,
        peer: PeerId,
        protocol: &str,
        outcome: &picr_core::Outcome<PeerId>,
    ) {
        let (reason, advice) = describe_refusal(outcome);
        self.log_refusal("picr: refused session", peer, protocol, &reason, advice);
    }

    pub(crate) fn log_refused_negotiation(&self, error: &NegotiationError) {
        let advice = if error.kind == NegotiationErrorKind::Absent {
            "update the peer or do not require the check"
        } else {
            "a reset does not help against a refused negotiation check"
        };
        self.log_refusal(
            "picr: refused negotiation check",
            error.peer,
            &error.ran,
            &error.reason(),
            advice,
        );
    }

    // Such a session makes no learned pin and is held against none. That is the
    // same for all sessions of the protocol, so one line is enough.
    fn log_unseen_exchange(&self, protocol: &str, outcome: &picr_core::Outcome<PeerId>) {
        let unseen = outcome
            .events
            .iter()
            .any(|event| matches!(event.kind, picr_core::EventKind::TransportUnobserved));
        if !unseen {
            return;
        }
        let due = lock(&self.shared).unseen_due(protocol);
        if due {
            tracing::warn!(protocol, advice = ADVICE_UNSEEN, "{}", UNSEEN);
        }
    }

    fn log_weaker_session(
        &self,
        peer: PeerId,
        protocol: &str,
        outcome: &picr_core::Outcome<PeerId>,
    ) {
        let Some(reason) = describe_weaker(outcome) else {
            return;
        };
        let (left_out, ok) = lock(&self.shared).weaker.allow(peer, false, Instant::now());
        if ok {
            warn_about(
                "picr: weaker session accepted",
                peer,
                protocol,
                &reason,
                "the default policy would refuse this session",
                left_out,
            );
        }
    }

    fn log_refusal(
        &self,
        message: &'static str,
        peer: PeerId,
        protocol: &str,
        reason: &str,
        advice: &'static str,
    ) {
        // The operator has named the peers with a static pin. They always get
        // their line. Otherwise strangers could use up the lines and hide the
        // one that matters.
        let named = advice == "a reset does not help against a static pin";
        let (left_out, ok) = lock(&self.shared)
            .refusals
            .allow(peer, named, Instant::now());
        if ok {
            warn_about(message, peer, protocol, reason, advice, left_out);
        }
    }

    /// Count one result of the negotiation check. A connection error is not a
    /// result.
    pub(crate) fn record_negotiation(&self, result: &Result<Exchange, ExchangeError>) {
        let mut shared = lock(&self.shared);
        let counter = match result {
            Ok(Exchange::Verified { .. }) => &mut shared.stats.negotiation_verified,
            Ok(Exchange::Absent { .. }) => &mut shared.stats.negotiation_absent,
            Err(ExchangeError::Refused(_)) => &mut shared.stats.negotiation_refused,
            Err(ExchangeError::Connection(_)) => return,
        };
        *counter = counter.saturating_add(1);
    }

    fn now(&self) -> Time {
        (self.clock)()
    }
}

// Write one line. The caller must not hold the shared guard lock, so a slow
// tracing subscriber does not hold up other handshakes.
fn warn_about(
    message: &'static str,
    peer: PeerId,
    protocol: &str,
    reason: &str,
    advice: &'static str,
    left_out: u64,
) {
    tracing::warn!(
        peer = %peer,
        protocol,
        reason,
        advice,
        left_out,
        "{}",
        message
    );
}

const NOTE_UNOBSERVED: &str = " (the transport cannot report its key exchange)";
const NOTE_UNKNOWN_SUITE: &str = " (the suite is unknown)";
const NOTE_UNGUARDED: &str = " (no guard wraps its security protocol)";
pub(crate) const ADVICE_UNGUARDED: &str = "wrap every security protocol, and leave out those that do not prove who the peer is, such as plaintext";
const ADVICE_RESET: &str = "if the peer changed on purpose, call reset(peer)";
// The security protocol in a line about a session that no guard wraps.
const UNKNOWN_PROTOCOL: &str = "unknown";

fn below_learned_pin(actual: u8, pinned: u8, note: &str) -> String {
    format!("level {actual} is below the learned pin {pinned}{note}")
}

// The reason for the line about a session that the pin store accepted although
// it is below the learned pin. The counters and the audit events have the
// findings of other kinds.
fn describe_weaker(outcome: &picr_core::Outcome<PeerId>) -> Option<String> {
    let mut note = "";
    for event in &outcome.events {
        match event.kind {
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                ..
            } => note = NOTE_UNKNOWN_SUITE,
            EventKind::Finding {
                finding: Finding::SuiteWeakened { pinned, actual },
                ..
            } => return Some(below_learned_pin(actual, pinned, note)),
            EventKind::Unauthenticated => note = NOTE_UNGUARDED,
            _ => {}
        }
    }
    None
}

// Describe a session that the pin store refused. Findings that the policy
// only logs are no reason. They can explain one: an unknown suite has level 0,
// whatever it is. The texts are the same in the guards of all four languages.
pub(crate) fn describe_refusal(outcome: &picr_core::Outcome<PeerId>) -> (String, &'static str) {
    let mut refusing = Vec::new();
    let mut note = "";
    for event in &outcome.events {
        match event.kind {
            EventKind::Finding { finding, action } => {
                if action == Action::Refuse {
                    refusing.push(finding);
                } else if finding == Finding::SuiteUnknown {
                    note = NOTE_UNKNOWN_SUITE;
                }
            }
            EventKind::TransportUnobserved => note = NOTE_UNOBSERVED,
            EventKind::Unauthenticated => note = NOTE_UNGUARDED,
            _ => {}
        }
    }

    // Without a guard, a reset could let an attacker in.
    let changed = if note == NOTE_UNGUARDED {
        ADVICE_UNGUARDED
    } else {
        ADVICE_RESET
    };
    let mut advice = changed;
    let mut reasons = Vec::new();
    for finding in refusing {
        match finding {
            Finding::SuiteUnknown => {
                reasons.push(format!("the suite is unknown{note}"));
                advice = "a reset does not help: the policy refuses unknown suites";
            }
            Finding::BelowGlobalFloor { floor, actual } => {
                reasons.push(format!(
                    "level {actual} is below the global floor {floor}{note}"
                ));
                advice = "a reset does not help against the global floor";
            }
            Finding::BelowStaticPin { pinned, actual } => {
                reasons.push(format!(
                    "level {actual} is below the static pin {pinned}{note}"
                ));
                advice = "a reset does not help against a static pin";
            }
            Finding::SuiteWeakened { pinned, actual } => {
                reasons.push(below_learned_pin(actual, pinned, note));
                if note == NOTE_UNKNOWN_SUITE && advice == changed {
                    advice = "add the suite to the registry if it is strong enough";
                }
            }
            Finding::BindingLost => {
                reasons.push("the session has no binding, but earlier sessions had one".to_owned());
            }
            Finding::PostExpiryBelowPrior { .. } | Finding::PostExpiryBindingLost => {}
        }
    }
    (reasons.join("; "), advice)
}

fn system_clock() -> Arc<Clock> {
    monotonic_clock(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    })
}

/// Repeats the latest time while `read` goes back.
fn monotonic_clock(read: impl Fn() -> Time + Send + Sync + 'static) -> Arc<Clock> {
    let last = AtomicU64::new(0);
    Arc::new(move || {
        let now = read();
        last.fetch_max(now, Ordering::Relaxed).max(now)
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
pub(crate) mod testlog {
    use std::fmt;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex, OnceLock};

    use tracing::field::{Field, Visit};
    use tracing::span;
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Default)]
    struct FieldText {
        text: String,
    }

    impl Visit for FieldText {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            if !self.text.is_empty() {
                self.text.push(' ');
            }
            self.text.push_str(&format!("{}={value:?}", field.name()));
        }
    }

    pub(crate) struct CaptureSubscriber {
        lines: Arc<Mutex<Vec<String>>>,
        next_span: AtomicU64,
        /// Runs while a line is written.
        pub(crate) at_line: Option<Box<dyn Fn() + Send + Sync>>,
    }

    pub(crate) fn capture() -> (CaptureSubscriber, Arc<Mutex<Vec<String>>>) {
        // While the process has only one subscriber, tracing asks the thread
        // that reaches a log call first whether anybody listens, and keeps the
        // answer for all threads. Another test without a subscriber would then
        // switch the call off. A second subscriber that stays prevents that.
        static SECOND: OnceLock<tracing::Dispatch> = OnceLock::new();
        SECOND.get_or_init(|| tracing::Dispatch::new(new().0));
        new()
    }

    fn new() -> (CaptureSubscriber, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        (
            CaptureSubscriber {
                lines: lines.clone(),
                next_span: AtomicU64::new(1),
                at_line: None,
            },
            lines,
        )
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(self.next_span.fetch_add(1, Ordering::Relaxed))
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            if let Some(at_line) = &self.at_line {
                at_line();
            }
            let mut fields = FieldText::default();
            event.record(&mut fields);
            let line = format!("{} {}", event.metadata().level(), fields.text);
            self.lines.lock().unwrap().push(line);
        }

        fn enter(&self, _: &span::Id) {}

        fn exit(&self, _: &span::Id) {}
    }
}

#[cfg(test)]
mod tests {
    use picr_core::{Action, EventKind, Finding, Verdict};

    use super::testlog::capture;
    use super::*;

    const T0: Time = 1_000_000;
    const HYBRID_NOISE: &str = "/noise-mlkem768-hfs/0.1.0";
    const NOISE: &str = "/noise";

    struct NoEvidence;
    impl StreamEvidence for NoEvidence {}

    fn guard(policy: PinPolicy) -> Guard {
        Guard::new(policy).expect("valid policy").with_clock(|| T0)
    }

    #[test]
    fn only_a_suite_that_ran_is_measured() {
        assert_eq!(SuiteReport::Ran(0x001d).measured(), Some(0x001d));
        assert_eq!(SuiteReport::Missing.measured(), None);
        assert_eq!(SuiteReport::Unobservable.measured(), None);
    }

    #[test]
    fn a_log_line_for_each_peer_and_a_hundred_peers_in_ten_minutes() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let peer = PeerId::random();

        let mut one_peer = LineLimit::new();
        assert_eq!(one_peer.allow(peer, false, start), (0, true));
        assert_eq!(one_peer.allow(peer, false, at(599)), (0, false));
        assert_eq!(one_peer.allow(peer, false, at(600)), (1, true));
        assert_eq!(one_peer.allow(peer, false, at(1200)), (0, true));

        let mut many_peers = LineLimit::new();
        for _ in 0..100 {
            let other = PeerId::random();
            assert_eq!(many_peers.allow(other, false, start), (0, true));
        }
        assert_eq!(many_peers.allow(peer, false, at(599)), (0, false));
        assert_eq!(many_peers.allow(peer, false, at(600)), (1, true));
    }

    #[test]
    fn a_full_store_is_logged_once_in_an_hour() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = guard(PinPolicy {
            capacity: 1,
            ..PinPolicy::default()
        });

        guard.observe(&PeerId::random(), HYBRID_NOISE, &NoEvidence);
        assert!(lines.lock().unwrap().is_empty());
        guard.observe(&PeerId::random(), HYBRID_NOISE, &NoEvidence);
        guard.observe(&PeerId::random(), HYBRID_NOISE, &NoEvidence);

        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for part in [
            "WARN",
            "picr: pin store is full",
            "pins=1 ",
            "new peers get no pin: raise the capacity of the pin policy",
        ] {
            assert!(lines[0].contains(part), "{part} missing in {}", lines[0]);
        }
        let mut shared = lock(&guard.shared);
        let written = shared.last_store_full.expect("a line was written");
        assert!(!shared.store_full_due(written + Duration::from_secs(3599)));
        assert!(shared.store_full_due(written + Duration::from_secs(3600)));
    }

    #[test]
    fn default_protocol_mapping() {
        assert_eq!(
            default_protocol_suite(NOISE),
            ProtocolSuite::Fixed(group::X25519)
        );
        assert_eq!(
            default_protocol_suite("/noise-mlkem768-hfs/0.1.0"),
            ProtocolSuite::Fixed(group::X25519_MLKEM768)
        );
        for id in ["/noise-mlkem768-hfs/0.2.0", "/noise-mlkem768-hfs/0.3.0"] {
            assert_eq!(default_protocol_suite(id), ProtocolSuite::Unknown);
        }
        assert_eq!(
            default_protocol_suite("/tls/1.0.0"),
            ProtocolSuite::TlsNegotiatedGroup
        );
        assert_eq!(
            default_protocol_suite("/future-security/1.0"),
            ProtocolSuite::Unknown
        );
    }

    fn hex_suite(value: &str) -> SuiteId {
        SuiteId::from_str_radix(
            value
                .strip_prefix("0x")
                .expect("suite id uses 0x hexadecimal"),
            16,
        )
        .expect("suite id is hexadecimal")
    }

    #[test]
    fn shared_guard_mapping_matches_default_protocols() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/guard_mapping.json"))
                .expect("guard mapping vector is valid JSON");
        assert_eq!(json["version"], 1);

        let rows = json["securityProtocols"]
            .as_array()
            .expect("security protocol rows");
        let mut file_ids = HashSet::new();
        for row in rows {
            let id = row["id"].as_str().expect("protocol row id");
            assert!(file_ids.insert(id.to_owned()), "duplicate row for {id}");
            let actual = default_protocol_suite(id);
            match row["kind"].as_str().expect("protocol row kind") {
                "fixed" => assert_eq!(
                    actual,
                    ProtocolSuite::Fixed(hex_suite(row["suite"].as_str().expect("fixed suite"))),
                    "fixed row {id}"
                ),
                "tls-negotiated-group" => assert_eq!(
                    actual,
                    ProtocolSuite::TlsNegotiatedGroup,
                    "negotiated-group row {id}"
                ),
                "unknown" => assert_eq!(actual, ProtocolSuite::Unknown, "unknown row {id}"),
                kind => panic!("unknown guard mapping row kind {kind}"),
            }
            assert!(
                matches!(row["provenance"].as_str(), Some("observed" | "asserted")),
                "bad provenance in row {id}"
            );
        }

        for (id, _) in DEFAULT_PROTOCOL_MAPPING {
            assert!(
                file_ids.contains(*id),
                "production protocol mapping {id} is missing from guard_mapping.json"
            );
        }

        for id in json["unknownExamples"]["protocols"]
            .as_array()
            .expect("unknown protocol examples")
            .iter()
            .map(|value| value.as_str().expect("unknown protocol example"))
        {
            assert!(
                !file_ids.contains(id),
                "unknown example {id} has an explicit protocol row"
            );
            assert_eq!(default_protocol_suite(id), ProtocolSuite::Unknown);
        }

        let mut suites = HashSet::new();
        let mut aliases = HashSet::new();
        for row in json["tlsGroups"].as_array().expect("TLS group rows") {
            let suite = hex_suite(row["suite"].as_str().expect("TLS group suite"));
            assert!(suites.insert(suite), "duplicate TLS group suite {suite:#x}");
            let row_aliases: Vec<&str> = row["aliases"]
                .as_array()
                .expect("TLS group aliases")
                .iter()
                .map(|value| value.as_str().expect("TLS group alias"))
                .collect();
            let canonical = row["canonical"].as_str().expect("TLS group canonical");
            assert!(
                row_aliases.contains(&canonical),
                "canonical name {canonical} missing from aliases"
            );
            for alias in row_aliases {
                assert!(aliases.insert(alias), "duplicate TLS group alias {alias}");
            }
        }
        for (canonical, suite) in [
            ("x25519", group::X25519),
            ("MLKEM768", group::MLKEM768),
            ("X25519MLKEM768", group::X25519_MLKEM768),
        ] {
            let row = json["tlsGroups"]
                .as_array()
                .expect("TLS group rows")
                .iter()
                .find(|row| row["canonical"] == canonical)
                .unwrap_or_else(|| panic!("missing TLS group row {canonical}"));
            assert_eq!(hex_suite(row["suite"].as_str().expect("suite")), suite);
        }

        let rows = json["transportProtocols"]
            .as_array()
            .expect("transport protocol rows");
        assert!(!rows.is_empty(), "transport protocol rows are empty");
        let ids: HashSet<&str> = rows
            .iter()
            .map(|row| row["id"].as_str().expect("transport protocol id"))
            .collect();
        for required in ["/quic", "/quic-v1", "/webtransport", "/webrtc-direct"] {
            assert!(ids.contains(required), "missing transport row {required}");
        }
        for row in rows {
            assert_eq!(row["kind"], "tls-negotiated-group");
            let id = row["id"].as_str().expect("transport protocol id");
            assert_eq!(
                row["support"]["rust"], "unobservable",
                "Rust support state for {id}"
            );
        }
    }

    #[test]
    fn learned_floor_and_refuse_decision() {
        let policy = PinPolicy {
            on_weakened: Action::Refuse,
            ..PinPolicy::default()
        };
        let guard = guard(policy);
        let peer = PeerId::random();
        let evidence = NoEvidence;

        let first = guard.observe(&peer, HYBRID_NOISE, &evidence);
        assert_eq!(first.verdict, Verdict::Accept);
        let pin = guard.pin(&peer).expect("hybrid session is evidence");
        assert_eq!(pin.level, 3);
        assert!(!pin.binding);
        assert_eq!(guard.before_dial(&peer).required_pq_level, 3);
        assert!(!guard.before_dial(&peer).binding_expected);

        let lowered = guard.observe(&peer, NOISE, &evidence);
        assert_eq!(lowered.verdict, Verdict::Refuse);
        assert!(lowered.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened {
                    pinned: 3,
                    actual: 0
                },
                action: Action::Refuse
            }
        )));

        let drained = guard.drain_events();
        assert_eq!(
            drained.len(),
            first.events.len() + lowered.events.len(),
            "events are queued before the wrapper acts on a verdict"
        );
    }

    #[test]
    fn plain_noise_is_not_evidence() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;

        let outcome = guard.observe(&peer, NOISE, &evidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(guard.pin(&peer).is_none());
        assert_eq!(guard.before_dial(&peer).required_pq_level, 0);
    }

    #[test]
    fn dial_queries_match_before_dial() {
        let guard = guard(PinPolicy::default());
        let evidence = NoEvidence;
        let unknown = PeerId::random();
        let hybrid = PeerId::random();
        guard.observe(&hybrid, HYBRID_NOISE, &evidence);
        let bound = PeerId::random();
        assert!(guard.restore_pin(
            bound,
            Pin {
                level: 0,
                binding: true,
                last_refreshed: T0,
                last_suite: Some(group::X25519),
            }
        ));

        for (peer, level, binding) in [(unknown, 0, false), (hybrid, 3, false), (bound, 0, true)] {
            assert_eq!(guard.required_pq_level(&peer), level);
            assert_eq!(guard.binding_expected(&peer), binding);
            let advice = guard.before_dial(&peer);
            assert_eq!(advice.required_pq_level, level);
            assert_eq!(advice.binding_expected, binding);
        }
    }

    #[test]
    fn reset_forgets_the_pin_and_queues_its_event() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        assert!(guard.reset(&peer).is_none());
        guard.observe(&peer, HYBRID_NOISE, &NoEvidence);
        guard
            .set_static_pin(peer, 1)
            .expect("level 1 is a valid static pin");
        guard.drain_events();

        let event = guard.reset(&peer).expect("the pin existed");
        assert_eq!(event.peer, peer);
        assert_eq!(event.time, T0);
        assert_eq!(
            event.kind,
            EventKind::Reset {
                level: 3,
                binding: false
            }
        );
        assert_eq!(guard.drain_events(), vec![event]);
        assert!(guard.pin(&peer).is_none());
        assert_eq!(
            guard.required_pq_level(&peer),
            1,
            "the static pin survives a reset"
        );
    }

    #[test]
    fn the_default_clock_is_the_system_time() {
        let seconds = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the clock is past 1970")
                .as_secs()
        };
        let guard = Guard::new(PinPolicy::default()).expect("valid policy");
        let peer = PeerId::random();
        let before = seconds();
        guard.observe(&peer, HYBRID_NOISE, &NoEvidence);
        let refreshed = guard.pin(&peer).expect("a new pin").last_refreshed;
        assert!((before..=seconds()).contains(&refreshed), "{refreshed}");
    }

    #[test]
    fn the_default_clock_never_goes_back() {
        let reading = Arc::new(AtomicU64::new(0));
        let system = Arc::clone(&reading);
        let clock = monotonic_clock(move || system.load(Ordering::Relaxed));
        for (now, want) in [
            (1_100_000, 1_100_000),
            (900_000, 1_100_000),
            (1_100_005, 1_100_005),
        ] {
            reading.store(now, Ordering::Relaxed);
            assert_eq!(clock(), want);
        }
    }

    #[test]
    fn pin_export_restore_round_trip() {
        let original = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;
        original.observe(&peer, HYBRID_NOISE, &evidence);

        let exported = original.export_pins();
        assert_eq!(exported.len(), 1);
        let fresh = guard(PinPolicy::default());
        assert!(fresh.restore_pin(peer, exported[0].1));
        assert_eq!(fresh.before_dial(&peer).required_pq_level, 3);
    }

    #[test]
    fn pin_persistence_boundaries_do_not_alias_store_state() {
        fn corrupt(pin: &mut Pin) {
            pin.level = 0;
            pin.binding = false;
            pin.last_refreshed = T0 + 999;
            pin.last_suite = Some(group::X25519);
        }

        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let original = Pin {
            level: 3,
            binding: true,
            last_refreshed: T0,
            last_suite: Some(group::X25519_MLKEM768),
        };

        let mut input = original;
        assert!(guard.restore_pin(peer, input));
        corrupt(&mut input);
        assert_eq!(guard.pin(&peer), Some(original));

        let mut returned = guard.pin(&peer).expect("restored pin is live");
        corrupt(&mut returned);
        assert_eq!(guard.pin(&peer), Some(original));

        let mut exported = guard.export_pins().remove(0).1;
        corrupt(&mut exported);
        assert_eq!(guard.pin(&peer), Some(original));
    }

    #[test]
    fn accepted_unknown_session_consumes_expired_pin() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        };
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = Arc::clone(&now);
        let guard = Guard::new(policy)
            .expect("valid policy")
            .with_clock(move || clock_now.load(Ordering::Relaxed));
        let peer = PeerId::random();
        let evidence = NoEvidence;

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        assert_eq!(guard.pin(&peer).map(|pin| pin.level), Some(3));

        now.store(T0 + 10, Ordering::Relaxed);
        let outcome = guard.observe(&peer, "/future-security/1.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Expired {
                level: 3,
                binding: false
            }
        )));
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(
            guard.pin(&peer).is_none(),
            "accepted unknown session must consume the expired pin"
        );
        assert!(guard.export_pins().is_empty());
    }

    #[test]
    fn refused_unknown_session_preserves_expired_pin() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        };
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = Arc::clone(&now);
        let guard = Guard::new(policy)
            .expect("valid policy")
            .with_clock(move || clock_now.load(Ordering::Relaxed));
        let peer = PeerId::random();
        let evidence = NoEvidence;
        guard.set_static_pin(peer, 3).expect("valid static pin");

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        assert_eq!(guard.pin(&peer).map(|pin| pin.level), Some(3));

        now.store(T0 + 10, Ordering::Relaxed);
        let outcome = guard.observe(&peer, "/future-security/1.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Expired {
                level: 3,
                binding: false
            }
        )));
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::BelowStaticPin {
                    pinned: 3,
                    actual: 0
                },
                action: Action::Refuse
            }
        )));
        let exported = guard.export_pins();
        assert_eq!(
            exported
                .iter()
                .find(|(exported_peer, _)| exported_peer == &peer)
                .map(|(_, pin)| pin.level),
            Some(3),
            "refused session must not consume the expired record"
        );
    }

    #[test]
    fn unobservable_session_neither_consumes_nor_refreshes_expired_pin() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        };
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = Arc::clone(&now);
        let guard = Guard::new(policy)
            .expect("valid policy")
            .with_clock(move || clock_now.load(Ordering::Relaxed));
        let peer = PeerId::random();
        let evidence = NoEvidence;

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        let original = guard
            .export_pins()
            .into_iter()
            .find(|(exported_peer, _)| exported_peer == &peer)
            .map(|(_, pin)| pin)
            .expect("hybrid session creates a pin");

        now.store(T0 + 10, Ordering::Relaxed);
        let outcome = guard.observe_unobservable(&peer);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(
            outcome
                .events
                .iter()
                .any(|event| matches!(event.kind, EventKind::TransportUnobserved))
        );
        assert!(
            !outcome
                .events
                .iter()
                .any(|event| matches!(event.kind, EventKind::Expired { .. })),
            "unobservable evidence must not trigger lazy expiry: {:?}",
            outcome.events
        );
        let exported = guard.export_pins();
        assert_eq!(
            exported
                .iter()
                .find(|(exported_peer, _)| exported_peer == &peer)
                .map(|(_, pin)| *pin),
            Some(original),
            "unobservable evidence must leave the expired record untouched"
        );
    }

    #[test]
    fn unreported_tls_group_is_unknown_below_global_floor() {
        let policy = PinPolicy {
            global_min_pq_level: 1,
            ..PinPolicy::default()
        };
        let guard = guard(policy);
        let peer = PeerId::random();
        let evidence = NoEvidence;

        let outcome = guard.observe(&peer, "/tls/1.0.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::BelowGlobalFloor {
                    floor: 1,
                    actual: 0
                },
                action: Action::Refuse
            }
        )));
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(guard.pin(&peer).is_none());
    }

    #[test]
    fn unknown_protocol_reports_unknown_suite() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;

        let outcome = guard.observe(&peer, "/future-security/1.0", &evidence);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                ..
            }
        )));
        assert!(guard.pin(&peer).is_none());
    }

    #[test]
    fn custom_mapper_can_mark_a_transport_unobservable() {
        let guard = guard(PinPolicy::default()).with_protocol_mapper(|protocol| {
            if protocol == "/private-unobservable/1.0" {
                ProtocolSuite::Unobservable
            } else {
                default_protocol_suite(protocol)
            }
        });
        let peer = PeerId::random();
        let evidence = NoEvidence;

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        let pinned = guard.pin(&peer).expect("hybrid session pins the peer");
        let outcome = guard.observe(&peer, "/private-unobservable/1.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(
            outcome
                .events
                .iter()
                .any(|event| matches!(event.kind, EventKind::TransportUnobserved))
        );
        assert_eq!(guard.pin(&peer), Some(pinned));
    }

    /// A guard whose clock the test moves explicitly, so refresh
    /// behaviour is observable without sleeping.
    fn stepped_guard(policy: PinPolicy) -> (Guard, Arc<AtomicU64>) {
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = Arc::clone(&now);
        let guard = Guard::new(policy)
            .expect("valid policy")
            .with_clock(move || clock_now.load(Ordering::Relaxed));
        (guard, now)
    }

    /// Learn a level 3 pin on session A, then return the pinned record.
    fn learned_hybrid_pin(guard: &Guard, peer: &PeerId) -> Pin {
        let outcome = guard.observe(peer, HYBRID_NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        guard.pin(peer).expect("hybrid session creates a pin")
    }

    #[test]
    fn quic_pin_then_same_suite_session_is_accepted() {
        let (guard, now) = stepped_guard(PinPolicy::default());
        let peer = PeerId::random();
        learned_hybrid_pin(&guard, &peer);

        now.store(T0 + 5, Ordering::Relaxed);
        let outcome = guard.observe(&peer, HYBRID_NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(!outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened { .. },
                ..
            }
        )));
        assert_eq!(guard.pin(&peer).map(|pin| pin.level), Some(3));
    }

    #[test]
    fn quic_pin_then_classical_session_is_refused_and_pin_unchanged() {
        let (guard, now) = stepped_guard(PinPolicy::default());
        let peer = PeerId::random();
        let original = learned_hybrid_pin(&guard, &peer);

        now.store(T0 + 5, Ordering::Relaxed);
        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened {
                    pinned: 3,
                    actual: 0
                },
                action: Action::Refuse
            }
        )));
        assert_eq!(
            guard.pin(&peer),
            Some(original),
            "refused weakened session must not refresh or lower the pin"
        );
    }

    #[test]
    fn quic_pin_then_unobservable_session_is_accepted_and_pin_untouched() {
        let (guard, now) = stepped_guard(PinPolicy::default());
        let peer = PeerId::random();
        let original = learned_hybrid_pin(&guard, &peer);

        // Move the clock so a refresh would be visible in last_refreshed.
        now.store(T0 + 5, Ordering::Relaxed);
        let outcome = guard.observe_unobservable(&peer);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(
            outcome
                .events
                .iter()
                .any(|event| matches!(event.kind, EventKind::TransportUnobserved))
        );
        assert!(!outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened { .. },
                ..
            }
        )));
        assert_eq!(
            guard.pin(&peer),
            Some(original),
            "unobservable session must neither read-update nor write the pin"
        );
    }

    #[test]
    fn unknown_suite_action_refuses_session() {
        let policy = PinPolicy {
            on_unknown_suite: Action::Refuse,
            ..PinPolicy::default()
        };
        let guard = guard(policy);
        let peer = PeerId::random();
        let evidence = NoEvidence;

        let outcome = guard.observe(&peer, "/future-security/1.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Refuse
            }
        )));
        assert!(guard.pin(&peer).is_none());
    }

    /// `docs/ADOPTION.md`, "Withdrawing a suite".
    #[test]
    fn a_withdrawn_suite_is_refused_on_first_contact() {
        let registry = SuiteRegistry::standard()
            .without(&[group::X25519_MLKEM768])
            .expect("a suite of the standard registry");
        let guard = guard(PinPolicy {
            on_unknown_suite: Action::Refuse,
            ..PinPolicy::default()
        })
        .with_registry(registry);
        let peer = PeerId::random();

        let outcome = guard.observe(&peer, HYBRID_NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert_eq!(outcome.events.len(), 1, "{:?}", outcome.events);
        assert_eq!(outcome.events[0].suite, Some(group::X25519_MLKEM768));
        assert!(matches!(
            outcome.events[0].kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Refuse
            }
        ));
        assert!(guard.pin(&peer).is_none());

        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept, "X25519 is still known");
    }

    #[test]
    fn unreadable_tls_group_after_pin_is_refused_by_default_policy() {
        // The default policy refuses a weakened session (`on_weakened`) and
        // only logs unknown suites (`on_unknown_suite`). An unreadable TLS
        // group is level 0, so the refusal comes from the weakened finding.
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        let pinned = guard.pin(&peer).expect("hybrid session pins the peer");
        assert_eq!(pinned.level, 3);

        let outcome = guard.observe(&peer, "/tls/1.0.0", &evidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened {
                    pinned: 3,
                    actual: 0
                },
                action: Action::Refuse
            }
        )));
        assert_eq!(
            guard.pin(&peer),
            Some(pinned),
            "a refused unreadable-group session must not change the pin"
        );
    }

    #[test]
    fn unobservable_session_after_pin_is_accepted_and_leaves_pin_unchanged() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;

        guard.observe(&peer, HYBRID_NOISE, &evidence);
        let pinned = guard.pin(&peer).expect("hybrid session pins the peer");

        let outcome = guard.observe_unobservable(&peer);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert!(outcome.events.iter().any(|event| matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log
            }
        )));
        assert!(
            outcome
                .events
                .iter()
                .any(|event| matches!(event.kind, EventKind::TransportUnobserved))
        );
        assert!(
            !outcome.events.iter().any(|event| matches!(
                event.kind,
                EventKind::Finding {
                    finding: Finding::SuiteWeakened { .. },
                    ..
                }
            )),
            "unobservable evidence must not mint a weakened finding"
        );
        assert_eq!(
            guard.pin(&peer),
            Some(pinned),
            "unobservable session must leave the live pin unchanged"
        );
    }

    #[test]
    fn stats_start_at_zero() {
        let guard = guard(PinPolicy::default());
        assert_eq!(guard.stats(), GuardStats::default());
    }

    #[test]
    fn stats_count_accepted_classical_and_pq_sessions() {
        let guard = guard(PinPolicy::default());
        let evidence = NoEvidence;

        let classical = guard.observe(&PeerId::random(), NOISE, &evidence);
        let pq = guard.observe(&PeerId::random(), HYBRID_NOISE, &evidence);
        assert_eq!(classical.verdict, Verdict::Accept);
        assert_eq!(pq.verdict, Verdict::Accept);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 2,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_refused_downgrade() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let evidence = NoEvidence;

        assert_eq!(
            guard.observe(&peer, HYBRID_NOISE, &evidence).verdict,
            Verdict::Accept
        );
        assert_eq!(
            guard.observe(&peer, NOISE, &evidence).verdict,
            Verdict::Refuse
        );
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                refused: 1,
                suite_weakened: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_report_only_downgrade_as_accepted() {
        let policy = PinPolicy {
            on_weakened: Action::Log,
            ..PinPolicy::default()
        };
        let guard = guard(policy);
        let peer = PeerId::random();
        let evidence = NoEvidence;

        assert_eq!(
            guard.observe(&peer, HYBRID_NOISE, &evidence).verdict,
            Verdict::Accept
        );
        assert_eq!(
            guard.observe(&peer, NOISE, &evidence).verdict,
            Verdict::Accept
        );
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 2,
                suite_weakened: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_multiple_findings_from_one_session() {
        let policy = PinPolicy {
            global_min_pq_level: 1,
            ..PinPolicy::default()
        };
        let guard = guard(policy);
        let outcome = guard.observe(&PeerId::random(), "/future-security/1.0", &NoEvidence);

        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert_eq!(
            guard.stats(),
            GuardStats {
                refused: 1,
                below_global_floor: 1,
                suite_unknown: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn level_0_takes_a_static_pin_back() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        for (level, verdict) in [(3, Verdict::Refuse), (0, Verdict::Accept)] {
            guard.set_static_pin(peer, level).expect("valid static pin");
            assert_eq!(guard.required_pq_level(&peer), level);
            assert_eq!(guard.observe(&peer, NOISE, &NoEvidence).verdict, verdict);
        }
    }

    #[test]
    fn stats_count_below_static_pin() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        guard.set_static_pin(peer, 1).expect("valid static pin");

        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert_eq!(
            guard.stats(),
            GuardStats {
                refused: 1,
                below_static_pin: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_binding_lost() {
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        assert!(guard.restore_pin(
            peer,
            Pin {
                level: 0,
                binding: true,
                last_refreshed: T0,
                last_suite: Some(group::X25519),
            }
        ));

        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                binding_lost: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_post_expiry_below_prior() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        };
        let (guard, now) = stepped_guard(policy);
        let peer = PeerId::random();
        assert!(guard.restore_pin(
            peer,
            Pin {
                level: 3,
                binding: false,
                last_refreshed: T0,
                last_suite: Some(group::X25519_MLKEM768),
            }
        ));

        now.store(T0 + 10, Ordering::Relaxed);
        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                post_expiry_below_prior: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_post_expiry_binding_lost() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        };
        let (guard, now) = stepped_guard(policy);
        let peer = PeerId::random();
        assert!(guard.restore_pin(
            peer,
            Pin {
                level: 0,
                binding: true,
                last_refreshed: T0,
                last_suite: Some(group::X25519),
            }
        ));

        now.store(T0 + 10, Ordering::Relaxed);
        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                post_expiry_binding_lost: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_repeated_refusals_across_expiry() {
        let (guard, now) = stepped_guard(PinPolicy {
            global_min_pq_level: 1,
            max_age: 10,
            ..PinPolicy::default()
        });
        let guard = guard.with_audit_capacity(1);
        let peer = PeerId::random();
        let pin = Pin {
            level: 3,
            binding: true,
            last_refreshed: T0,
            last_suite: None,
        };
        assert!(guard.restore_pin(peer, pin));

        // Unobservable QUIC sessions still count when the global floor refuses.
        for _ in 0..2 {
            assert_eq!(guard.observe_unobservable(&peer).verdict, Verdict::Refuse);
        }
        guard.set_static_pin(peer, 2).unwrap();
        // Both retries see the same pin. Refusal cannot consume expiry.
        for time in [T0, T0 + 10] {
            now.store(time, Ordering::Relaxed);
            for _ in 0..2 {
                assert_eq!(
                    guard.observe(&peer, NOISE, &NoEvidence).verdict,
                    Verdict::Refuse
                );
            }
        }
        assert!(guard.dropped_events() > 0);
        assert_eq!(guard.export_pins(), vec![(peer, pin)]);
        assert_eq!(
            guard.stats(),
            GuardStats {
                refused: 6,
                below_global_floor: 6,
                below_static_pin: 4,
                suite_unknown: 2,
                transport_unobserved: 2,
                suite_weakened: 2,
                binding_lost: 2,
                post_expiry_below_prior: 2,
                post_expiry_binding_lost: 2,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_unobservable_transport_session() {
        let guard = guard(PinPolicy::default());
        let outcome = guard.observe_unobservable(&PeerId::random());

        assert_eq!(outcome.verdict, Verdict::Accept);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                suite_unknown: 1,
                transport_unobserved: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_are_not_dropped_with_audit_events() {
        let guard = guard(PinPolicy::default()).with_audit_capacity(0);
        let evidence = NoEvidence;
        for _ in 0..3 {
            assert_eq!(
                guard
                    .observe(&PeerId::random(), "/future-security/1.0", &evidence)
                    .verdict,
                Verdict::Accept
            );
        }

        assert!(guard.drain_events().is_empty());
        assert!(guard.dropped_events() > 0);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 3,
                suite_unknown: 3,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_snapshots_are_independent_copies() {
        let guard = guard(PinPolicy::default());
        guard.observe(&PeerId::random(), NOISE, &NoEvidence);
        let mut snapshot = guard.stats();
        snapshot.accepted = u64::MAX;
        snapshot.suite_weakened = u64::MAX;
        assert_eq!(snapshot.accepted, u64::MAX);
        assert_eq!(snapshot.suite_weakened, u64::MAX);

        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                ..GuardStats::default()
            }
        );
    }

    #[test]
    fn stats_count_sessions_that_miss_a_pin_because_the_store_is_full() {
        let guard = guard(PinPolicy {
            capacity: 1,
            ..PinPolicy::default()
        });
        let first = PeerId::random();
        let second = PeerId::random();
        assert_eq!(
            guard.observe(&first, HYBRID_NOISE, &NoEvidence).verdict,
            Verdict::Accept
        );
        assert_eq!(
            guard.observe(&second, HYBRID_NOISE, &NoEvidence).verdict,
            Verdict::Accept
        );
        let stats = guard.stats();
        assert_eq!(stats.accepted, 2);
        assert_eq!(stats.store_full, 1);
        assert!(guard.pin(&second).is_none());
    }

    #[test]
    fn stats_are_consistent_under_concurrent_observation() {
        const WORKERS: usize = 8;
        const PEERS_PER_WORKER: usize = 10;

        let guard = guard(PinPolicy::default());
        std::thread::scope(|scope| {
            for _ in 0..WORKERS {
                let worker_guard = guard.clone();
                scope.spawn(move || {
                    let evidence = NoEvidence;
                    for _ in 0..PEERS_PER_WORKER {
                        let peer = PeerId::random();
                        assert_eq!(
                            worker_guard.observe(&peer, HYBRID_NOISE, &evidence).verdict,
                            Verdict::Accept
                        );
                        assert_eq!(
                            worker_guard.observe(&peer, NOISE, &evidence).verdict,
                            Verdict::Refuse
                        );
                    }
                });
            }
        });

        let sessions = (WORKERS * PEERS_PER_WORKER) as u64;
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: sessions,
                refused: sessions,
                suite_weakened: sessions,
                ..GuardStats::default()
            }
        );
    }

    /// Observe `count` unknown-suite sessions and return every event they
    /// produced, in observation order.
    fn unknown_session_events(guard: &Guard, count: usize) -> Vec<AuditEvent<PeerId>> {
        let peer = PeerId::random();
        let evidence = NoEvidence;
        (0..count)
            .flat_map(|_| {
                guard
                    .observe(&peer, "/future-security/1.0", &evidence)
                    .events
            })
            .collect()
    }

    #[test]
    fn audit_queue_within_capacity_drops_nothing() {
        let guard = guard(PinPolicy::default());
        let observed = unknown_session_events(&guard, 2);

        assert_eq!(guard.drain_events(), observed);
        assert_eq!(guard.dropped_events(), 0);
    }

    #[test]
    fn audit_queue_drops_oldest_and_counts_loss() {
        let guard = guard(PinPolicy::default()).with_audit_capacity(4);
        let observed = unknown_session_events(&guard, 10);
        assert!(observed.len() > 4);

        let drained = guard.drain_events();
        assert_eq!(drained, observed[observed.len() - 4..].to_vec());
        assert_eq!(guard.dropped_events(), (observed.len() - 4) as u64);
        assert!(guard.drain_events().is_empty());
    }

    #[test]
    fn audit_drain_does_not_reset_dropped_count() {
        let guard = guard(PinPolicy::default()).with_audit_capacity(1);
        let first = unknown_session_events(&guard, 3);
        guard.drain_events();
        let dropped = guard.dropped_events();
        assert_eq!(dropped, (first.len() - 1) as u64);

        let second = unknown_session_events(&guard, 2);
        assert_eq!(guard.drain_events().len(), 1);
        assert_eq!(guard.dropped_events(), dropped + (second.len() - 1) as u64);
    }

    #[test]
    fn zero_audit_capacity_keeps_nothing_and_counts_everything() {
        let guard = guard(PinPolicy::default()).with_audit_capacity(0);
        let observed = unknown_session_events(&guard, 3);

        assert!(guard.drain_events().is_empty());
        assert_eq!(guard.dropped_events(), observed.len() as u64);
    }

    #[test]
    fn default_audit_capacity_is_bounded() {
        assert_eq!(DEFAULT_AUDIT_CAPACITY, 1024);
        let guard = guard(PinPolicy::default());
        let observed = unknown_session_events(&guard, DEFAULT_AUDIT_CAPACITY + 100);
        assert!(observed.len() > DEFAULT_AUDIT_CAPACITY);

        let drained = guard.drain_events();
        assert_eq!(drained.len(), DEFAULT_AUDIT_CAPACITY);
        assert_eq!(
            drained,
            observed[observed.len() - DEFAULT_AUDIT_CAPACITY..].to_vec()
        );
        assert_eq!(
            guard.dropped_events(),
            (observed.len() - DEFAULT_AUDIT_CAPACITY) as u64
        );
    }

    #[test]
    fn refusal_reasons_and_advice_match_the_cross_language_table() {
        let peer = PeerId::random();
        let event = |kind| AuditEvent {
            peer,
            time: T0,
            suite: None,
            binding_verified: false,
            kind,
        };
        let outcome = |events| picr_core::Outcome {
            verdict: Verdict::Refuse,
            events,
        };
        let finding = |finding, action| EventKind::Finding { finding, action };

        let (reason, advice) = describe_refusal(&outcome(vec![event(finding(
            Finding::SuiteUnknown,
            Action::Refuse,
        ))]));
        assert_eq!(reason, "the suite is unknown");
        assert_eq!(
            advice,
            "a reset does not help: the policy refuses unknown suites"
        );

        let weakened = Finding::SuiteWeakened {
            pinned: 3,
            actual: 0,
        };
        let (reason, advice) =
            describe_refusal(&outcome(vec![event(finding(weakened, Action::Refuse))]));
        assert_eq!(reason, "level 0 is below the learned pin 3");
        assert_eq!(advice, "if the peer changed on purpose, call reset(peer)");

        let (reason, advice) = describe_refusal(&outcome(vec![
            event(finding(Finding::SuiteUnknown, Action::Log)),
            event(finding(weakened, Action::Refuse)),
        ]));
        assert_eq!(
            reason,
            "level 0 is below the learned pin 3 (the suite is unknown)"
        );
        assert_eq!(
            advice,
            "add the suite to the registry if it is strong enough"
        );

        // The advice about the floor stays.
        let (reason, advice) = describe_refusal(&outcome(vec![
            event(finding(Finding::SuiteUnknown, Action::Log)),
            event(finding(
                Finding::BelowGlobalFloor {
                    floor: 1,
                    actual: 0,
                },
                Action::Refuse,
            )),
            event(finding(weakened, Action::Refuse)),
        ]));
        assert_eq!(
            reason,
            "level 0 is below the global floor 1 (the suite is unknown); \
             level 0 is below the learned pin 3 (the suite is unknown)"
        );
        assert_eq!(advice, "a reset does not help against the global floor");

        let (reason, advice) = describe_refusal(&outcome(vec![
            event(finding(
                Finding::BelowStaticPin {
                    pinned: 3,
                    actual: 0,
                },
                Action::Refuse,
            )),
            event(EventKind::TransportUnobserved),
        ]));
        assert_eq!(
            reason,
            "level 0 is below the static pin 3 (the transport cannot report its key exchange)"
        );
        assert_eq!(advice, "a reset does not help against a static pin");

        let (reason, advice) = describe_refusal(&outcome(vec![event(finding(
            Finding::BindingLost,
            Action::Refuse,
        ))]));
        assert_eq!(
            reason,
            "the session has no binding, but earlier sessions had one"
        );
        assert_eq!(advice, "if the peer changed on purpose, call reset(peer)");
    }

    #[test]
    fn refusal_log_line_reason_throttle_and_reset() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = guard(PinPolicy {
            global_min_pq_level: 1,
            ..PinPolicy::default()
        });
        let peer = PeerId::random();
        let outcome = guard.observe(&peer, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);

        guard.log_refused_session(peer, NOISE, &outcome);
        guard.log_refused_session(peer, NOISE, &outcome);
        assert_eq!(lines.lock().unwrap().len(), 1);
        let line = lines.lock().unwrap()[0].clone();
        for part in [
            "message=picr: refused session",
            "level 0 is below the global floor 1",
            "a reset does not help against the global floor",
            "left_out=0",
        ] {
            assert!(line.contains(part), "{part} missing in {line}");
        }

        guard.reset(&peer);
        guard.log_refused_session(peer, NOISE, &outcome);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("left_out=1"), "{}", lines[1]);
    }

    #[test]
    fn refusal_log_limits_strangers_but_not_static_pin_peers() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let policy = PinPolicy {
            global_min_pq_level: 1,
            ..PinPolicy::default()
        };
        let named = PeerId::random();
        let guard = guard(policy);

        for _ in 0..LOG_PEERS {
            let peer = PeerId::random();
            let outcome = guard.observe(&peer, NOISE, &NoEvidence);
            guard.log_refused_session(peer, NOISE, &outcome);
        }
        assert_eq!(lines.lock().unwrap().len(), LOG_PEERS);

        let stranger = PeerId::random();
        let outcome = guard.observe(&stranger, NOISE, &NoEvidence);
        guard.log_refused_session(stranger, NOISE, &outcome);
        assert_eq!(lines.lock().unwrap().len(), LOG_PEERS);

        guard.set_static_pin(named, 3).unwrap();
        let outcome = guard.observe(&named, NOISE, &NoEvidence);
        assert_eq!(outcome.verdict, Verdict::Refuse);
        guard.log_refused_session(named, NOISE, &outcome);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), LOG_PEERS + 1);
        let line = &lines[LOG_PEERS];
        assert!(line.contains("level 0 is below the static pin 3"), "{line}");
        assert!(
            line.contains("a reset does not help against a static pin"),
            "{line}"
        );
    }

    /// Judge one session as the transports do. This writes its line.
    fn judge(guard: &Guard, peer: PeerId, protocol: &str) -> Verdict {
        let outcome = guard.observe(&peer, protocol, &NoEvidence);
        let verdict = outcome.verdict;
        let checked = guard.check_verdict(peer, protocol.to_owned(), outcome);
        assert_eq!(checked.is_ok(), verdict == Verdict::Accept);
        verdict
    }

    /// The same for a transport that cannot report its key exchange.
    fn judge_unseen(guard: &Guard, peer: PeerId, protocol: &str) -> Verdict {
        let outcome = guard.observe_unobservable(&peer);
        let verdict = outcome.verdict;
        let checked = guard.check_verdict(peer, protocol.to_owned(), outcome);
        assert_eq!(checked.is_ok(), verdict == Verdict::Accept);
        verdict
    }

    fn pin(level: u8, binding: bool, last_refreshed: Time) -> Pin {
        Pin {
            level,
            binding,
            last_refreshed,
            last_suite: None,
        }
    }

    #[test]
    fn weaker_session_log_line_names_reason_and_advice() {
        for (protocol, reason) in [
            (NOISE, "level 0 is below the learned pin 3"),
            (
                "/future/1.0.0",
                "level 0 is below the learned pin 3 (the suite is unknown)",
            ),
        ] {
            let (subscriber, lines) = capture();
            let _default = tracing::subscriber::set_default(subscriber);
            let guard = guard(PinPolicy::report_only());
            let peer = PeerId::random();
            // The session loses the binding too. That is not in the line.
            assert!(guard.restore_pin(peer, pin(3, true, T0)));

            assert_eq!(judge(&guard, peer, protocol), Verdict::Accept);
            assert_eq!(
                *lines.lock().unwrap(),
                [format!(
                    "WARN message=picr: weaker session accepted peer={peer} protocol={protocol:?} \
                     reason={reason:?} advice=\"the default policy would refuse this session\" \
                     left_out=0"
                )]
            );
        }
    }

    // The guards for Go and JavaScript have the same cases in their tests.
    #[test]
    fn a_session_that_nobody_wraps_is_held_against_every_pin_and_changes_nothing() {
        struct Case {
            name: &'static str,
            policy: PinPolicy,
            pin: Option<Pin>,
            static_pin: u8,
            stats: GuardStats,
            line: Option<(&'static str, &'static str)>,
        }
        let plain = Case {
            name: "no pin",
            policy: PinPolicy {
                max_age: 10,
                ..PinPolicy::default()
            },
            pin: None,
            static_pin: 0,
            stats: GuardStats {
                accepted: 1,
                suite_unknown: 1,
                ..GuardStats::default()
            },
            line: None,
        };
        let policy = plain.policy.clone();
        let refused = GuardStats {
            accepted: 0,
            refused: 1,
            ..plain.stats
        };
        for case in [
            Case {
                name: "learned pin of the lowest level",
                pin: Some(pin(1, false, T0)),
                stats: GuardStats {
                    suite_weakened: 1,
                    ..refused
                },
                line: Some((
                    "level 0 is below the learned pin 1 (no guard wraps its security protocol)",
                    ADVICE_UNGUARDED,
                )),
                policy: policy.clone(),
                ..plain
            },
            Case {
                name: "learned pin",
                pin: Some(pin(3, false, T0)),
                stats: GuardStats {
                    suite_weakened: 1,
                    ..refused
                },
                line: Some((
                    "level 0 is below the learned pin 3 (no guard wraps its security protocol)",
                    ADVICE_UNGUARDED,
                )),
                policy: policy.clone(),
                ..plain
            },
            Case {
                name: "learned pin, report only",
                policy: PinPolicy::report_only(),
                pin: Some(pin(3, false, T0)),
                stats: GuardStats {
                    suite_weakened: 1,
                    ..plain.stats
                },
                line: Some((
                    "level 0 is below the learned pin 3 (no guard wraps its security protocol)",
                    "the default policy would refuse this session",
                )),
                ..plain
            },
            Case {
                name: "static pin, report only",
                policy: PinPolicy::report_only(),
                static_pin: 1,
                stats: GuardStats {
                    below_static_pin: 1,
                    ..refused
                },
                line: Some((
                    "level 0 is below the static pin 1 (no guard wraps its security protocol)",
                    "a reset does not help against a static pin",
                )),
                ..plain
            },
            Case {
                name: "binding",
                policy: PinPolicy {
                    on_binding_lost: Action::Refuse,
                    ..policy.clone()
                },
                pin: Some(pin(0, true, T0)),
                stats: GuardStats {
                    binding_lost: 1,
                    ..refused
                },
                line: Some((
                    "the session has no binding, but earlier sessions had one",
                    ADVICE_UNGUARDED,
                )),
                ..plain
            },
            Case {
                name: "global floor",
                policy: PinPolicy {
                    global_min_pq_level: 1,
                    ..policy.clone()
                },
                stats: GuardStats {
                    below_global_floor: 1,
                    ..refused
                },
                line: Some((
                    "level 0 is below the global floor 1 (no guard wraps its security protocol)",
                    "a reset does not help against the global floor",
                )),
                ..plain
            },
            Case {
                name: "unknown suite",
                policy: PinPolicy {
                    on_unknown_suite: Action::Refuse,
                    ..policy.clone()
                },
                stats: refused,
                line: Some((
                    "the suite is unknown (no guard wraps its security protocol)",
                    "a reset does not help: the policy refuses unknown suites",
                )),
                ..plain
            },
            Case {
                name: "expired pin",
                pin: Some(pin(3, true, T0 - 10)),
                policy: policy.clone(),
                ..plain
            },
            plain,
        ] {
            let name = case.name;
            let (subscriber, lines) = capture();
            let _default = tracing::subscriber::set_default(subscriber);
            let guard = guard(case.policy);
            let peer = PeerId::random();
            guard.set_static_pin(peer, case.static_pin).unwrap();
            if let Some(pin) = case.pin {
                assert!(guard.restore_pin(peer, pin), "{name}");
            }
            let before = guard.export_pins();

            let result = guard.check_unguarded(peer);
            assert_eq!(guard.stats(), case.stats, "{name}");
            assert_eq!(result.is_err(), case.stats.refused == 1, "{name}");
            assert_eq!(guard.export_pins(), before, "{name}");
            let events = guard.drain_events();
            if let Err(error) = result {
                assert_eq!((error.peer, &*error.protocol), (peer, "unknown"));
                assert_eq!(error.outcome.events, events, "{name}");
            }
            let unauthenticated = |event: &&AuditEvent<_>| event.kind == EventKind::Unauthenticated;
            assert_eq!(events.iter().filter(unauthenticated).count(), 1, "{name}");
            let message = if case.stats.refused == 1 {
                "refused session"
            } else {
                "weaker session accepted"
            };
            let expected: Vec<String> = case
                .line
                .iter()
                .map(|(reason, advice)| {
                    format!(
                        "WARN message=picr: {message} peer={peer} protocol=\"unknown\" \
                         reason={reason:?} advice={advice:?} left_out=0"
                    )
                })
                .collect();
            assert_eq!(*lines.lock().unwrap(), expected, "{name}");
            if case.static_pin > 0 {
                guard.set_static_pin(peer, 0).unwrap();
                assert!(guard.check_unguarded(peer).is_ok(), "taken back");
            }
        }
    }

    #[test]
    fn weaker_session_log_ignores_other_findings() {
        let policy = PinPolicy {
            max_age: 10,
            ..PinPolicy::report_only()
        };
        for (protocol, last_refreshed, expected) in [
            // First contact.
            (NOISE, None, GuardStats::default()),
            (
                HYBRID_NOISE,
                Some(T0),
                GuardStats {
                    binding_lost: 1,
                    ..GuardStats::default()
                },
            ),
            (
                "/future/1.0.0",
                None,
                GuardStats {
                    suite_unknown: 1,
                    ..GuardStats::default()
                },
            ),
            // The pin has expired.
            (
                NOISE,
                Some(T0 - 10),
                GuardStats {
                    post_expiry_below_prior: 1,
                    post_expiry_binding_lost: 1,
                    ..GuardStats::default()
                },
            ),
        ] {
            let (subscriber, lines) = capture();
            let _default = tracing::subscriber::set_default(subscriber);
            let guard = guard(policy.clone());
            let peer = PeerId::random();
            if let Some(last_refreshed) = last_refreshed {
                assert!(guard.restore_pin(peer, pin(3, true, last_refreshed)));
            }

            assert_eq!(judge(&guard, peer, protocol), Verdict::Accept);
            // The counters show that the session had the finding.
            assert_eq!(
                guard.stats(),
                GuardStats {
                    accepted: 1,
                    ..expected
                }
            );
            assert_eq!(*lines.lock().unwrap(), Vec::<String>::new());
        }
    }

    fn unseen_line(protocol: &str) -> String {
        format!(
            "WARN message=picr: cannot see the key exchange protocol={protocol:?} \
             advice=\"no learned pin is made or checked for such sessions, \
             see 'What the guard sees' in the README\""
        )
    }

    #[test]
    fn an_unseen_key_exchange_is_logged() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = guard(PinPolicy::report_only());
        let (pinned, named) = (PeerId::random(), PeerId::random());
        assert!(guard.restore_pin(pinned, pin(3, true, T0)));
        guard.set_static_pin(named, 1).unwrap();

        // A refused session has a line of its own, and does not use up this
        // one.
        assert_eq!(judge_unseen(&guard, named, "quic-v1"), Verdict::Refuse);
        let refused = std::mem::take(&mut *lines.lock().unwrap());
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("picr: refused session"), "{refused:?}");

        assert_eq!(judge_unseen(&guard, pinned, "quic-v1"), Verdict::Accept);
        assert_eq!(*lines.lock().unwrap(), [unseen_line("quic-v1")]);
        assert_eq!(
            guard.stats(),
            GuardStats {
                accepted: 1,
                refused: 1,
                below_static_pin: 1,
                suite_unknown: 2,
                transport_unobserved: 2,
                ..GuardStats::default()
            }
        );
    }

    // The line is about the installation and not about a peer. The host chooses
    // the names of the protocols, so their number has a limit.
    #[test]
    fn an_unseen_key_exchange_is_logged_once_for_each_protocol() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = guard(PinPolicy::default());
        let mut expected = Vec::new();
        for i in 0..20 {
            let name = format!("/private/{i}");
            if i < 16 {
                expected.push(unseen_line(&name));
            }
            for _ in 0..2 {
                let verdict = judge_unseen(&guard, PeerId::random(), &name);
                assert_eq!(verdict, Verdict::Accept);
            }
            assert_eq!(*lines.lock().unwrap(), expected);
        }
    }

    // A slow subscriber must not hold up other handshakes.
    #[test]
    fn the_guard_is_unlocked_while_it_logs() {
        let guard = guard(PinPolicy {
            capacity: 1,
            ..PinPolicy::report_only()
        });
        let (mut subscriber, lines) = capture();
        let shared = guard.shared.clone();
        subscriber.at_line = Some(Box::new(move || {
            assert!(shared.try_lock().is_ok(), "the guard holds its lock");
        }));
        let _default = tracing::subscriber::set_default(subscriber);

        let peer = PeerId::random();
        assert!(guard.restore_pin(peer, pin(3, false, T0)));
        judge(&guard, PeerId::random(), HYBRID_NOISE);
        judge_unseen(&guard, peer, "quic-v1");
        judge(&guard, peer, NOISE);
        guard.set_static_pin(peer, 3).unwrap();
        judge(&guard, peer, NOISE);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 4, "{lines:?}");
        for (line, message) in lines.iter().zip([
            STORE_FULL,
            UNSEEN,
            "picr: weaker session accepted",
            "picr: refused session",
        ]) {
            assert!(line.contains(message), "{message} missing in {line}");
        }
    }

    // Lines about accepted sessions must never use up the line of a refusal.
    #[test]
    fn weaker_session_log_has_limits_of_its_own() {
        // The policy refuses an unknown suite here and only logs the lower
        // level.
        let policy = PinPolicy {
            on_unknown_suite: Action::Refuse,
            ..PinPolicy::report_only()
        };
        const WEAKER: &str = "picr: weaker session accepted";
        const REFUSED: &str = "picr: refused session";
        let connect = |guard: &Guard, peer: PeerId, message: &str| {
            if message == WEAKER {
                guard.restore_pin(peer, pin(3, false, T0));
                assert_eq!(judge(guard, peer, NOISE), Verdict::Accept);
            } else {
                assert_eq!(judge(guard, peer, "/future/1.0.0"), Verdict::Refuse);
            }
        };
        // The end of each line with this message.
        let left_out = |lines: &Mutex<Vec<String>>, message: &str| -> Vec<String> {
            let lines = lines.lock().unwrap();
            lines
                .iter()
                .filter(|line| line.contains(message))
                .map(|line| line.rsplit(' ').next().unwrap().to_owned())
                .collect()
        };

        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let first = guard(policy.clone());
        let peer = PeerId::random();
        for expected in [vec!["left_out=0"], vec!["left_out=0", "left_out=2"]] {
            for _ in 0..3 {
                connect(&first, peer, WEAKER);
                connect(&first, peer, REFUSED);
            }
            assert_eq!(left_out(&lines, WEAKER), expected);
            assert_eq!(left_out(&lines, REFUSED), expected);
            first.reset(&peer);
        }

        for (many, late) in [(WEAKER, REFUSED), (REFUSED, WEAKER)] {
            lines.lock().unwrap().clear();
            let guard = guard(policy.clone());
            for _ in 0..=LOG_PEERS {
                connect(&guard, PeerId::random(), many);
            }
            assert_eq!(left_out(&lines, many).len(), LOG_PEERS);
            connect(&guard, PeerId::random(), late);
            assert_eq!(left_out(&lines, late), ["left_out=0"]);
        }
    }

    #[test]
    fn negotiation_refusal_log_names_reason_and_advice() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = guard(PinPolicy::default());
        let peer = PeerId::random();
        let error = NegotiationError {
            peer,
            ran: NOISE.to_owned(),
            kind: NegotiationErrorKind::Absent,
        };
        guard.log_refused_negotiation(&error);
        let line = lines.lock().unwrap()[0].clone();
        for part in [
            "message=picr: refused negotiation check",
            "the peer does not run the check",
            "update the peer or do not require the check",
        ] {
            assert!(line.contains(part), "{part} missing in {line}");
        }
    }

    #[test]
    fn unguarded_transport_observation_is_on_by_default() {
        let guard = guard(PinPolicy::default());
        assert!(guard.observe_unguarded_transports());

        let opted_out = guard.with_observe_unguarded_transports(false);
        assert!(!opted_out.observe_unguarded_transports());
    }

    #[test]
    fn concurrent_clock_samples_must_be_monotone_in_store_order() {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let (sampled, started) = channel();
        let (resume, paused) = channel();
        let paused = Mutex::new(paused);
        let ticks = AtomicU64::new(T0);
        let guard = Guard::new(PinPolicy {
            max_age: 10,
            ..PinPolicy::default()
        })
        .unwrap()
        .with_clock(move || {
            // Each sample is strictly increasing. Simulate descheduling
            // immediately after the first thread samples the wall clock.
            let t = ticks.fetch_add(10, Ordering::SeqCst);
            if t == T0 {
                sampled.send(()).unwrap();
                let _ = paused.lock().unwrap().recv_timeout(Duration::from_secs(2));
            }
            t
        });
        let peer = PeerId::random();
        std::thread::scope(|scope| {
            scope.spawn(|| guard.observe(&peer, HYBRID_NOISE, &NoEvidence));
            started.recv_timeout(Duration::from_secs(5)).unwrap();
            guard.observe(&peer, "/future-security/1.0", &NoEvidence);
            resume.send(()).unwrap();
        });
        let events = guard.drain_events();
        let times: Vec<_> = events.iter().map(|event| event.time).collect();
        assert!(times.is_sorted(), "store processed times {times:?}");
        // In either serial order, a pin remaining in storage is still live
        // at the time of the last observation.
        for (_, pin) in guard.export_pins() {
            assert!(pin.last_refreshed >= T0 + 10);
        }
    }
}
