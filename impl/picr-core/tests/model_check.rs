//! Bounded exhaustive model checking for the pin store.
//!
//! This test enumerates the complete operation tree up to a fixed depth for
//! each policy scenario. The standard universe is deliberately small enough to
//! enumerate exactly:
//!
//! - peers: 0 and 1
//! - suite inputs: a classical level 0 suite, a hybrid level 3 suite, a PQ
//!   only level 3 suite, one suite id absent from the registry, and `None`
//! - authentication: authenticated and unauthenticated observations
//! - evidence: unbound evidence for every suite input, bound evidence for
//!   each known suite, and unobservable sessions. Bound unknown and bound
//!   missing suite inputs are not in the universe because the typed API
//!   cannot represent them
//! - time: each observation or reset first advances the clock by 0, 1, or
//!   `max_age`; a separate clock operation moves the clock backwards by 1,
//!   saturating at 0
//! - operations: an observation of either peer, a reset of either peer, a
//!   restore of either peer, or the backward clock step
//! - restore records: level 0 with binding, level 3 without binding, level 5
//!   with binding, invalid level 6, invalid level 0 without binding, a record
//!   stamped one tick in the future, a level 4 record with binding whose
//!   refresh time is more than two lifetimes in the past when the clock is
//!   large enough to represent that time, a legacy record with no recorded
//!   suite, a record whose suite is unknown to the registry, and a record
//!   whose recorded suite sits at a different level than the record
//!
//! Restore operations use the current clock rather than taking a forward time
//! step of their own. This keeps the branching factor small, while the forward
//! steps on observations and resets still reach the interesting clock times.
//! Because time starts at 0 and timestamps cannot be negative, the old restore
//! record saturates at time 0 early in a sequence. Once the clock has advanced
//! far enough it is already stale when restored.
//!
//! The registry has three known entries, while the standard operation universe
//! has a fourth suite id that is unknown. The test uses `max_age = 2` so both
//! a single maximum step and repeated unit steps can reach expiry at the
//! default depth. The standard universe has 135 operations at every node:
//! 108 observations, 6 resets, 20 restores, and 1 backward clock step.
//! Depth 3 visits 2,478,736 states per standard policy including the root.
//!
//! The capacity-2 policy uses a third peer and a reduced operation universe so
//! depth 4 remains practical. Its observations are authenticated bound
//! classical sessions and authenticated unbound PQ level 3 sessions for all
//! three peers and all three forward time steps. It omits resets, but keeps
//! every restore record for all three peers and the backward clock step. That
//! universe has 49 operations at every node: 18 observations, 30 restores,
//! and 1 backward clock step. Depth 4 visits 5,884,901 states including the
//! root. Depth 4 is needed there because the purge bound defect requires one
//! purge that leaves a live survivor, then a later insert after that survivor
//! expires. The same sequences also exercise purges that remove one record
//! and keep another.
//!
//! Run times are machine dependent. The state counts above are exact for the
//! final complete tree at the documented depth.
//!
//! Since the transition system is deterministic, one depth first enumeration
//! of each tree covers every operation sequence up to that tree's depth
//! exactly once, while sharing the work of their common prefixes. The driver
//! uses iterative deepening so that the first reported disagreement is a
//! shortest failing sequence; the repeated prefix work is small beside the
//! final depth.
//!
//! Each run compares the real `PinStore` with a small reference model written
//! from spec draft v0.2 section 7. The reference model is intentionally
//! separate from the implementation in `pin.rs`, including its independent
//! implementation of the restore acceptance rules. After every operation the
//! two must agree on the verdict or restore result, the complete stored pin
//! records, and the public `pin()`, `len()` and `is_empty()` views.
//! Observations must also agree on complete audit events in
//! order, except that a consecutive run of purge expiry events is
//! canonicalized first: those events are simultaneous victims of one hash
//! table scan, and the spec does not give them an order. The test also checks
//! these invariants directly:
//!
//! - an effectively bound session never yields `SuiteWeakened` or
//!   `PostExpiryBelowPrior`
//! - an unauthenticated session never changes any pin record
//! - a refused session never changes any pin record
//! - an unbound authenticated session on a known suite below a live pin always
//!   yields `SuiteWeakened`
//! - a live pin level is the maximum level of accepted authenticated evidence
//!   recorded for that peer in the current epoch. A restored record starts a
//!   new epoch and counts as evidence of its own level. When the store is
//!   full, evidence for a peer that receives no record is not counted, because
//!   spec rule 6 says that the peer is not pinned.
//! - `len()` and `is_empty()` exactly match the reference model, and
//!   `len()` never exceeds capacity
//! - `pin()`, `required_pq_level` and `binding_expected` exactly match the
//!   values the reference model computes for every peer in the universe,
//!   including absent peers, and `required_pq_level` is never below the
//!   global floor or the static pin
//!
//! What this proves: within these finite universes, depth bounds, policy list,
//! one-step backward clock moves, and restoration from this fixed record set,
//! the implementation and the specification model have identical visible
//! behavior, and the listed invariants always hold. What it does not prove:
//! anything about unbounded sequences, larger peer or suite universes, larger
//! backward clock jumps, arbitrary restored records, concurrent use, or
//! policy combinations not represented here. Event ordering apart from
//! simultaneous purges is checked because the reference API exposes ordered
//! audit events; the underlying security rules themselves mostly constrain
//! event presence and content rather than making ordering a separate security
//! property.

use std::fmt;
use std::thread;
use std::time::Instant;

use picr_core::{
    Action, AuditEvent, AuthenticatedPeer, EventKind, Finding, Offer, Pin, PinPolicy, PinStore,
    Session, SuiteId, SuiteInfo, SuiteRegistry, Time, Verdict, verify_binding,
};

const CLASSICAL: SuiteId = 0x001d;
const HYBRID3: SuiteId = 0x11ec;
const PQ3: SuiteId = 0x0201;
const UNKNOWN: SuiteId = 0x3fff;

const PEERS: [u8; 3] = [0, 1, 2];
const MODEL_MAX_AGE: Time = 2;
const DEFAULT_DEPTH: usize = 3;
const CAPACITY2_DEPTH: usize = 4;

fn registry() -> SuiteRegistry {
    SuiteRegistry::new(vec![
        (CLASSICAL, SuiteInfo::classical()),
        (HYBRID3, SuiteInfo::hybrid(3)),
        (PQ3, SuiteInfo::pq_only(3)),
    ])
}

/// The model's own suite table. Keeping this independent of `SuiteRegistry`
/// avoids making the reference model circular for the small fixed universe.
fn model_suite_level(suite: Option<SuiteId>) -> Option<u8> {
    match suite {
        Some(CLASSICAL) => Some(0),
        Some(HYBRID3) => Some(3),
        Some(PQ3) => Some(3),
        _ => None,
    }
}

type StoreSnapshot = [Option<Pin>; 3];

fn peer_index(peer: u8) -> usize {
    PEERS
        .iter()
        .position(|candidate| *candidate == peer)
        .expect("operation universe peer must be in PEERS")
}

fn snapshot(store: &PinStore<u8>) -> StoreSnapshot {
    let mut result = [None; 3];
    for (peer, pin) in store.iter() {
        result[peer_index(*peer)] = Some(*pin);
    }
    result
}

fn expiry_event_key(event: &AuditEvent<u8>) -> (u8, Time, Option<SuiteId>, bool, u8, bool) {
    match event.kind {
        EventKind::Expired { level, binding } => (
            event.peer,
            event.time,
            event.suite,
            event.binding_verified,
            level,
            binding,
        ),
        _ => unreachable!("the run contains only expiry events"),
    }
}

/// Purge victims are simultaneous, so their relative order is an artifact of
/// hash table iteration. Keep every other event in order, but sort each
/// consecutive run of complete expiry events before comparing observations.
fn canonical_events(events: &[AuditEvent<u8>]) -> Vec<AuditEvent<u8>> {
    let mut result = Vec::with_capacity(events.len());
    let mut index = 0;
    while index < events.len() {
        if !matches!(events[index].kind, EventKind::Expired { .. }) {
            result.push(events[index].clone());
            index += 1;
            continue;
        }

        let end = events[index..]
            .iter()
            .position(|event| !matches!(event.kind, EventKind::Expired { .. }))
            .map_or(events.len(), |offset| index + offset);
        let mut run = events[index..end].to_vec();
        run.sort_by_key(expiry_event_key);
        result.extend(run);
        index = end;
    }
    result
}

fn is_stale(policy: &PinPolicy, pin: &Pin, now: Time) -> bool {
    now.saturating_sub(pin.last_refreshed) >= policy.max_age
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuiteChoice {
    Classical,
    Hybrid3,
    Pq3,
    Unknown,
    None,
}

impl SuiteChoice {
    fn id(self) -> Option<SuiteId> {
        match self {
            Self::Classical => Some(CLASSICAL),
            Self::Hybrid3 => Some(HYBRID3),
            Self::Pq3 => Some(PQ3),
            Self::Unknown => Some(UNKNOWN),
            Self::None => None,
        }
    }
}

impl fmt::Display for SuiteChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Classical => "classical0",
            Self::Hybrid3 => "hybrid3",
            Self::Pq3 => "pq3",
            Self::Unknown => "unknown",
            Self::None => "none",
        };
        f.write_str(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KnownSuiteChoice {
    Classical,
    Hybrid3,
    Pq3,
}

impl KnownSuiteChoice {
    fn id(self) -> SuiteId {
        match self {
            Self::Classical => CLASSICAL,
            Self::Hybrid3 => HYBRID3,
            Self::Pq3 => PQ3,
        }
    }

    fn choice(self) -> SuiteChoice {
        match self {
            Self::Classical => SuiteChoice::Classical,
            Self::Hybrid3 => SuiteChoice::Hybrid3,
            Self::Pq3 => SuiteChoice::Pq3,
        }
    }
}

/// Every evidence shape the typed API can represent in this universe.
/// Bound evidence exists only for a suite the registry knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvidenceChoice {
    Unbound(SuiteChoice),
    Bound(KnownSuiteChoice),
    Unobservable,
}

impl EvidenceChoice {
    const ALL: [Self; 9] = [
        Self::Unbound(SuiteChoice::Classical),
        Self::Unbound(SuiteChoice::Hybrid3),
        Self::Unbound(SuiteChoice::Pq3),
        Self::Unbound(SuiteChoice::Unknown),
        Self::Unbound(SuiteChoice::None),
        Self::Bound(KnownSuiteChoice::Classical),
        Self::Bound(KnownSuiteChoice::Hybrid3),
        Self::Bound(KnownSuiteChoice::Pq3),
        Self::Unobservable,
    ];

    fn session(self, time: Time, registry: &SuiteRegistry) -> Session {
        match self {
            Self::Unbound(choice) => Session::unbound(time, choice.id()),
            Self::Bound(choice) => {
                let suite = choice.id();
                let offer = Offer::new(0, vec![suite]);
                let binding = verify_binding(&offer, &offer, suite, registry)
                    .expect("a known suite in a matching offer must verify");
                Session::bound(time, binding)
            }
            Self::Unobservable => Session::unobservable(time),
        }
    }
}

impl fmt::Display for EvidenceChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unbound(choice) => write!(f, "unbound({choice})"),
            Self::Bound(choice) => write!(f, "bound({})", choice.choice()),
            Self::Unobservable => write!(f, "unobservable"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeStep {
    Zero,
    One,
    MaxAge,
}

impl TimeStep {
    const ALL: [Self; 3] = [Self::Zero, Self::One, Self::MaxAge];

    fn duration(self, max_age: Time) -> Time {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::MaxAge => max_age,
        }
    }
}

impl fmt::Display for TimeStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::MaxAge => "max_age",
        };
        f.write_str(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreChoice {
    BoundClassical,
    Level3,
    BoundLevel5,
    InvalidLevel6,
    InvalidUnboundLevel0,
    FutureLevel3,
    StaleBoundLevel4,
    /// The pre-`last_suite` record shape: no recorded suite at all.
    LegacyLevel3,
    /// A recorded suite the registry does not know. `restore` accepts it
    /// as stored; only later sessions compare it.
    UnknownSuiteLevel3,
    /// A recorded suite at a different level than the record, which no
    /// `observe` could produce but `restore` accepts as stored.
    SuiteSkewLevel3,
}

impl RestoreChoice {
    const ALL: [Self; 10] = [
        Self::BoundClassical,
        Self::Level3,
        Self::BoundLevel5,
        Self::InvalidLevel6,
        Self::InvalidUnboundLevel0,
        Self::FutureLevel3,
        Self::StaleBoundLevel4,
        Self::LegacyLevel3,
        Self::UnknownSuiteLevel3,
        Self::SuiteSkewLevel3,
    ];

    fn pin(self, now: Time, max_age: Time) -> Pin {
        match self {
            Self::BoundClassical => Pin {
                level: 0,
                binding: true,
                last_refreshed: now,
                last_suite: Some(CLASSICAL),
            },
            Self::Level3 => Pin {
                level: 3,
                binding: false,
                last_refreshed: now,
                last_suite: Some(HYBRID3),
            },
            Self::BoundLevel5 => Pin {
                level: 5,
                binding: true,
                last_refreshed: now,
                last_suite: Some(UNKNOWN),
            },
            Self::InvalidLevel6 => Pin {
                level: 6,
                binding: false,
                last_refreshed: now,
                last_suite: None,
            },
            Self::InvalidUnboundLevel0 => Pin {
                level: 0,
                binding: false,
                last_refreshed: now,
                last_suite: None,
            },
            Self::FutureLevel3 => Pin {
                level: 3,
                binding: false,
                last_refreshed: now.saturating_add(1),
                last_suite: None,
            },
            Self::StaleBoundLevel4 => {
                let far_past = max_age.saturating_mul(2).saturating_add(1);
                Pin {
                    level: 4,
                    binding: true,
                    last_refreshed: now.saturating_sub(far_past),
                    last_suite: Some(HYBRID3),
                }
            }
            Self::LegacyLevel3 => Pin {
                level: 3,
                binding: false,
                last_refreshed: now,
                last_suite: None,
            },
            Self::UnknownSuiteLevel3 => Pin {
                level: 3,
                binding: false,
                last_refreshed: now,
                last_suite: Some(UNKNOWN),
            },
            Self::SuiteSkewLevel3 => Pin {
                level: 3,
                binding: false,
                last_refreshed: now,
                last_suite: Some(CLASSICAL),
            },
        }
    }
}

impl fmt::Display for RestoreChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::BoundClassical => "level0_binding",
            Self::Level3 => "level3",
            Self::BoundLevel5 => "level5_binding",
            Self::InvalidLevel6 => "invalid_level6",
            Self::InvalidUnboundLevel0 => "invalid_level0_unbound",
            Self::FutureLevel3 => "future_level3",
            Self::StaleBoundLevel4 => "stale_level4_binding",
            Self::LegacyLevel3 => "legacy_level3",
            Self::UnknownSuiteLevel3 => "unknown_suite_level3",
            Self::SuiteSkewLevel3 => "suite_skew_level3",
        };
        f.write_str(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Observe {
        peer: u8,
        step: TimeStep,
        authenticated: bool,
        evidence: EvidenceChoice,
    },
    Reset {
        peer: u8,
        step: TimeStep,
    },
    Restore {
        peer: u8,
        record: RestoreChoice,
    },
    ClockBack,
}

impl Op {
    fn forward_step(self) -> Option<TimeStep> {
        match self {
            Self::Observe { step, .. } | Self::Reset { step, .. } => Some(step),
            Self::Restore { .. } | Self::ClockBack => None,
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observe {
                peer,
                step,
                authenticated,
                evidence,
            } => write!(
                f,
                "observe(peer={peer}, dt={step}, authenticated={authenticated}, evidence={evidence})"
            ),
            Self::Reset { peer, step } => {
                write!(f, "reset(peer={peer}, dt={step})")
            }
            Self::Restore { peer, record } => {
                write!(f, "restore(peer={peer}, record={record})")
            }
            Self::ClockBack => f.write_str("clock_back"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Universe {
    Standard,
    Capacity2Reduced,
}

fn operation_universe(universe: Universe) -> Vec<Op> {
    let mut ops = Vec::new();
    let peers: &[u8] = match universe {
        Universe::Standard => &PEERS[..2],
        Universe::Capacity2Reduced => &PEERS,
    };

    match universe {
        Universe::Standard => {
            for peer in peers.iter().copied() {
                for step in TimeStep::ALL {
                    for authenticated in [false, true] {
                        for evidence in EvidenceChoice::ALL {
                            ops.push(Op::Observe {
                                peer,
                                step,
                                authenticated,
                                evidence,
                            });
                        }
                    }
                }
            }
            for peer in peers.iter().copied() {
                for step in TimeStep::ALL {
                    ops.push(Op::Reset { peer, step });
                }
            }
        }
        Universe::Capacity2Reduced => {
            for peer in peers.iter().copied() {
                for step in TimeStep::ALL {
                    for evidence in [
                        EvidenceChoice::Bound(KnownSuiteChoice::Classical),
                        EvidenceChoice::Unbound(SuiteChoice::Pq3),
                    ] {
                        ops.push(Op::Observe {
                            peer,
                            step,
                            authenticated: true,
                            evidence,
                        });
                    }
                }
            }
        }
    }

    for peer in peers.iter().copied() {
        for record in RestoreChoice::ALL {
            ops.push(Op::Restore { peer, record });
        }
    }
    ops.push(Op::ClockBack);
    ops
}

fn format_sequence(path: &[Op]) -> String {
    if path.is_empty() {
        return "<empty sequence>".to_owned();
    }
    path.iter()
        .enumerate()
        .map(|(index, op)| format!("{}: {op}", index + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone)]
struct PolicyScenario {
    name: &'static str,
    policy: PinPolicy,
    static_pin: Option<(u8, u8)>,
    depth: usize,
    universe: Universe,
}

fn base_policy() -> PinPolicy {
    PinPolicy {
        max_age: MODEL_MAX_AGE,
        ..PinPolicy::default()
    }
}

fn standard_scenario(
    name: &'static str,
    policy: PinPolicy,
    static_pin: Option<(u8, u8)>,
) -> PolicyScenario {
    PolicyScenario {
        name,
        policy,
        static_pin,
        depth: DEFAULT_DEPTH,
        universe: Universe::Standard,
    }
}

fn policy_scenarios() -> Vec<PolicyScenario> {
    let weakened_log = PinPolicy {
        on_weakened: Action::Log,
        ..base_policy()
    };
    let binding_lost_refuse = PinPolicy {
        on_binding_lost: Action::Refuse,
        ..base_policy()
    };
    let floor3 = PinPolicy {
        global_min_pq_level: 3,
        ..base_policy()
    };
    let capacity1 = PinPolicy {
        capacity: 1,
        ..base_policy()
    };
    let capacity2 = PinPolicy {
        capacity: 2,
        ..base_policy()
    };

    vec![
        standard_scenario("weakened-log", weakened_log, None),
        standard_scenario("weakened-refuse", base_policy(), None),
        standard_scenario("binding-lost-refuse", binding_lost_refuse, None),
        standard_scenario("global-floor-3", floor3, None),
        standard_scenario("capacity-1", capacity1, None),
        PolicyScenario {
            name: "capacity-2-mixed-purge",
            policy: capacity2,
            static_pin: None,
            depth: CAPACITY2_DEPTH,
            universe: Universe::Capacity2Reduced,
        },
        standard_scenario("static-pin-3-peer-0", base_policy(), Some((0, 3))),
    ]
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EvidenceEpochs {
    max_levels: [Option<u8>; 3],
}

impl EvidenceEpochs {
    fn clear(&mut self, peer: u8) {
        self.max_levels[peer_index(peer)] = None;
    }

    fn record(&mut self, peer: u8, level: u8) {
        let index = peer_index(peer);
        self.max_levels[index] =
            Some(self.max_levels[index].map_or(level, |maximum| maximum.max(level)));
    }

    fn max_level(&self, peer: u8) -> Option<u8> {
        self.max_levels[peer_index(peer)]
    }
}

#[derive(Clone, Debug)]
struct ReferenceModel {
    policy: PinPolicy,
    static_pins: [Option<u8>; 3],
    records: StoreSnapshot,
}

fn model_session_event(peer: u8, session: &Session, kind: EventKind) -> AuditEvent<u8> {
    AuditEvent {
        peer,
        time: session.time,
        suite: session.suite(),
        binding_verified: session.binding_verified(),
        kind,
    }
}

fn model_maintenance_event(peer: u8, now: Time, kind: EventKind) -> AuditEvent<u8> {
    AuditEvent {
        peer,
        time: now,
        suite: None,
        binding_verified: false,
        kind,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReferenceOutcome {
    verdict: Verdict,
    events: Vec<AuditEvent<u8>>,
}

impl ReferenceModel {
    fn new(scenario: &PolicyScenario) -> Self {
        let mut static_pins = [None; 3];
        if let Some((peer, level)) = scenario.static_pin {
            static_pins[peer_index(peer)] = Some(level);
        }
        Self {
            policy: scenario.policy.clone(),
            static_pins,
            records: [None; 3],
        }
    }

    fn len(&self) -> usize {
        self.records.iter().flatten().count()
    }

    fn is_empty(&self) -> bool {
        self.records.iter().all(Option::is_none)
    }

    fn live_pin(&self, peer: u8, now: Time) -> Option<Pin> {
        self.records[peer_index(peer)].filter(|pin| !is_stale(&self.policy, pin, now))
    }

    fn required_pq_level(&self, peer: u8, now: Time) -> u8 {
        let learned = self.live_pin(peer, now).map_or(0, |pin| pin.level);
        let static_pin = self.static_pins[peer_index(peer)].unwrap_or(0);
        self.policy.global_min_pq_level.max(learned).max(static_pin)
    }

    fn binding_expected(&self, peer: u8, now: Time) -> bool {
        self.live_pin(peer, now).is_some_and(|pin| pin.binding)
    }

    fn add_finding(
        events: &mut Vec<AuditEvent<u8>>,
        refuse: &mut bool,
        peer: u8,
        session: &Session,
        finding: Finding,
        action: Action,
    ) {
        if action == Action::Refuse {
            *refuse = true;
        }
        events.push(model_session_event(
            peer,
            session,
            EventKind::Finding { finding, action },
        ));
    }

    /// Apply one session according to the numbered rules in spec section 7.2.
    /// The structure here is declarative: compute the session's security
    /// facts, collect every applicable finding, then mutate state only after
    /// the accept decision is known.
    fn observe(&mut self, peer: u8, session: Session, authenticated: bool) -> ReferenceOutcome {
        let now = session.time;
        let known_level = model_suite_level(session.suite());
        let level = known_level.unwrap_or(0);
        let bound = session.binding_verified() && known_level.is_some();
        let mut events = Vec::new();
        let mut refused = false;

        if known_level.is_none() {
            Self::add_finding(
                &mut events,
                &mut refused,
                peer,
                &session,
                Finding::SuiteUnknown,
                self.policy.on_unknown_suite,
            );
        }

        if level < self.policy.global_min_pq_level {
            Self::add_finding(
                &mut events,
                &mut refused,
                peer,
                &session,
                Finding::BelowGlobalFloor {
                    floor: self.policy.global_min_pq_level,
                    actual: level,
                },
                Action::Refuse,
            );
        }

        if !authenticated {
            events.push(model_session_event(
                peer,
                &session,
                EventKind::Unauthenticated,
            ));
            return ReferenceOutcome {
                verdict: if refused {
                    Verdict::Refuse
                } else {
                    Verdict::Accept
                },
                events,
            };
        }

        if let Some(static_level) = self.static_pins[peer_index(peer)]
            && level < static_level
        {
            Self::add_finding(
                &mut events,
                &mut refused,
                peer,
                &session,
                Finding::BelowStaticPin {
                    pinned: static_level,
                    actual: level,
                },
                Action::Refuse,
            );
        }

        // A session the transport cannot observe carries no evidence
        // about this peer: after the global findings and the static pin
        // check the record is neither read nor written.
        if session.unobservable_evidence() {
            events.push(model_session_event(
                peer,
                &session,
                EventKind::TransportUnobserved,
            ));
            return ReferenceOutcome {
                verdict: if refused {
                    Verdict::Refuse
                } else {
                    Verdict::Accept
                },
                events,
            };
        }

        let record_index = peer_index(peer);
        let previous = self.records[record_index];
        let mut expired_on_contact = false;
        if let Some(pin) = previous {
            if is_stale(&self.policy, &pin, now) {
                expired_on_contact = true;
                events.push(model_session_event(
                    peer,
                    &session,
                    EventKind::Expired {
                        level: pin.level,
                        binding: pin.binding,
                    },
                ));
                if !bound && level < pin.level {
                    Self::add_finding(
                        &mut events,
                        &mut refused,
                        peer,
                        &session,
                        Finding::PostExpiryBelowPrior {
                            prior: pin.level,
                            actual: level,
                        },
                        Action::Log,
                    );
                }
                if pin.binding && !bound {
                    Self::add_finding(
                        &mut events,
                        &mut refused,
                        peer,
                        &session,
                        Finding::PostExpiryBindingLost,
                        Action::Log,
                    );
                }
            } else {
                if !bound && level < pin.level {
                    Self::add_finding(
                        &mut events,
                        &mut refused,
                        peer,
                        &session,
                        Finding::SuiteWeakened {
                            pinned: pin.level,
                            actual: level,
                        },
                        self.policy.on_weakened,
                    );
                }
                if pin.binding && !bound {
                    Self::add_finding(
                        &mut events,
                        &mut refused,
                        peer,
                        &session,
                        Finding::BindingLost,
                        self.policy.on_binding_lost,
                    );
                }
            }
        }

        if !refused {
            if expired_on_contact {
                self.records[record_index] = None;
            }
            self.record_evidence(peer, now, level, bound, &session, &mut events);
        }

        ReferenceOutcome {
            verdict: if refused {
                Verdict::Refuse
            } else {
                Verdict::Accept
            },
            events,
        }
    }

    /// Evidence is a positive PQ level or an effective binding. A record can
    /// be created only when capacity rule 6 permits it. Refresh is relative
    /// to the watermark before this session: evidence at or above that old
    /// watermark refreshes, while lower evidence does not.
    fn record_evidence(
        &mut self,
        peer: u8,
        now: Time,
        level: u8,
        bound: bool,
        session: &Session,
        events: &mut Vec<AuditEvent<u8>>,
    ) {
        if level == 0 && !bound {
            return;
        }

        let record_index = peer_index(peer);
        if self.records[record_index].is_none() {
            if self.len() >= self.policy.capacity {
                for victim in 0..PEERS.len() {
                    if let Some(pin) = self.records[victim]
                        && is_stale(&self.policy, &pin, now)
                    {
                        self.records[victim] = None;
                        events.push(model_maintenance_event(
                            PEERS[victim],
                            now,
                            EventKind::Expired {
                                level: pin.level,
                                binding: pin.binding,
                            },
                        ));
                    }
                }
            }
            if self.len() >= self.policy.capacity {
                events.push(model_session_event(peer, session, EventKind::StoreFull));
                return;
            }
            self.records[record_index] = Some(Pin {
                level: 0,
                binding: false,
                last_refreshed: now,
                last_suite: session.suite(),
            });
        }

        let mut pin = self.records[record_index].expect("the record exists or was just inserted");
        let old_watermark = pin.level;
        if level > old_watermark {
            pin.level = level;
            events.push(model_session_event(
                peer,
                session,
                EventKind::Raised {
                    from: old_watermark,
                    to: level,
                },
            ));
        }
        if bound && !pin.binding {
            pin.binding = true;
            events.push(model_session_event(peer, session, EventKind::BindingPinned));
        }
        if level >= old_watermark {
            if pin.last_suite != session.suite() {
                // A pin restored without a last_suite adopts one
                // silently; only a change between known suites is news.
                if let Some(from) = pin.last_suite {
                    events.push(model_session_event(
                        peer,
                        session,
                        EventKind::SuiteChanged { from },
                    ));
                }
                pin.last_suite = session.suite();
            }
            pin.last_refreshed = pin.last_refreshed.max(now);
        }
        self.records[record_index] = Some(pin);
    }

    fn reset(&mut self, peer: u8, now: Time) -> Option<AuditEvent<u8>> {
        self.records[peer_index(peer)].take().map(|pin| {
            model_maintenance_event(
                peer,
                now,
                EventKind::Reset {
                    level: pin.level,
                    binding: pin.binding,
                },
            )
        })
    }

    /// Apply the persistence rules in spec section 7.5. A restore never
    /// purges: capacity is a hard acceptance condition here, unlike insertion
    /// of new evidence during `observe`.
    fn restore(&mut self, peer: u8, pin: Pin, now: Time) -> bool {
        let impossible =
            pin.level > 5 || (pin.level == 0 && !pin.binding) || pin.last_refreshed > now;
        if impossible {
            return false;
        }
        let index = peer_index(peer);
        if self.records[index].is_none() && self.len() >= self.policy.capacity {
            return false;
        }
        self.records[index] = Some(pin);
        true
    }
}

#[derive(Debug)]
struct CheckFailure {
    policy: &'static str,
    sequence: Vec<Op>,
    check: &'static str,
    details: String,
}

impl CheckFailure {
    fn new(policy: &'static str, sequence: &[Op], check: &'static str, details: String) -> Self {
        Self {
            policy,
            sequence: sequence.to_vec(),
            check,
            details,
        }
    }

    fn render(&self) -> String {
        format!(
            "policy: {}\ncheck: {}\n{}\nsequence:\n{}",
            self.policy,
            self.check,
            self.details,
            format_sequence(&self.sequence)
        )
    }
}

macro_rules! check {
    ($condition:expr, $scenario:expr, $path:expr, $check_name:expr, $($details:tt)*) => {
        if !($condition) {
            return Err(CheckFailure::new(
                $scenario.name,
                $path,
                $check_name,
                format!($($details)*),
            ));
        }
    };
}

#[derive(Clone, Copy, Debug, Default)]
struct Stats {
    states_visited: u64,
    observes: u64,
    resets: u64,
    restores: u64,
    clock_backs: u64,
}

impl Stats {
    fn nonempty_sequences(self) -> u64 {
        self.states_visited.saturating_sub(1)
    }
}

#[derive(Debug)]
struct PolicyReport {
    name: &'static str,
    depth: usize,
    stats: Stats,
    elapsed_millis: u128,
}

fn update_evidence_epochs(
    epochs: &mut EvidenceEpochs,
    before: &ReferenceModel,
    after: &ReferenceModel,
    peer: u8,
    session: Session,
    authenticated: bool,
    verdict: Verdict,
) {
    if verdict != Verdict::Accept {
        return;
    }

    // An unobservable session never reaches the learned record, so it
    // neither consumes a stale record nor contributes evidence: the
    // existing pin keeps its original evidence basis.
    if session.unobservable_evidence() {
        return;
    }

    for old_peer in PEERS {
        let index = peer_index(old_peer);
        if before.records[index].is_some() && after.records[index].is_none() {
            epochs.clear(old_peer);
        }
    }

    // An accepted authenticated session consumes a stale record before
    // learning. Unauthenticated and refused sessions leave that record in
    // place, so its evidence epoch survives a later backward clock step.
    if authenticated
        && let Some(old_pin) = before.records[peer_index(peer)]
        && is_stale(&after.policy, &old_pin, session.time)
    {
        epochs.clear(peer);
    }

    let level = model_suite_level(session.suite()).unwrap_or(0);
    let bound = session.binding_verified() && model_suite_level(session.suite()).is_some();
    let evidence = level > 0 || bound;
    if authenticated && evidence && after.records[peer_index(peer)].is_some() {
        epochs.record(peer, level);
    }
}

struct Harness {
    scenario: PolicyScenario,
    registry: SuiteRegistry,
    store: PinStore<u8>,
    model: ReferenceModel,
    epochs: EvidenceEpochs,
    now: Time,
    path: Vec<Op>,
    stats: Stats,
}

impl Harness {
    fn new(scenario: PolicyScenario) -> Self {
        let mut store =
            PinStore::new(scenario.policy.clone()).expect("scenario policy must be valid");
        if let Some((peer, level)) = scenario.static_pin {
            store
                .set_static_pin(peer, level)
                .expect("scenario static pin must be valid");
        }
        let model = ReferenceModel::new(&scenario);
        Self {
            scenario,
            registry: registry(),
            store,
            model,
            epochs: EvidenceEpochs::default(),
            now: 0,
            path: Vec::new(),
            stats: Stats::default(),
        }
    }

    fn check_state(&self) -> Result<(), CheckFailure> {
        let actual_records = snapshot(&self.store);
        check!(
            actual_records == self.model.records,
            &self.scenario,
            &self.path,
            "pin records equal reference model",
            "real records: {actual_records:?}\nmodel records: {:?}",
            self.model.records
        );

        check!(
            self.store.len() <= self.scenario.policy.capacity,
            &self.scenario,
            &self.path,
            "len never exceeds capacity",
            "len {} exceeds capacity {}",
            self.store.len(),
            self.scenario.policy.capacity
        );
        check!(
            self.store.len() == self.model.len(),
            &self.scenario,
            &self.path,
            "len equals reference model",
            "real len {}, model len {}",
            self.store.len(),
            self.model.len()
        );
        check!(
            self.store.is_empty() == self.model.is_empty(),
            &self.scenario,
            &self.path,
            "is_empty equals reference model",
            "real is_empty {}, model is_empty {}",
            self.store.is_empty(),
            self.model.is_empty()
        );

        for peer in PEERS {
            let actual_pin = self.store.pin(&peer, self.now);
            let model_pin = self.model.live_pin(peer, self.now);
            check!(
                actual_pin == model_pin,
                &self.scenario,
                &self.path,
                "pin equals reference model",
                "peer {peer}: real pin {actual_pin:?}, model pin {model_pin:?}, now {}, model records {:?}",
                self.now,
                self.model.records
            );
            let required = self.store.required_pq_level(&peer, self.now);
            let expected_required = self.model.required_pq_level(peer, self.now);
            check!(
                required == expected_required,
                &self.scenario,
                &self.path,
                "required pq level equals reference model",
                "peer {peer}: real required {required}, model required {expected_required}, now {}, model records {:?}",
                self.now,
                self.model.records
            );
            let binding = self.store.binding_expected(&peer, self.now);
            let expected_binding = self.model.binding_expected(peer, self.now);
            check!(
                binding == expected_binding,
                &self.scenario,
                &self.path,
                "binding expectation equals reference model",
                "peer {peer}: real binding expectation {binding}, model binding expectation {expected_binding}, now {}, model records {:?}",
                self.now,
                self.model.records
            );
            check!(
                required >= self.scenario.policy.global_min_pq_level,
                &self.scenario,
                &self.path,
                "required pq level at least global floor",
                "peer {peer}: required {required}, floor {}",
                self.scenario.policy.global_min_pq_level
            );
            if let Some((static_peer, static_level)) = self.scenario.static_pin
                && static_peer == peer
            {
                check!(
                    required >= static_level,
                    &self.scenario,
                    &self.path,
                    "required pq level at least static pin",
                    "peer {peer}: required {required}, static pin {static_level}"
                );
            }

            if let Some(pin) = actual_pin {
                let expected_level = self.epochs.max_level(peer);
                check!(
                    expected_level == Some(pin.level),
                    &self.scenario,
                    &self.path,
                    "live pin level equals maximum accepted recorded evidence",
                    "peer {peer}: live pin level {}, evidence maximum {expected_level:?}, pin {pin:?}",
                    pin.level
                );
            }
        }

        Ok(())
    }

    fn apply_observe(
        &mut self,
        op: Op,
        before_model: &ReferenceModel,
        before_records: &StoreSnapshot,
    ) -> Result<(), CheckFailure> {
        let Op::Observe {
            peer,
            authenticated,
            evidence,
            ..
        } = op
        else {
            unreachable!("apply_observe received a non-observation operation")
        };
        let session = evidence.session(self.now, &self.registry);
        let known_level = model_suite_level(session.suite());
        let effectively_bound = session.binding_verified() && known_level.is_some();
        let live_pin_before = self.store.pin(&peer, self.now);

        let actual = if authenticated {
            let authenticated_peer = AuthenticatedPeer::authenticate_with(&peer, |_| true)
                .expect("model check peer is authenticated");
            self.store
                .observe(&authenticated_peer, &session, &self.registry)
        } else {
            self.store
                .observe_unauthenticated(&peer, &session, &self.registry)
        };
        let expected = self.model.observe(peer, session, authenticated);

        check!(
            actual.verdict == expected.verdict,
            &self.scenario,
            &self.path,
            "verdict equals reference model",
            "real verdict {:?}, model verdict {:?}\nreal events: {:?}\nmodel events: {:?}",
            actual.verdict,
            expected.verdict,
            &actual.events,
            &expected.events
        );

        let canonical_actual = canonical_events(&actual.events);
        let canonical_expected = canonical_events(&expected.events);
        check!(
            canonical_actual == canonical_expected,
            &self.scenario,
            &self.path,
            "audit events equal reference model up to simultaneous purge order",
            "real events: {:?}\nmodel events: {:?}\ncanonical real events: {canonical_actual:?}\ncanonical model events: {canonical_expected:?}",
            &actual.events,
            &expected.events
        );

        if effectively_bound {
            let weakening_found = actual.events.iter().any(|event| {
                matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::SuiteWeakened { .. }
                            | Finding::PostExpiryBelowPrior { .. },
                        ..
                    }
                )
            });
            check!(
                !weakening_found,
                &self.scenario,
                &self.path,
                "bound session never yields weakening findings",
                "bound session produced events {:?}",
                &actual.events
            );
        }

        let after_records = snapshot(&self.store);
        if !authenticated {
            check!(
                after_records == *before_records,
                &self.scenario,
                &self.path,
                "unauthenticated session never changes records",
                "before: {before_records:?}\nafter: {after_records:?}"
            );
        }
        if actual.verdict == Verdict::Refuse {
            check!(
                after_records == *before_records,
                &self.scenario,
                &self.path,
                "refuse verdict never changes records",
                "before: {before_records:?}\nafter: {after_records:?}"
            );
        }

        if authenticated
            && !session.binding_verified()
            && let (Some(suite_level), Some(pin)) = (known_level, live_pin_before)
            && suite_level < pin.level
        {
            let reported = actual.events.iter().any(|event| {
                matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::SuiteWeakened { pinned, actual },
                        ..
                    } if pinned == pin.level && actual == suite_level
                )
            });
            check!(
                reported,
                &self.scenario,
                &self.path,
                "unbound known suite below live pin yields SuiteWeakened",
                "live pin {pin:?}, suite level {suite_level}, events {:?}",
                &actual.events
            );
        }

        update_evidence_epochs(
            &mut self.epochs,
            before_model,
            &self.model,
            peer,
            session,
            authenticated,
            expected.verdict,
        );
        self.check_state()
    }

    fn apply_reset(&mut self, peer: u8) -> Result<(), CheckFailure> {
        let actual = self.store.reset(&peer, self.now);
        let expected = self.model.reset(peer, self.now);
        check!(
            actual == expected,
            &self.scenario,
            &self.path,
            "reset audit event equals reference model",
            "real reset event {actual:?}, model reset event {expected:?}"
        );
        self.epochs.clear(peer);
        self.check_state()
    }

    fn apply_restore(&mut self, peer: u8, choice: RestoreChoice) -> Result<(), CheckFailure> {
        let pin = choice.pin(self.now, self.scenario.policy.max_age);
        let actual = self.store.restore(peer, pin, self.now);
        let expected = self.model.restore(peer, pin, self.now);
        check!(
            actual == expected,
            &self.scenario,
            &self.path,
            "restore result equals reference model",
            "peer {peer}, now {}, pin {pin:?}: real result {actual}, model result {expected}",
            self.now
        );

        if expected {
            self.epochs.clear(peer);
            self.epochs.record(peer, pin.level);
        }
        self.check_state()
    }

    fn explore(
        &mut self,
        depth: usize,
        maximum_depth: usize,
        ops: &[Op],
    ) -> Result<(), CheckFailure> {
        self.stats.states_visited += 1;
        if depth == maximum_depth {
            return Ok(());
        }

        for op in ops {
            let before_records = snapshot(&self.store);
            let before_store = self.store.clone();
            let before_model = self.model.clone();
            let before_epochs = self.epochs;
            let previous_time = self.now;
            match op {
                Op::ClockBack => {
                    self.now = self.now.saturating_sub(1);
                }
                _ => {
                    if let Some(step) = op.forward_step() {
                        self.now = self
                            .now
                            .saturating_add(step.duration(self.scenario.policy.max_age));
                    }
                }
            }
            self.path.push(*op);

            match op {
                Op::Observe { .. } => {
                    self.stats.observes += 1;
                    self.apply_observe(*op, &before_model, &before_records)?;
                }
                Op::Reset { peer, .. } => {
                    self.stats.resets += 1;
                    self.apply_reset(*peer)?;
                }
                Op::Restore { peer, record } => {
                    self.stats.restores += 1;
                    self.apply_restore(*peer, *record)?;
                }
                Op::ClockBack => {
                    self.stats.clock_backs += 1;
                    self.check_state()?;
                }
            }

            self.explore(depth + 1, maximum_depth, ops)?;

            // Clone, not rebuild through restore(): restore would reset
            // internal state such as the purge bound and hide bugs in it.
            self.store = before_store;
            self.model = before_model;
            self.epochs = before_epochs;
            self.now = previous_time;
            self.path.pop();
        }

        Ok(())
    }
}

fn run_policy(scenario: PolicyScenario, extra_depth: usize) -> Result<PolicyReport, CheckFailure> {
    let started = Instant::now();
    let name = scenario.name;
    let depth = scenario.depth + extra_depth;
    let ops = operation_universe(scenario.universe);
    let expected_branching = match scenario.universe {
        Universe::Standard => 135,
        Universe::Capacity2Reduced => 49,
    };
    assert_eq!(
        ops.len(),
        expected_branching,
        "the documented branching factor changed"
    );
    let mut final_stats = Stats::default();

    // Iterative deepening makes the first reported failure a shortest failing
    // sequence. The repeated prefix work is small at these branching factors:
    // each depth is many times larger than the one before it.
    for current_depth in 0..=depth {
        let mut harness = Harness::new(scenario.clone());
        harness.check_state()?;
        harness.explore(0, current_depth, &ops)?;
        if current_depth == depth {
            final_stats = harness.stats;
        }
    }

    let branching = ops.len() as u64;
    let expected_states: u64 = (0..=depth).map(|d| branching.pow(d as u32)).sum();
    let prefixes_before_depth: u64 = (0..depth).map(|d| branching.pow(d as u32)).sum();
    let observe_ops = ops
        .iter()
        .filter(|op| matches!(op, Op::Observe { .. }))
        .count() as u64;
    let reset_ops = ops
        .iter()
        .filter(|op| matches!(op, Op::Reset { .. }))
        .count() as u64;
    let restore_ops = ops
        .iter()
        .filter(|op| matches!(op, Op::Restore { .. }))
        .count() as u64;
    let clock_back_ops = ops.iter().filter(|op| matches!(op, Op::ClockBack)).count() as u64;
    assert_eq!(
        ops.len() as u64,
        observe_ops + reset_ops + restore_ops + clock_back_ops
    );
    assert_eq!(final_stats.states_visited, expected_states);
    assert_eq!(final_stats.observes, observe_ops * prefixes_before_depth);
    assert_eq!(final_stats.resets, reset_ops * prefixes_before_depth);
    assert_eq!(final_stats.restores, restore_ops * prefixes_before_depth);
    assert_eq!(
        final_stats.clock_backs,
        clock_back_ops * prefixes_before_depth
    );

    Ok(PolicyReport {
        name,
        depth,
        stats: final_stats,
        elapsed_millis: started.elapsed().as_millis(),
    })
}

fn run_all_policies(extra_depth: usize) -> Result<Vec<PolicyReport>, Vec<CheckFailure>> {
    let handles: Vec<_> = policy_scenarios()
        .into_iter()
        .map(|scenario| thread::spawn(move || run_policy(scenario, extra_depth)))
        .collect();

    let mut reports = Vec::new();
    let mut failures = Vec::new();
    for handle in handles {
        match handle.join() {
            Ok(Ok(report)) => reports.push(report),
            Ok(Err(failure)) => failures.push(failure),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    if failures.is_empty() {
        reports.sort_by_key(|report| report.name);
        Ok(reports)
    } else {
        Err(failures)
    }
}

fn print_reports(reports: &[PolicyReport]) {
    for report in reports {
        println!(
            "policy={} depth={} states_visited={} nonempty_sequences={} observes={} resets={} restores={} clock_backs={} elapsed_ms={}",
            report.name,
            report.depth,
            report.stats.states_visited,
            report.stats.nonempty_sequences(),
            report.stats.observes,
            report.stats.resets,
            report.stats.restores,
            report.stats.clock_backs,
            report.elapsed_millis
        );
    }
}

fn run_or_panic(extra_depth: usize) {
    match run_all_policies(extra_depth) {
        Ok(reports) => print_reports(&reports),
        Err(failures) => {
            let rendered = failures
                .iter()
                .map(CheckFailure::render)
                .collect::<Vec<_>>()
                .join("\n\n");
            panic!("model check disagreement(s):\n{rendered}");
        }
    }
}

#[test]
fn model_exercises_both_weakening_actions_and_skewed_restore() {
    let scenarios = policy_scenarios();
    for action in [Action::Log, Action::Refuse] {
        assert!(
            scenarios
                .iter()
                .any(|scenario| scenario.policy.on_weakened == action)
        );
    }
    let pin = RestoreChoice::SuiteSkewLevel3.pin(0, MODEL_MAX_AGE);
    assert_ne!(pin.level, model_suite_level(pin.last_suite).unwrap());
}

#[test]
fn exhaustive_pin_store_default_depths() {
    run_or_panic(0);
}

#[test]
#[ignore = "occasional long run: one extra depth visits about 335 million states per standard policy and about 288 million for capacity 2, taking many minutes in debug"]
fn exhaustive_pin_store_one_level_deeper() {
    run_or_panic(1);
}
