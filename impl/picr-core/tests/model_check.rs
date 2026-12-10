//! Bounded exhaustive model checking for the pin store.
//!
//! This test enumerates the complete operation tree up to a fixed depth. The
//! universe is deliberately small enough to enumerate exactly:
//!
//! - peers: 0 and 1
//! - suite inputs: a classical level 0 suite, a hybrid level 3 suite, a PQ
//!   only level 5 suite, one suite id absent from the registry, and `None`
//! - sessions: every combination of `identity_authenticated` and
//!   `binding_verified`
//! - time: each operation first advances the clock by 0, 1, or `max_age`
//! - operations: an observation of either peer, or a reset of either peer
//!
//! The registry therefore has three known entries, while the operation
//! universe has a fourth suite id that is unknown. The test uses `max_age = 2`
//! so both a single maximum step and repeated unit steps can reach expiry at
//! the default depth. There are 126 operations at every node: 120 observations
//! and 6 resets. Depth 3 visits 2,016,379 states per policy including the
//! root. Since the transition system is deterministic, one depth first
//! enumeration of this tree covers every operation sequence of length at most
//! 3 exactly once, while sharing the work of their common prefixes. The driver
//! uses iterative deepening so that the first reported disagreement is a
//! shortest failing sequence; the repeated prefix work is small beside the
//! final depth.
//!
//! Each run compares the real `PinStore` with a small reference model written
//! from spec draft v0.2 section 7. The reference model is intentionally
//! separate from the implementation in `pin.rs`. After every operation the two
//! must agree on the verdict, the ordered event kinds, and the complete stored
//! pin records. The test also checks these invariants directly:
//!
//! - an effectively bound session never yields `SuiteWeakened` or
//!   `PostExpiryBelowPrior`
//! - an unauthenticated session never changes any pin record
//! - a refused session never changes any pin record
//! - an unbound authenticated session on a known suite below a live pin always
//!   yields `SuiteWeakened`
//! - a live pin level is the maximum level of accepted authenticated evidence
//!   sessions recorded for that peer in the current epoch. When the store is
//!   full, evidence for a peer that receives no record is not counted, because
//!   spec rule 6 says that the peer is not pinned.
//! - `len()` never exceeds capacity
//! - `required_pq_level` is never below the global floor or the static pin
//!
//! What this proves: within this finite universe, depth bound, policy list,
//! and monotone clock discipline, the implementation and the specification
//! model have identical visible behavior, and the listed invariants always
//! hold. What it does not prove: anything about unbounded sequences, larger
//! peer or suite universes, backward clocks, restoration from untrusted
//! persistence, concurrent use, or policy combinations not represented here.
//! Event ordering is checked because the reference API exposes ordered audit
//! events; the underlying security rules themselves mostly constrain event
//! presence and content rather than making ordering a separate security
//! property.

use std::fmt;
use std::thread;
use std::time::Instant;

use picr_core::{
    Action, EventKind, Finding, Pin, PinPolicy, PinStore, Session, SuiteId, SuiteInfo,
    SuiteRegistry, Time, Verdict,
};

const CLASSICAL: SuiteId = 0x3001;
const HYBRID3: SuiteId = 0x3002;
const PQ5: SuiteId = 0x3003;
const UNKNOWN: SuiteId = 0x3fff;

const PEERS: [u8; 2] = [0, 1];
const MODEL_MAX_AGE: Time = 2;
const DEFAULT_DEPTH: usize = 3;
const DEEP_DEPTH: usize = 4;

fn registry() -> SuiteRegistry {
    SuiteRegistry::new(vec![
        (CLASSICAL, SuiteInfo::classical()),
        (HYBRID3, SuiteInfo::hybrid(3)),
        (PQ5, SuiteInfo::pq_only(5)),
    ])
}

/// The model's own suite table. Keeping this independent of `SuiteRegistry`
/// avoids making the reference model circular for the small fixed universe.
fn model_suite_level(suite: Option<SuiteId>) -> Option<u8> {
    match suite {
        Some(CLASSICAL) => Some(0),
        Some(HYBRID3) => Some(3),
        Some(PQ5) => Some(5),
        _ => None,
    }
}

type StoreSnapshot = [Option<Pin>; 2];

fn peer_index(peer: u8) -> usize {
    PEERS
        .iter()
        .position(|candidate| *candidate == peer)
        .expect("operation universe peer must be in PEERS")
}

fn snapshot(store: &PinStore<u8>) -> StoreSnapshot {
    let mut result = [None; 2];
    for (peer, pin) in store.iter() {
        result[peer_index(*peer)] = Some(*pin);
    }
    result
}

fn event_kinds<K>(outcome: &picr_core::Outcome<K>) -> Vec<EventKind> {
    outcome.events.iter().map(|event| event.kind).collect()
}

fn is_stale(policy: &PinPolicy, pin: &Pin, now: Time) -> bool {
    now.saturating_sub(pin.last_refreshed) >= policy.max_age
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuiteChoice {
    Classical,
    Hybrid3,
    Pq5,
    Unknown,
    None,
}

impl SuiteChoice {
    const ALL: [Self; 5] = [
        Self::Classical,
        Self::Hybrid3,
        Self::Pq5,
        Self::Unknown,
        Self::None,
    ];

    fn id(self) -> Option<SuiteId> {
        match self {
            Self::Classical => Some(CLASSICAL),
            Self::Hybrid3 => Some(HYBRID3),
            Self::Pq5 => Some(PQ5),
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
            Self::Pq5 => "pq5",
            Self::Unknown => "unknown",
            Self::None => "none",
        };
        f.write_str(name)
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
enum Op {
    Observe {
        peer: u8,
        step: TimeStep,
        authenticated: bool,
        suite: SuiteChoice,
        binding_verified: bool,
    },
    Reset {
        peer: u8,
        step: TimeStep,
    },
}

impl Op {
    fn step(self) -> TimeStep {
        match self {
            Self::Observe { step, .. } | Self::Reset { step, .. } => step,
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
                suite,
                binding_verified,
            } => write!(
                f,
                "observe(peer={peer}, dt={step}, authenticated={authenticated}, suite={suite}, binding_verified={binding_verified})"
            ),
            Self::Reset { peer, step } => {
                write!(f, "reset(peer={peer}, dt={step})")
            }
        }
    }
}

fn operation_universe() -> Vec<Op> {
    let mut ops = Vec::new();
    for peer in PEERS {
        for step in TimeStep::ALL {
            for authenticated in [false, true] {
                for suite in SuiteChoice::ALL {
                    for binding_verified in [false, true] {
                        ops.push(Op::Observe {
                            peer,
                            step,
                            authenticated,
                            suite,
                            binding_verified,
                        });
                    }
                }
            }
        }
    }
    for peer in PEERS {
        for step in TimeStep::ALL {
            ops.push(Op::Reset { peer, step });
        }
    }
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
}

fn base_policy() -> PinPolicy {
    PinPolicy {
        max_age: MODEL_MAX_AGE,
        ..PinPolicy::default()
    }
}

fn policy_scenarios() -> Vec<PolicyScenario> {
    let default_log = base_policy();
    let weakened_refuse = PinPolicy {
        on_weakened: Action::Refuse,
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

    vec![
        PolicyScenario {
            name: "default-log",
            policy: default_log,
            static_pin: None,
        },
        PolicyScenario {
            name: "weakened-refuse",
            policy: weakened_refuse,
            static_pin: None,
        },
        PolicyScenario {
            name: "binding-lost-refuse",
            policy: binding_lost_refuse,
            static_pin: None,
        },
        PolicyScenario {
            name: "global-floor-3",
            policy: floor3,
            static_pin: None,
        },
        PolicyScenario {
            name: "capacity-1",
            policy: capacity1,
            static_pin: None,
        },
        PolicyScenario {
            name: "static-pin-3-peer-0",
            policy: base_policy(),
            static_pin: Some((0, 3)),
        },
    ]
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EvidenceEpochs {
    max_levels: [Option<u8>; 2],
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
    static_pins: [Option<u8>; 2],
    records: StoreSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReferenceOutcome {
    verdict: Verdict,
    kinds: Vec<EventKind>,
}

impl ReferenceModel {
    fn new(scenario: &PolicyScenario) -> Self {
        let mut static_pins = [None; 2];
        if let Some((peer, level)) = scenario.static_pin {
            static_pins[peer_index(peer)] = Some(level);
        }
        Self {
            policy: scenario.policy.clone(),
            static_pins,
            records: [None; 2],
        }
    }

    fn len(&self) -> usize {
        self.records.iter().flatten().count()
    }

    fn add_finding(
        kinds: &mut Vec<EventKind>,
        refuse: &mut bool,
        finding: Finding,
        action: Action,
    ) {
        if action == Action::Refuse {
            *refuse = true;
        }
        kinds.push(EventKind::Finding { finding, action });
    }

    /// Apply one session according to the numbered rules in spec section 7.2.
    /// The structure here is declarative: compute the session's security
    /// facts, collect every applicable finding, then mutate state only after
    /// the accept decision is known.
    fn observe(&mut self, peer: u8, session: Session) -> ReferenceOutcome {
        let now = session.time;
        let known_level = model_suite_level(session.suite);
        let level = known_level.unwrap_or(0);
        let bound = session.binding_verified && known_level.is_some();
        let mut kinds = Vec::new();
        let mut refused = false;

        if known_level.is_none() {
            Self::add_finding(
                &mut kinds,
                &mut refused,
                Finding::SuiteUnknown,
                self.policy.on_unknown_suite,
            );
        }

        if level < self.policy.global_min_pq_level {
            Self::add_finding(
                &mut kinds,
                &mut refused,
                Finding::BelowGlobalFloor {
                    floor: self.policy.global_min_pq_level,
                    actual: level,
                },
                Action::Refuse,
            );
        }

        if !session.identity_authenticated {
            kinds.push(EventKind::Unauthenticated);
            return ReferenceOutcome {
                verdict: if refused {
                    Verdict::Refuse
                } else {
                    Verdict::Accept
                },
                kinds,
            };
        }

        if let Some(static_level) = self.static_pins[peer_index(peer)]
            && level < static_level
        {
            Self::add_finding(
                &mut kinds,
                &mut refused,
                Finding::BelowStaticPin {
                    pinned: static_level,
                    actual: level,
                },
                Action::Refuse,
            );
        }

        let record_index = peer_index(peer);
        let previous = self.records[record_index];
        let mut expired_on_contact = false;
        if let Some(pin) = previous {
            if is_stale(&self.policy, &pin, now) {
                expired_on_contact = true;
                kinds.push(EventKind::Expired {
                    level: pin.level,
                    binding: pin.binding,
                });
                if !bound && level < pin.level {
                    Self::add_finding(
                        &mut kinds,
                        &mut refused,
                        Finding::PostExpiryBelowPrior {
                            prior: pin.level,
                            actual: level,
                        },
                        Action::Log,
                    );
                }
                if pin.binding && !bound {
                    Self::add_finding(
                        &mut kinds,
                        &mut refused,
                        Finding::PostExpiryBindingLost,
                        Action::Log,
                    );
                }
            } else {
                if !bound && level < pin.level {
                    Self::add_finding(
                        &mut kinds,
                        &mut refused,
                        Finding::SuiteWeakened {
                            pinned: pin.level,
                            actual: level,
                        },
                        self.policy.on_weakened,
                    );
                }
                if pin.binding && !bound {
                    Self::add_finding(
                        &mut kinds,
                        &mut refused,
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
            self.record_evidence(peer, now, level, bound, &mut kinds);
        }

        ReferenceOutcome {
            verdict: if refused {
                Verdict::Refuse
            } else {
                Verdict::Accept
            },
            kinds,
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
        kinds: &mut Vec<EventKind>,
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
                        kinds.push(EventKind::Expired {
                            level: pin.level,
                            binding: pin.binding,
                        });
                    }
                }
            }
            if self.len() >= self.policy.capacity {
                kinds.push(EventKind::StoreFull);
                return;
            }
            self.records[record_index] = Some(Pin {
                level: 0,
                binding: false,
                last_refreshed: now,
            });
        }

        let mut pin = self.records[record_index].expect("the record exists or was just inserted");
        let old_watermark = pin.level;
        if level > old_watermark {
            pin.level = level;
            kinds.push(EventKind::Raised {
                from: old_watermark,
                to: level,
            });
        }
        if bound && !pin.binding {
            pin.binding = true;
            kinds.push(EventKind::BindingPinned);
        }
        if level >= old_watermark {
            pin.last_refreshed = pin.last_refreshed.max(now);
        }
        self.records[record_index] = Some(pin);
    }

    fn reset(&mut self, peer: u8) -> Option<EventKind> {
        self.records[peer_index(peer)]
            .take()
            .map(|pin| EventKind::Reset {
                level: pin.level,
                binding: pin.binding,
            })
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
    verdict: Verdict,
) {
    if verdict != Verdict::Accept {
        return;
    }

    for old_peer in PEERS {
        let index = peer_index(old_peer);
        if before.records[index].is_some() && after.records[index].is_none() {
            epochs.clear(old_peer);
        }
    }

    if let Some(old_pin) = before.records[peer_index(peer)]
        && is_stale(&after.policy, &old_pin, session.time)
    {
        epochs.clear(peer);
    }

    let level = model_suite_level(session.suite).unwrap_or(0);
    let bound = session.binding_verified && model_suite_level(session.suite).is_some();
    let evidence = level > 0 || bound;
    if session.identity_authenticated && evidence && after.records[peer_index(peer)].is_some() {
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

        for peer in PEERS {
            let required = self.store.required_pq_level(&peer, self.now);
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

            if let Some(pin) = self.store.pin(&peer, self.now) {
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
            suite: suite_choice,
            binding_verified,
            ..
        } = op
        else {
            unreachable!("apply_observe received a reset operation")
        };
        let session = Session {
            time: self.now,
            identity_authenticated: authenticated,
            suite: suite_choice.id(),
            binding_verified,
        };
        let known_level = model_suite_level(session.suite);
        let effectively_bound = session.binding_verified && known_level.is_some();
        let live_pin_before = self.store.pin(&peer, self.now);

        let actual = self.store.observe(&peer, &session, &self.registry);
        let expected = self.model.observe(peer, session);

        check!(
            actual.verdict == expected.verdict,
            &self.scenario,
            &self.path,
            "verdict equals reference model",
            "real verdict {:?}, model verdict {:?}\nreal events: {:?}\nmodel events: {:?}",
            actual.verdict,
            expected.verdict,
            event_kinds(&actual),
            expected.kinds
        );

        let actual_kinds = event_kinds(&actual);
        check!(
            actual_kinds == expected.kinds,
            &self.scenario,
            &self.path,
            "event kinds equal reference model",
            "real events: {actual_kinds:?}\nmodel events: {:?}",
            expected.kinds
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
                "bound session produced events {actual_kinds:?}"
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
            && !binding_verified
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
                "live pin {pin:?}, suite level {suite_level}, events {actual_kinds:?}"
            );
        }

        update_evidence_epochs(
            &mut self.epochs,
            before_model,
            &self.model,
            peer,
            session,
            expected.verdict,
        );
        self.check_state()
    }

    fn apply_reset(&mut self, peer: u8) -> Result<(), CheckFailure> {
        let actual = self.store.reset(&peer, self.now);
        let expected = self.model.reset(peer);
        let actual_kind = actual.as_ref().map(|event| event.kind);
        check!(
            actual_kind == expected,
            &self.scenario,
            &self.path,
            "reset event kind equals reference model",
            "real reset event {actual_kind:?}, model reset event {expected:?}"
        );
        self.epochs.clear(peer);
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
            self.now = self
                .now
                .saturating_add(op.step().duration(self.scenario.policy.max_age));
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

fn run_policy(scenario: PolicyScenario, depth: usize) -> Result<PolicyReport, CheckFailure> {
    let started = Instant::now();
    let name = scenario.name;
    let ops = operation_universe();
    assert_eq!(ops.len(), 126, "the documented branching factor changed");
    let mut final_stats = Stats::default();

    // Iterative deepening makes the first reported failure a shortest failing
    // sequence. The repeated prefix work is small at this branching factor:
    // each depth is 126 times larger than the one before it.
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
    let reset_ops = ops.len() as u64 - observe_ops;
    assert_eq!(final_stats.states_visited, expected_states);
    assert_eq!(final_stats.observes, observe_ops * prefixes_before_depth);
    assert_eq!(final_stats.resets, reset_ops * prefixes_before_depth);

    Ok(PolicyReport {
        name,
        depth,
        stats: final_stats,
        elapsed_millis: started.elapsed().as_millis(),
    })
}

fn run_all_policies(depth: usize) -> Result<Vec<PolicyReport>, Vec<CheckFailure>> {
    let handles: Vec<_> = policy_scenarios()
        .into_iter()
        .map(|scenario| thread::spawn(move || run_policy(scenario, depth)))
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
            "policy={} depth={} states_visited={} nonempty_sequences={} observes={} resets={} elapsed_ms={}",
            report.name,
            report.depth,
            report.stats.states_visited,
            report.stats.nonempty_sequences(),
            report.stats.observes,
            report.stats.resets,
            report.elapsed_millis
        );
    }
}

fn run_or_panic(depth: usize) {
    match run_all_policies(depth) {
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
fn exhaustive_pin_store_depth_3() {
    run_or_panic(DEFAULT_DEPTH);
}

#[test]
#[ignore = "occasional long run: depth 4 visits about 254 million states per policy and can take many minutes in debug"]
fn exhaustive_pin_store_depth_4() {
    run_or_panic(DEEP_DEPTH);
}
