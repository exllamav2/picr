//! Generate randomized pin store, negotiation, and offer decode traces in the
//! shared JSON vector format. The expected values are produced by running the
//! generated operations through the Rust reference implementation.

use std::env;
use std::io::{self, Write};

use picr_core::{
    Action, AuditEvent, AuthenticatedPeer, ConfigError, EventKind, Finding, MAX_SUITES, NegoError,
    Offer, OfferError, PICR_VERSION, Pin, PinPolicy, PinStore, Session, SuiteId, SuiteInfo,
    SuiteRegistry, Verdict, expected, verify, verify_binding,
};
use serde_json::{Map, Value, json};

const REGISTRY_ENTRIES: &[(SuiteId, u8, bool)] = &[
    (0x001d, 0, false),
    (0x0201, 3, false),
    (0x11ec, 3, true),
    (0x0202, 5, false),
    (0x11ed, 5, true),
    (0xfe00, 5, true),
];

const KNOWN_SUITES: &[SuiteId] = &[0x001d, 0x0201, 0x11ec, 0x0202, 0x11ed, 0xfe00];
const UNKNOWN_SUITES: &[SuiteId] = &[0x0301, 0x9999, 0xaaaa, 0xfe80, 0x1234];
const NEGO_POOL: &[SuiteId] = &[
    0x001d, 0x0201, 0x11ec, 0x0202, 0x11ed, 0xfe00, 0x0301, 0x9999, 0xaaaa,
];

struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Rng { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        debug_assert!(n > 0);
        self.next_u64() % n
    }

    fn usize_below(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }

    fn percent(&mut self, n: u64) -> bool {
        self.below(100) < n
    }
}

#[derive(Clone, Copy)]
struct SessionSpec {
    time: u64,
    identity_authenticated: bool,
    suite: Option<SuiteId>,
    binding_verified: bool,
    /// A session the transport cannot observe carries no suite or
    /// binding claim at all; emitted only under `--unobservable`.
    unobservable: bool,
}

enum StepSpec {
    Observe {
        peer: String,
        session: SessionSpec,
    },
    Reset {
        peer: String,
        time: u64,
    },
    Restore {
        peer: String,
        time: u64,
        pin: Pin,
    },
    Query {
        peer: String,
        time: u64,
    },
    CheckPins {
        time: u64,
    },
    ExportRestore {
        time: u64,
        probe_peer: String,
        probe: SessionSpec,
        extra_pins: Vec<(String, Pin)>,
    },
}

struct CaseSpec {
    name: String,
    time_mode: TimeMode,
    edge_mode: Option<EdgeMode>,
    policy: PinPolicy,
    static_pins: Vec<(String, u8)>,
    steps: Vec<StepSpec>,
}

struct ExportRestoreOutcome {
    exported: Vec<(String, Pin)>,
    restore: Vec<(String, bool)>,
    verdict: Verdict,
    events: Vec<AuditEvent<String>>,
    pins: Vec<(String, Pin)>,
}

enum StepOutcome {
    Observe {
        verdict: Verdict,
        events: Vec<AuditEvent<String>>,
    },
    Reset {
        events: Vec<AuditEvent<String>>,
    },
    Restore {
        ok: bool,
    },
    Query {
        required_pq_level: u8,
        binding_expected: bool,
    },
    CheckPins {
        pins: Vec<(String, Pin)>,
    },
    ExportRestore(ExportRestoreOutcome),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeMode {
    /// Small times below a few thousand, the original behavior.
    Small,
    /// `now`, `max_age` and `last_refreshed` close to u64::MAX, so the
    /// saturating arithmetic in the stale check and the purge bound is
    /// exercised.
    NearMax,
    /// Backward time steps much more often than usual.
    Backward,
    Edge,
}

#[derive(Clone, Copy)]
enum EdgeMode {
    ZeroMaxAge,
    ZeroCapacity,
    ClockZeroOne,
    ClockU32Boundary,
    ClockU32LastBoundary,
    ClockU53Precision,
    MaxAgeU53Boundary,
    ClockU64Saturating,
    ClockU64LastBoundary,
    MaxAgeIntegerWidth,
    BackwardClock,
    CapacityOne,
    FloorMin,
    FloorMax,
    DuplicatePeers,
    PeerIdExtremes,
    RestoreBoundary,
    ExpiryExactBoundary,
    /// Scripted only as case zero when `--unobservable` is enabled; not
    /// part of the legacy observable-only edge rotation.
    UnobservableBinding,
}

const EDGE_MODES: &[EdgeMode] = &[
    EdgeMode::ZeroMaxAge,
    EdgeMode::ZeroCapacity,
    EdgeMode::ClockZeroOne,
    EdgeMode::ClockU32Boundary,
    EdgeMode::ClockU32LastBoundary,
    EdgeMode::ClockU53Precision,
    EdgeMode::MaxAgeU53Boundary,
    EdgeMode::ClockU64Saturating,
    EdgeMode::ClockU64LastBoundary,
    EdgeMode::MaxAgeIntegerWidth,
    EdgeMode::BackwardClock,
    EdgeMode::CapacityOne,
    EdgeMode::FloorMin,
    EdgeMode::FloorMax,
    EdgeMode::DuplicatePeers,
    EdgeMode::PeerIdExtremes,
    EdgeMode::RestoreBoundary,
    EdgeMode::ExpiryExactBoundary,
];

fn edge_mode_name(mode: EdgeMode) -> &'static str {
    match mode {
        EdgeMode::ZeroMaxAge => "zero_max_age_rejected",
        EdgeMode::ZeroCapacity => "zero_capacity_rejected",
        EdgeMode::ClockZeroOne => "clock_zero_one",
        EdgeMode::ClockU32Boundary => "clock_u32_boundary",
        EdgeMode::ClockU32LastBoundary => "clock_u32_last_boundary",
        EdgeMode::ClockU53Precision => "clock_u53_precision",
        EdgeMode::MaxAgeU53Boundary => "max_age_u53_boundary",
        EdgeMode::ClockU64Saturating => "clock_u64_saturating",
        EdgeMode::ClockU64LastBoundary => "clock_u64_last_boundary",
        EdgeMode::MaxAgeIntegerWidth => "max_age_integer_width",
        EdgeMode::BackwardClock => "backward_clock",
        EdgeMode::CapacityOne => "capacity_one",
        EdgeMode::FloorMin => "floor_min",
        EdgeMode::FloorMax => "floor_max",
        EdgeMode::DuplicatePeers => "duplicate_peers",
        EdgeMode::PeerIdExtremes => "peer_id_extremes",
        EdgeMode::RestoreBoundary => "restore_boundary",
        EdgeMode::ExpiryExactBoundary => "expiry_exact_boundary",
        EdgeMode::UnobservableBinding => "unobservable_binding_boundary",
    }
}

fn time_mode_name(mode: TimeMode) -> &'static str {
    match mode {
        TimeMode::Small => "small",
        TimeMode::NearMax => "near_u64_max",
        TimeMode::Backward => "backward",
        TimeMode::Edge => "edge_values",
    }
}

#[derive(Clone, Copy)]
enum Op {
    Observe,
    Reset,
    Restore,
    Query,
    CheckPins,
    ExportRestore,
}

struct Config {
    seed: u64,
    cases: usize,
    /// Emit a share of sessions as transport-unobservable. The CLI keeps
    /// this behind a flag so a caller can still generate the legacy
    /// observable-only corpus for comparison.
    unobservable: bool,
    /// Run additional checks without changing the legacy seeded corpus.
    properties: bool,
    /// Override the random sequence length for longer runs.
    steps: Option<usize>,
}

fn suite_hex(id: SuiteId) -> String {
    format!("0x{id:04x}")
}

fn build_registry() -> SuiteRegistry {
    let suites = REGISTRY_ENTRIES
        .iter()
        .map(|(id, level, hybrid)| {
            let info = if *hybrid {
                SuiteInfo::hybrid(*level)
            } else {
                SuiteInfo::pq_only(*level)
            };
            (*id, info)
        })
        .collect();
    SuiteRegistry::new(suites)
}

fn registry_json() -> Value {
    Value::Array(
        REGISTRY_ENTRIES
            .iter()
            .map(|(id, level, hybrid)| {
                json!({
                    "id": suite_hex(*id),
                    "pq_level": level,
                    "hybrid": hybrid,
                })
            })
            .collect(),
    )
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Log => "Log",
        Action::Refuse => "Refuse",
    }
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "Accept",
        Verdict::Refuse => "Refuse",
    }
}

fn policy_json(policy: &PinPolicy) -> Value {
    json!({
        "global_min_pq_level": policy.global_min_pq_level,
        "on_weakened": action_name(policy.on_weakened),
        "on_binding_lost": action_name(policy.on_binding_lost),
        "on_unknown_suite": action_name(policy.on_unknown_suite),
        "max_age": policy.max_age,
        "capacity": policy.capacity,
    })
}

fn pin_json(pin: &Pin) -> Value {
    json!({
        "level": pin.level,
        "binding": pin.binding,
        "last_refreshed": pin.last_refreshed,
        "last_suite": match pin.last_suite {
            Some(id) => json!(suite_hex(id)),
            None => Value::Null,
        },
    })
}

fn pins_json(pins: &[(String, Pin)]) -> Value {
    let mut obj = Map::new();
    for (peer, pin) in pins {
        obj.insert(peer.clone(), pin_json(pin));
    }
    Value::Object(obj)
}

fn finding_json(obj: &mut Map<String, Value>, finding: &Finding, action: Action) {
    obj.insert("kind".to_string(), json!("Finding"));
    obj.insert("action".to_string(), json!(action_name(action)));
    match finding {
        Finding::BelowGlobalFloor { floor, actual } => {
            obj.insert("finding".to_string(), json!("BelowGlobalFloor"));
            obj.insert("floor".to_string(), json!(floor));
            obj.insert("actual".to_string(), json!(actual));
        }
        Finding::BelowStaticPin { pinned, actual } => {
            obj.insert("finding".to_string(), json!("BelowStaticPin"));
            obj.insert("pinned".to_string(), json!(pinned));
            obj.insert("actual".to_string(), json!(actual));
        }
        Finding::SuiteWeakened { pinned, actual } => {
            obj.insert("finding".to_string(), json!("SuiteWeakened"));
            obj.insert("pinned".to_string(), json!(pinned));
            obj.insert("actual".to_string(), json!(actual));
        }
        Finding::SuiteUnknown => {
            obj.insert("finding".to_string(), json!("SuiteUnknown"));
        }
        Finding::BindingLost => {
            obj.insert("finding".to_string(), json!("BindingLost"));
        }
        Finding::PostExpiryBelowPrior { prior, actual } => {
            obj.insert("finding".to_string(), json!("PostExpiryBelowPrior"));
            obj.insert("prior".to_string(), json!(prior));
            obj.insert("actual".to_string(), json!(actual));
        }
        Finding::PostExpiryBindingLost => {
            obj.insert("finding".to_string(), json!("PostExpiryBindingLost"));
        }
    }
}

fn event_json(event: &AuditEvent<String>) -> Value {
    let mut obj = Map::new();
    obj.insert("peer".to_string(), json!(event.peer));
    obj.insert("time".to_string(), json!(event.time));
    obj.insert(
        "suite".to_string(),
        match event.suite {
            Some(id) => json!(suite_hex(id)),
            None => Value::Null,
        },
    );
    obj.insert(
        "binding_verified".to_string(),
        json!(event.binding_verified),
    );
    match &event.kind {
        EventKind::Finding { finding, action } => {
            finding_json(&mut obj, finding, *action);
        }
        EventKind::Raised { from, to } => {
            obj.insert("kind".to_string(), json!("Raised"));
            obj.insert("from".to_string(), json!(from));
            obj.insert("to".to_string(), json!(to));
        }
        EventKind::BindingPinned => {
            obj.insert("kind".to_string(), json!("BindingPinned"));
        }
        EventKind::SuiteChanged { from } => {
            obj.insert("kind".to_string(), json!("SuiteChanged"));
            obj.insert("from".to_string(), json!(suite_hex(*from)));
        }
        EventKind::Expired { level, binding } | EventKind::Reset { level, binding } => {
            let kind = if matches!(event.kind, EventKind::Expired { .. }) {
                "Expired"
            } else {
                "Reset"
            };
            obj.insert("kind".to_string(), json!(kind));
            obj.insert("level".to_string(), json!(level));
            obj.insert("binding".to_string(), json!(binding));
        }
        EventKind::StoreFull => {
            obj.insert("kind".to_string(), json!("StoreFull"));
        }
        EventKind::Unauthenticated => {
            obj.insert("kind".to_string(), json!("Unauthenticated"));
        }
        EventKind::TransportUnobserved => {
            obj.insert("kind".to_string(), json!("TransportUnobserved"));
        }
    }
    Value::Object(obj)
}

fn events_json(events: &[AuditEvent<String>]) -> Value {
    Value::Array(events.iter().map(event_json).collect())
}

fn session_json(session: &SessionSpec) -> Value {
    let suite = match session.suite {
        Some(id) => json!(suite_hex(id)),
        None => Value::Null,
    };
    let mut obj = json!({
        "time": session.time,
        "identity_authenticated": session.identity_authenticated,
        "suite": suite,
        "binding_verified": session.binding_verified,
    });
    // The marker is additive: sessions without it serialize exactly as
    // before, so the default corpus stays byte-identical.
    if session.unobservable {
        obj["unobservable"] = Value::Bool(true);
    }
    obj
}

fn step_input_object(step: &StepSpec) -> Map<String, Value> {
    let mut obj = Map::new();
    match step {
        StepSpec::Observe { peer, session } => {
            obj.insert("op".to_string(), json!("observe"));
            obj.insert("peer".to_string(), json!(peer));
            obj.insert("session".to_string(), session_json(session));
        }
        StepSpec::Reset { peer, time } => {
            obj.insert("op".to_string(), json!("reset"));
            obj.insert("peer".to_string(), json!(peer));
            obj.insert("time".to_string(), json!(time));
        }
        StepSpec::Restore { peer, time, pin } => {
            obj.insert("op".to_string(), json!("restore"));
            obj.insert("peer".to_string(), json!(peer));
            obj.insert("time".to_string(), json!(time));
            obj.insert("pin".to_string(), pin_json(pin));
        }
        StepSpec::Query { peer, time } => {
            obj.insert("op".to_string(), json!("query"));
            obj.insert("peer".to_string(), json!(peer));
            obj.insert("time".to_string(), json!(time));
        }
        StepSpec::CheckPins { time } => {
            obj.insert("op".to_string(), json!("check_pins"));
            obj.insert("time".to_string(), json!(time));
        }
        StepSpec::ExportRestore {
            time,
            probe_peer,
            probe,
            extra_pins,
        } => {
            obj.insert("op".to_string(), json!("export_restore"));
            obj.insert("time".to_string(), json!(time));
            obj.insert("probe_peer".to_string(), json!(probe_peer));
            obj.insert("probe".to_string(), session_json(probe));
            obj.insert(
                "extra_pins".to_string(),
                Value::Array(
                    extra_pins
                        .iter()
                        .map(|(peer, pin)| {
                            json!({
                                "peer": peer,
                                "pin": pin_json(pin),
                            })
                        })
                        .collect(),
                ),
            );
        }
    }
    obj
}

fn expect_json(outcome: &StepOutcome) -> Value {
    match outcome {
        StepOutcome::Observe { verdict, events } => json!({
            "verdict": verdict_name(*verdict),
            "events": events_json(events),
        }),
        StepOutcome::Reset { events } => json!({
            "events": events_json(events),
        }),
        StepOutcome::Restore { ok } => json!({
            "ok": ok,
        }),
        StepOutcome::Query {
            required_pq_level,
            binding_expected,
        } => json!({
            "required_pq_level": required_pq_level,
            "binding_expected": binding_expected,
        }),
        StepOutcome::CheckPins { pins } => {
            json!({
                "pins": pins_json(pins),
            })
        }
        StepOutcome::ExportRestore(outcome) => {
            json!({
                "exported": pins_json(&outcome.exported),
                "restore": outcome
                    .restore
                    .iter()
                    .map(|(peer, ok)| json!({
                        "peer": peer,
                        "ok": ok,
                    }))
                    .collect::<Vec<_>>(),
                "verdict": verdict_name(outcome.verdict),
                "events": events_json(&outcome.events),
                "pins": pins_json(&outcome.pins),
            })
        }
    }
}

fn step_json(step: &StepSpec, outcome: &StepOutcome) -> Value {
    let mut obj = step_input_object(step);
    obj.insert("expect".to_string(), expect_json(outcome));
    Value::Object(obj)
}

fn expiry_event_key(event: &AuditEvent<String>) -> (String, u64, Option<SuiteId>, bool, u8, bool) {
    match event.kind {
        EventKind::Expired { level, binding } => (
            event.peer.clone(),
            event.time,
            event.suite,
            event.binding_verified,
            level,
            binding,
        ),
        _ => unreachable!("the run contains only expiry events"),
    }
}

/// Purge victims are simultaneous, so their relative order is an artifact
/// of hash table iteration and differs across the implementations. Keep
/// every other event in order, but sort each consecutive run of expiry
/// events by the complete event contents so the recorded order is
/// deterministic and the replays can canonicalize the same way.
fn canonical_events(events: &[AuditEvent<String>]) -> Vec<AuditEvent<String>> {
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

fn session_from_spec(spec: &SessionSpec, reg: &SuiteRegistry) -> Session {
    if spec.unobservable {
        return Session::unobservable(spec.time);
    }
    if spec.binding_verified
        && let Some(suite) = spec.suite
        && reg.pq_level(suite).is_some()
    {
        let offer = Offer::new(0, vec![suite]);
        let binding = verify_binding(&offer, &offer, suite, reg)
            .expect("a known suite in a matching offer must verify");
        return Session::bound(spec.time, binding);
    }
    // random_session does not emit a binding claim without a known suite,
    // and the replays of the other languages reject one. This fallback is
    // defensive.
    Session::unbound(spec.time, spec.suite)
}

fn sorted_store_pins(store: &PinStore<String>) -> Vec<(String, Pin)> {
    let mut pins: Vec<_> = store
        .iter()
        .map(|(peer, pin)| (peer.clone(), *pin))
        .collect();
    pins.sort_by(|a, b| a.0.cmp(&b.0));
    pins
}

fn simulate_case(spec: &CaseSpec, reg: &SuiteRegistry) -> Vec<StepOutcome> {
    if spec.policy.validate().is_err() {
        assert!(
            spec.steps.is_empty(),
            "invalid-policy edge cases carry no replay steps"
        );
        return Vec::new();
    }
    let mut store =
        PinStore::<String>::new(spec.policy.clone()).expect("generated policy is valid");
    for (peer, level) in &spec.static_pins {
        store
            .set_static_pin(peer.clone(), *level)
            .expect("generated static pin is valid");
    }

    let mut outcomes = Vec::with_capacity(spec.steps.len());
    for step in &spec.steps {
        match step {
            StepSpec::Observe {
                peer,
                session: session_spec,
            } => {
                let session = session_from_spec(session_spec, reg);
                let out = if session_spec.identity_authenticated {
                    let authenticated = AuthenticatedPeer::authenticate_with(peer, |_| true)
                        .expect("generated peer is authenticated");
                    store.observe(&authenticated, &session, reg)
                } else {
                    store.observe_unauthenticated(peer, &session, reg)
                };
                outcomes.push(StepOutcome::Observe {
                    verdict: out.verdict,
                    events: canonical_events(&out.events),
                });
            }
            StepSpec::Reset { peer, time } => {
                let events: Vec<_> = store.reset(peer, *time).into_iter().collect();
                outcomes.push(StepOutcome::Reset {
                    events: canonical_events(&events),
                });
            }
            StepSpec::Restore { peer, pin, .. } => {
                let ok = store.restore(peer.clone(), *pin);
                outcomes.push(StepOutcome::Restore { ok });
            }
            StepSpec::Query { peer, time } => {
                outcomes.push(StepOutcome::Query {
                    required_pq_level: store.required_pq_level(peer, *time),
                    binding_expected: store.binding_expected(peer, *time),
                });
            }
            StepSpec::CheckPins { .. } => {
                outcomes.push(StepOutcome::CheckPins {
                    pins: sorted_store_pins(&store),
                });
            }
            StepSpec::ExportRestore {
                probe_peer,
                probe,
                extra_pins,
                ..
            } => {
                let exported = sorted_store_pins(&store);
                let mut migrated = PinStore::<String>::new(spec.policy.clone())
                    .expect("generated policy is valid");
                for (peer, level) in &spec.static_pins {
                    migrated
                        .set_static_pin(peer.clone(), *level)
                        .expect("generated static pin is valid");
                }

                let mut restore_results = Vec::new();
                for (peer, pin) in &exported {
                    let ok = migrated.restore(peer.clone(), *pin);
                    restore_results.push((peer.clone(), ok));
                }
                for (peer, pin) in extra_pins {
                    let ok = migrated.restore(peer.clone(), *pin);
                    restore_results.push((peer.clone(), ok));
                }

                let session = session_from_spec(probe, reg);
                let out = if probe.identity_authenticated {
                    let authenticated = AuthenticatedPeer::authenticate_with(probe_peer, |_| true)
                        .expect("generated probe peer is authenticated");
                    migrated.observe(&authenticated, &session, reg)
                } else {
                    migrated.observe_unauthenticated(probe_peer, &session, reg)
                };
                let outcome = ExportRestoreOutcome {
                    exported,
                    restore: restore_results,
                    verdict: out.verdict,
                    events: canonical_events(&out.events),
                    pins: sorted_store_pins(&migrated),
                };
                outcomes.push(StepOutcome::ExportRestore(outcome));
                store = migrated;
            }
        }
    }
    outcomes
}

fn config_error_json(error: &ConfigError) -> Value {
    match error {
        ConfigError::GlobalMinAboveMax(level) => json!({
            "kind": "GlobalMinAboveMax",
            "level": level,
        }),
        ConfigError::StaticPinAboveMax(level) => json!({
            "kind": "StaticPinAboveMax",
            "level": level,
        }),
        ConfigError::ZeroMaxAge => json!({ "kind": "ZeroMaxAge" }),
        ConfigError::ZeroCapacity => json!({ "kind": "ZeroCapacity" }),
        other => panic!("no JSON form for this error: {other}"),
    }
}

fn case_json(spec: &CaseSpec, outcomes: &[StepOutcome]) -> Value {
    assert_eq!(spec.steps.len(), outcomes.len());
    let mut static_pins = spec.static_pins.clone();
    static_pins.sort_by(|a, b| a.0.cmp(&b.0));
    let mut static_obj = Map::new();
    for (peer, level) in static_pins {
        static_obj.insert(peer, json!(level));
    }
    let steps = spec
        .steps
        .iter()
        .zip(outcomes)
        .map(|(step, outcome)| step_json(step, outcome))
        .collect::<Vec<_>>();
    let comment = if spec.edge_mode.is_some() {
        "scripted edge-value differential case"
    } else {
        "randomly generated differential case"
    };
    let mut obj = json!({
        "name": spec.name,
        "comment": comment,
        "time_mode": time_mode_name(spec.time_mode),
        "policy": policy_json(&spec.policy),
        "static_pins": Value::Object(static_obj),
        "steps": steps,
    });
    if let Some(edge_mode) = spec.edge_mode {
        obj["edge_mode"] = json!(edge_mode_name(edge_mode));
    }
    if let Err(error) = spec.policy.validate() {
        obj["policy_error"] = config_error_json(&error);
    }
    obj
}

fn advance_time(rng: &mut Rng, now: &mut u64, max_age: u64, mode: TimeMode) {
    match mode {
        TimeMode::Edge => unreachable!("edge-value cases use scripted times"),
        TimeMode::NearMax => match rng.below(100) {
            // Forward, saturating at u64::MAX.
            0..=49 => *now = now.saturating_add(1 + rng.below(64)),
            // Backward steps small enough to stay near the boundary.
            50..=84 => *now = now.saturating_sub(1 + rng.below(64)),
            _ => *now = now.saturating_sub(1 + rng.below(4096)),
        },
        TimeMode::Backward => match rng.below(100) {
            0..=44 => *now = now.saturating_add(rng.below(max_age + 1)),
            45..=54 => *now = now.saturating_add(1 + rng.below(4)),
            _ => {
                let back = 1 + rng.below(max_age / 2 + 1);
                *now = now.saturating_sub(back);
            }
        },
        TimeMode::Small => match rng.below(100) {
            0..=64 => *now += rng.below(max_age + 1),
            65..=84 => *now += max_age + rng.below(max_age * 2 + 1),
            85..=94 => *now += 1 + rng.below(4),
            _ => {
                let back = 1 + rng.below(max_age / 2 + 1);
                *now = now.saturating_sub(back);
            }
        },
    }
}

fn op_sequence(rng: &mut Rng, count: usize) -> Vec<Op> {
    let mut ops = vec![
        Op::Observe,
        Op::Reset,
        Op::Restore,
        Op::Query,
        Op::CheckPins,
        Op::ExportRestore,
    ];
    while ops.len() < count {
        let op = match rng.below(100) {
            0..=62 => Op::Observe,
            63..=70 => Op::Reset,
            71..=80 => Op::Restore,
            81..=87 => Op::Query,
            88..=93 => Op::CheckPins,
            _ => Op::ExportRestore,
        };
        ops.push(op);
    }
    for i in (1..ops.len()).rev() {
        let j = rng.usize_below(i + 1);
        ops.swap(i, j);
    }
    ops
}

fn random_action(rng: &mut Rng) -> Action {
    if rng.percent(50) {
        Action::Log
    } else {
        Action::Refuse
    }
}

fn random_session(rng: &mut Rng, time: u64, unobservable: bool) -> SessionSpec {
    // Sessions the transport cannot observe are opt-in so the legacy
    // observable-only corpus remains reproducible; difftest.sh opts in
    // because every replay now carries the typed marker.
    if unobservable && rng.percent(6) {
        return SessionSpec {
            time,
            identity_authenticated: rng.percent(85),
            suite: None,
            binding_verified: false,
            unobservable: true,
        };
    }
    let suite = match rng.below(100) {
        0..=69 => Some(KNOWN_SUITES[rng.usize_below(KNOWN_SUITES.len())]),
        70..=84 => Some(UNKNOWN_SUITES[rng.usize_below(UNKNOWN_SUITES.len())]),
        _ => None,
    };
    // Claim a binding only for a suite that the registry knows. No session
    // can claim one for another suite, and every replay rejects such a step.
    let binding_verified =
        rng.percent(55) && suite.is_some_and(|suite| KNOWN_SUITES.contains(&suite));
    SessionSpec {
        time,
        identity_authenticated: rng.percent(85),
        suite,
        binding_verified,
        unobservable: false,
    }
}

fn random_valid_pin(rng: &mut Rng, now: u64, max_age: u64, mode: TimeMode) -> Pin {
    let binding = rng.percent(55);
    let mut level = rng.below(6) as u8;
    if level == 0 && !binding {
        level = 1;
    }
    let age = match mode {
        // Mostly fresh records close to `now`, but sometimes a deeply
        // stale or boundary record drawn from the whole u64 range.
        TimeMode::NearMax => match rng.below(4) {
            0 => rng.below(64),
            1 => rng.below(4096),
            _ => rng.below(max_age.saturating_mul(3).saturating_add(1)),
        },
        _ => rng.below(max_age * 3 + 1),
    };
    Pin {
        level,
        binding,
        last_refreshed: now.saturating_sub(age),
        // Mostly a known suite, sometimes an unknown one, sometimes the
        // legacy shape with no recorded suite at all.
        last_suite: match rng.below(10) {
            0..=6 => Some(KNOWN_SUITES[rng.usize_below(KNOWN_SUITES.len())]),
            7 => Some(UNKNOWN_SUITES[rng.usize_below(UNKNOWN_SUITES.len())]),
            _ => None,
        },
    }
}

fn random_restore_pin(rng: &mut Rng, now: u64, max_age: u64, mode: TimeMode) -> Pin {
    if rng.percent(55) {
        return random_valid_pin(rng, now, max_age, mode);
    }
    match rng.below(3) {
        0 => {
            let mut pin = random_valid_pin(rng, now, max_age, mode);
            pin.level = 6 + rng.below(3) as u8;
            pin
        }
        1 => Pin {
            level: 0,
            binding: false,
            last_refreshed: now
                .saturating_sub(rng.below(max_age.saturating_mul(3).saturating_add(1))),
            last_suite: None,
        },
        _ => {
            let mut pin = random_valid_pin(rng, now, max_age, mode);
            pin.last_refreshed = now.saturating_add(1 + rng.below(100));
            pin
        }
    }
}

fn roundtrip_probe_session(rng: &mut Rng, time: u64, unobservable: bool) -> SessionSpec {
    let mut probe = random_session(rng, time, unobservable);
    // The probe is how a migration mistake becomes visible as a verdict or
    // audit-event difference, so bias it toward an authenticated known-suite
    // session while keeping some negative and unknown-suite cases.
    if rng.percent(90) {
        probe.identity_authenticated = true;
    }
    if rng.percent(85) {
        probe.suite = Some(KNOWN_SUITES[rng.usize_below(KNOWN_SUITES.len())]);
        probe.binding_verified = rng.percent(70);
        probe.unobservable = false;
    }
    probe
}

fn hostile_roundtrip_entries(
    rng: &mut Rng,
    now: u64,
    max_age: u64,
    mode: TimeMode,
    peers: &[String],
    capacity: usize,
) -> Vec<(String, Pin)> {
    let first = rng.usize_below(peers.len());
    let second = (first + 1) % peers.len();
    let mut entries = Vec::new();

    // F3: a suite outside the registry is accepted by registry-free restore
    // and can later mint or suppress SuiteChanged audit.
    let mut foreign = random_valid_pin(rng, now, max_age, mode);
    foreign.last_suite = Some(0xffff);
    entries.push((peers[first].clone(), foreign));

    // F3: a registry-known suite whose level contradicts the pin's level.
    let mut inconsistent = random_valid_pin(rng, now, max_age, mode);
    inconsistent.level = 5;
    inconsistent.last_suite = Some(0x001d);
    entries.push((peers[second].clone(), inconsistent));

    // F3b: already-stale records are accepted and expire lazily later. The
    // caller adjusts small-time clocks so this really is at or beyond max_age.
    let mut stale = random_valid_pin(rng, now, max_age, mode);
    stale.last_refreshed = now.saturating_sub(max_age);
    entries.push(("peer-import-stale".to_string(), stale));

    // F3b: a record ahead of the clock is accepted and keeps its time.
    let mut ahead = random_valid_pin(rng, now, max_age, mode);
    ahead.last_refreshed = now.saturating_add(1 + rng.below(100));
    entries.push(("peer-import-ahead".to_string(), ahead));

    // F3b: enough fresh new-peer records to overflow capacity no matter how
    // many live records the exported half of the round trip carried. Restore
    // never purges them; only same-peer replacement remains possible.
    for index in 0..=capacity {
        let filler = random_valid_pin(rng, now, max_age, mode);
        entries.push((format!("peer-import-{index}"), filler));
    }
    entries
}

const U32_MAX_TIME: u64 = u32::MAX as u64;
const U53_MAX_TIME: u64 = (1_u64 << 53) - 1;

fn edge_policy(global_min_pq_level: u8, max_age: u64, capacity: usize) -> PinPolicy {
    PinPolicy {
        global_min_pq_level,
        on_weakened: Action::Log,
        on_binding_lost: Action::Log,
        on_unknown_suite: Action::Log,
        max_age,
        capacity,
    }
}

fn edge_session(time: u64, suite: Option<SuiteId>, binding_verified: bool) -> SessionSpec {
    SessionSpec {
        time,
        identity_authenticated: true,
        suite,
        binding_verified,
        unobservable: false,
    }
}

fn edge_observe(peer: &str, time: u64, suite: Option<SuiteId>, binding_verified: bool) -> StepSpec {
    StepSpec::Observe {
        peer: peer.to_string(),
        session: edge_session(time, suite, binding_verified),
    }
}

fn edge_pin(level: u8, binding: bool, last_refreshed: u64, last_suite: Option<SuiteId>) -> Pin {
    Pin {
        level,
        binding,
        last_refreshed,
        last_suite,
    }
}

fn edge_restore(
    peer: &str,
    time: u64,
    level: u8,
    binding: bool,
    last_refreshed: u64,
    last_suite: Option<SuiteId>,
) -> StepSpec {
    StepSpec::Restore {
        peer: peer.to_string(),
        time,
        pin: edge_pin(level, binding, last_refreshed, last_suite),
    }
}

fn edge_query(peer: &str, time: u64) -> StepSpec {
    StepSpec::Query {
        peer: peer.to_string(),
        time,
    }
}

fn edge_check(time: u64) -> StepSpec {
    StepSpec::CheckPins { time }
}

fn edge_spec(
    seed: u64,
    index: usize,
    edge_mode: EdgeMode,
    policy: PinPolicy,
    static_pins: Vec<(&str, u8)>,
    steps: Vec<StepSpec>,
) -> CaseSpec {
    CaseSpec {
        name: format!("s{seed}_c{index}"),
        time_mode: TimeMode::Edge,
        edge_mode: Some(edge_mode),
        policy,
        static_pins: static_pins
            .into_iter()
            .map(|(peer, level)| (peer.to_string(), level))
            .collect(),
        steps,
    }
}

fn unobservable_binding_case(seed: u64, index: usize) -> CaseSpec {
    let peer = "peer-unobservable-binding";
    edge_spec(
        seed,
        index,
        EdgeMode::UnobservableBinding,
        PinPolicy {
            global_min_pq_level: 0,
            on_weakened: Action::Refuse,
            on_binding_lost: Action::Refuse,
            on_unknown_suite: Action::Log,
            max_age: 100,
            capacity: 10,
        },
        Vec::new(),
        vec![
            edge_observe(peer, 0, Some(0x11ec), true),
            edge_query(peer, 0),
            StepSpec::Observe {
                peer: peer.to_string(),
                session: SessionSpec {
                    time: 1,
                    identity_authenticated: true,
                    suite: None,
                    binding_verified: false,
                    unobservable: true,
                },
            },
            edge_query(peer, 1),
            edge_check(1),
        ],
    )
}

fn edge_case(seed: u64, index: usize, ordinal: usize) -> CaseSpec {
    let edge_mode = EDGE_MODES[ordinal % EDGE_MODES.len()];
    match edge_mode {
        EdgeMode::ZeroMaxAge => edge_spec(
            seed,
            index,
            edge_mode,
            edge_policy(0, 0, 1),
            Vec::new(),
            Vec::new(),
        ),
        EdgeMode::ZeroCapacity => edge_spec(
            seed,
            index,
            edge_mode,
            edge_policy(0, 1, 0),
            Vec::new(),
            Vec::new(),
        ),
        EdgeMode::ClockZeroOne => {
            let peer = "peer-zero-one";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 1, 1),
                Vec::new(),
                vec![
                    edge_restore(peer, 0, 5, true, 0, Some(0x0202)),
                    edge_query(peer, 0),
                    edge_query(peer, 1),
                    edge_observe(peer, 1, Some(0x001d), false),
                    edge_restore(peer, 1, 3, false, 1, Some(0x0201)),
                    edge_query(peer, 0),
                    edge_check(0),
                ],
            )
        }
        EdgeMode::ClockU32Boundary => {
            let at_zero = "peer-u32-last-zero";
            let at_one = "peer-u32-last-one";
            let at_two = "peer-u32-last-two";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, U32_MAX_TIME, 4),
                Vec::new(),
                vec![
                    edge_restore(at_zero, 0, 5, true, 0, Some(0x0202)),
                    edge_restore(at_one, 1, 5, true, 1, Some(0x0202)),
                    edge_restore(at_two, 2, 5, true, 2, Some(0x0202)),
                    edge_query(at_zero, U32_MAX_TIME),
                    edge_query(at_one, U32_MAX_TIME + 1),
                    edge_query(at_two, U32_MAX_TIME + 1),
                    edge_check(U32_MAX_TIME + 1),
                ],
            )
        }
        EdgeMode::ClockU53Precision => {
            let minus_one = "peer-u53-minus-one";
            let exact_power = "peer-u53-exact-power";
            let plus_one = "peer-u53-plus-one";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 1, 4),
                Vec::new(),
                vec![
                    edge_restore(minus_one, U53_MAX_TIME, 5, true, U53_MAX_TIME, Some(0x0202)),
                    edge_query(minus_one, U53_MAX_TIME + 1),
                    edge_restore(
                        exact_power,
                        U53_MAX_TIME + 1,
                        5,
                        true,
                        U53_MAX_TIME + 1,
                        Some(0x0202),
                    ),
                    edge_query(exact_power, U53_MAX_TIME + 2),
                    edge_restore(
                        plus_one,
                        U53_MAX_TIME + 2,
                        5,
                        true,
                        U53_MAX_TIME + 2,
                        Some(0x0202),
                    ),
                    edge_query(plus_one, U53_MAX_TIME + 2),
                    edge_query(plus_one, U53_MAX_TIME + 3),
                    edge_check(U53_MAX_TIME + 3),
                ],
            )
        }
        EdgeMode::ClockU64Saturating => {
            let oldest = "peer-u64-last-zero";
            let newest = "peer-u64-last-max";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, u64::MAX, 4),
                Vec::new(),
                vec![
                    edge_restore(oldest, 0, 5, true, 0, Some(0x0202)),
                    edge_query(oldest, u64::MAX - 1),
                    edge_query(oldest, u64::MAX),
                    edge_restore(newest, u64::MAX, 5, true, u64::MAX, Some(0x0202)),
                    edge_query(newest, u64::MAX),
                    edge_check(u64::MAX),
                ],
            )
        }
        EdgeMode::ClockU32LastBoundary => {
            let boundary = U32_MAX_TIME;
            let peers = [
                ("peer-u32-last-minus-one", boundary - 1),
                ("peer-u32-last-exact", boundary),
                ("peer-u32-last-plus-one", boundary + 1),
            ];
            let mut steps = Vec::new();
            for (peer, last_refreshed) in peers {
                steps.push(edge_restore(
                    peer,
                    last_refreshed,
                    5,
                    true,
                    last_refreshed,
                    Some(0x0202),
                ));
                steps.push(edge_query(peer, last_refreshed));
                steps.push(edge_query(peer, last_refreshed + 1));
            }
            steps.push(edge_check(boundary + 2));
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 1, 4),
                Vec::new(),
                steps,
            )
        }
        EdgeMode::MaxAgeU53Boundary => {
            let cycle = ordinal / EDGE_MODES.len();
            let max_age = U53_MAX_TIME + (cycle % 3) as u64;
            let oldest = "peer-u53-max-age-last-zero";
            let at_one = "peer-u53-max-age-last-one";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, max_age, 4),
                Vec::new(),
                vec![
                    edge_restore(oldest, 0, 5, true, 0, Some(0x0202)),
                    edge_query(oldest, max_age - 1),
                    edge_query(oldest, max_age),
                    edge_restore(at_one, 1, 5, true, 1, Some(0x0202)),
                    edge_query(at_one, max_age),
                    edge_query(at_one, max_age + 1),
                    edge_check(max_age + 1),
                ],
            )
        }
        EdgeMode::ClockU64LastBoundary => {
            let minus_one = "peer-u64-last-minus-one";
            let exact_max = "peer-u64-last-exact-max";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 1, 3),
                Vec::new(),
                vec![
                    edge_restore(minus_one, u64::MAX - 1, 5, true, u64::MAX - 1, Some(0x0202)),
                    edge_query(minus_one, u64::MAX - 1),
                    edge_query(minus_one, u64::MAX),
                    edge_restore(exact_max, u64::MAX, 5, true, u64::MAX, Some(0x0202)),
                    edge_query(exact_max, u64::MAX),
                    edge_query(exact_max, 0),
                    edge_check(u64::MAX),
                ],
            )
        }
        EdgeMode::MaxAgeIntegerWidth => {
            let cycle = ordinal / EDGE_MODES.len();
            let max_age = if cycle.is_multiple_of(2) {
                U32_MAX_TIME + 1
            } else {
                u64::MAX - 1
            };
            let oldest = "peer-width-max-age-last-zero";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, max_age, 3),
                Vec::new(),
                vec![
                    edge_restore(oldest, 0, 5, true, 0, Some(0x0202)),
                    edge_query(oldest, max_age - 1),
                    edge_query(oldest, max_age),
                    edge_check(max_age),
                ],
            )
        }
        EdgeMode::BackwardClock => {
            let peer = "peer-backward";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 10, 2),
                Vec::new(),
                vec![
                    edge_observe(peer, 100, Some(0x0202), true),
                    edge_query(peer, 99),
                    edge_query(peer, 0),
                    edge_observe(peer, 50, Some(0x0202), true),
                    edge_check(0),
                ],
            )
        }
        EdgeMode::CapacityOne => {
            let first = "peer-capacity-first";
            let second = "peer-capacity-second";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 10, 1),
                Vec::new(),
                vec![
                    edge_observe(first, 0, Some(0x0202), true),
                    edge_observe(second, 1, Some(0x0202), true),
                    edge_restore(first, 1, 3, false, 1, Some(0x0201)),
                    edge_restore(second, 1, 5, true, 1, Some(0x0202)),
                    edge_query(first, 1),
                    edge_observe(second, 11, Some(0x0202), true),
                    edge_query(first, 11),
                    edge_query(second, 11),
                    edge_check(11),
                ],
            )
        }
        EdgeMode::FloorMin => edge_spec(
            seed,
            index,
            edge_mode,
            edge_policy(0, 100, 4),
            vec![("peer-static-zero", 0), ("peer-static-max", 5)],
            vec![
                edge_observe("peer-static-zero", 0, Some(0x001d), false),
                edge_observe("peer-static-max", 1, Some(0x0201), false),
                edge_query("peer-static-zero", 2),
                edge_query("peer-static-max", 2),
                edge_check(2),
            ],
        ),
        EdgeMode::FloorMax => edge_spec(
            seed,
            index,
            edge_mode,
            edge_policy(5, 100, 5),
            vec![("peer-static-zero", 0), ("peer-static-max", 5)],
            vec![
                edge_observe("peer-exact-five", 0, Some(0x0202), false),
                edge_observe("peer-static-max", 1, Some(0x0202), false),
                edge_observe("peer-static-zero", 2, Some(0x001d), false),
                edge_observe("peer-below-five", 3, Some(0x0201), false),
                edge_query("peer-exact-five", 4),
                edge_query("peer-static-max", 4),
                edge_query("peer-static-zero", 4),
                edge_check(4),
            ],
        ),
        EdgeMode::DuplicatePeers => {
            let peer = "peer-duplicate";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 10, 1),
                Vec::new(),
                vec![
                    edge_restore(peer, 0, 5, true, 0, Some(0x0202)),
                    edge_restore(peer, 0, 3, false, 0, Some(0x0201)),
                    edge_check(0),
                    StepSpec::ExportRestore {
                        time: 2,
                        probe_peer: "peer-duplicate-probe".to_string(),
                        probe: edge_session(2, Some(0x0202), true),
                        extra_pins: vec![
                            (peer.to_string(), edge_pin(5, true, 2, Some(0x0202))),
                            (peer.to_string(), edge_pin(1, true, 2, None)),
                        ],
                    },
                    edge_check(2),
                ],
            )
        }
        EdgeMode::PeerIdExtremes => {
            let empty = "";
            let huge = format!("peer-huge-s{seed}-c{index}-{}", "x".repeat(4096));
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 10, 4),
                Vec::new(),
                vec![
                    edge_observe(empty, 0, Some(0x0202), true),
                    edge_query(empty, 1),
                    edge_observe(&huge, 1, Some(0x0201), true),
                    edge_query(&huge, 2),
                    edge_restore(empty, 2, 3, false, 2, Some(0x0201)),
                    edge_check(2),
                ],
            )
        }
        EdgeMode::RestoreBoundary => edge_spec(
            seed,
            index,
            edge_mode,
            edge_policy(0, 10, 6),
            Vec::new(),
            vec![
                edge_restore("peer-restore-equal", 50, 5, true, 50, Some(0x0202)),
                edge_restore("peer-restore-future", 50, 5, true, 51, Some(0x0202)),
                edge_query("peer-restore-future", 50),
                edge_query("peer-restore-future", 60),
                edge_query("peer-restore-future", 61),
                edge_restore("peer-restore-empty", 50, 0, false, 0, None),
                edge_restore("peer-restore-max-level", 50, 5, true, 0, Some(0x0202)),
                edge_restore("peer-restore-bad-level", 50, 6, true, 0, Some(0x0202)),
                edge_restore(
                    "peer-restore-u64-equal",
                    u64::MAX,
                    5,
                    true,
                    u64::MAX,
                    Some(0x0202),
                ),
                edge_check(u64::MAX),
            ],
        ),
        EdgeMode::ExpiryExactBoundary => {
            let at_zero = "peer-expiry-last-zero";
            let at_one = "peer-expiry-last-one";
            edge_spec(
                seed,
                index,
                edge_mode,
                edge_policy(0, 100, 4),
                Vec::new(),
                vec![
                    edge_restore(at_zero, 0, 5, true, 0, Some(0x0202)),
                    edge_restore(at_one, 1, 5, true, 1, Some(0x0202)),
                    edge_query(at_zero, 99),
                    edge_query(at_zero, 100),
                    edge_query(at_one, 100),
                    edge_query(at_one, 101),
                    edge_query(at_one, 0),
                    edge_check(101),
                ],
            )
        }
        EdgeMode::UnobservableBinding => unobservable_binding_case(seed, index),
    }
}

fn random_case(rng: &mut Rng, config: &Config, index: usize) -> CaseSpec {
    let Config {
        seed, unobservable, ..
    } = *config;
    let peer_count = 2 + rng.usize_below(3);
    let peers = (0..peer_count)
        .map(|i| format!("peer-{i}"))
        .collect::<Vec<_>>();
    let time_mode = match rng.below(100) {
        0..=59 => TimeMode::Small,
        60..=84 => TimeMode::NearMax,
        _ => TimeMode::Backward,
    };
    let max_age = match time_mode {
        TimeMode::NearMax if rng.percent(50) => u64::MAX - rng.below(1_000_000),
        _ => 5 + rng.below(56),
    };
    let policy = PinPolicy {
        global_min_pq_level: rng.below(4) as u8,
        on_weakened: random_action(rng),
        on_binding_lost: random_action(rng),
        on_unknown_suite: random_action(rng),
        max_age,
        capacity: 1 + rng.usize_below(4),
    };

    let mut static_pins: Vec<(String, u8)> = Vec::new();
    if rng.percent(40) {
        let target = 1 + rng.usize_below(peer_count.min(2));
        while static_pins.len() < target {
            let peer = peers[rng.usize_below(peer_count)].clone();
            if !static_pins.iter().any(|(p, _)| p == &peer) {
                static_pins.push((peer, (1 + rng.below(5)) as u8));
            }
        }
    }

    let step_count = config.steps.unwrap_or_else(|| 5 + rng.usize_below(26));
    let ops = op_sequence(rng, step_count);
    let mut now = match time_mode {
        TimeMode::NearMax => u64::MAX - rng.below(1_000_000),
        _ => rng.below(1_000),
    };
    let mut steps = Vec::with_capacity(step_count);
    for (step_index, op) in ops.into_iter().enumerate() {
        if step_index > 0 {
            advance_time(rng, &mut now, policy.max_age, time_mode);
        }
        let mut peer = || peers[rng.usize_below(peer_count)].clone();
        match op {
            Op::Observe => steps.push(StepSpec::Observe {
                peer: peer(),
                session: random_session(rng, now, unobservable),
            }),
            Op::Reset => steps.push(StepSpec::Reset {
                peer: peer(),
                time: now,
            }),
            Op::Restore => steps.push(StepSpec::Restore {
                peer: peer(),
                time: now,
                pin: random_restore_pin(rng, now, policy.max_age, time_mode),
            }),
            Op::Query => steps.push(StepSpec::Query {
                peer: peer(),
                time: now,
            }),
            Op::CheckPins => steps.push(StepSpec::CheckPins { time: now }),
            Op::ExportRestore => {
                let probe_peer = peer();
                // Make the deliberately stale import stale even in a case
                // whose clock has not yet reached max_age.
                if now < policy.max_age {
                    now = policy.max_age.saturating_add(rng.below(4));
                }
                steps.push(StepSpec::ExportRestore {
                    time: now,
                    probe: roundtrip_probe_session(rng, now, unobservable),
                    probe_peer,
                    extra_pins: hostile_roundtrip_entries(
                        rng,
                        now,
                        policy.max_age,
                        time_mode,
                        &peers,
                        policy.capacity,
                    ),
                });
            }
        }
    }

    CaseSpec {
        name: format!("s{seed}_c{index}"),
        time_mode,
        edge_mode: None,
        policy,
        static_pins,
        steps,
    }
}

fn generated_case_json(rng: &mut Rng, config: &Config, index: usize, reg: &SuiteRegistry) -> Value {
    let mut spec = if config.unobservable && index == 0 {
        unobservable_binding_case(config.seed, index)
    } else if index % 5 == 4 {
        edge_case(config.seed, index, index / 5)
    } else {
        random_case(rng, config, index)
    };
    if config.properties {
        // Check even the last operation and otherwise invisible changes
        // that a later reset, expiry or overwrite could conceal.
        let mut steps = Vec::new();
        for step in spec.steps {
            let check = match &step {
                StepSpec::Observe { session, .. } => Some(session.time),
                StepSpec::Reset { time, .. }
                | StepSpec::Restore { time, .. }
                | StepSpec::Query { time, .. } => Some(*time),
                // Both already compare the complete stored map.
                StepSpec::CheckPins { .. } | StepSpec::ExportRestore { .. } => None,
            };
            steps.push(step);
            if let Some(time) = check {
                steps.push(StepSpec::CheckPins { time });
            }
        }
        spec.steps = steps;
    }
    let outcomes = simulate_case(&spec, reg);
    case_json(&spec, &outcomes)
}

fn offer_error_json(error: &OfferError) -> Value {
    match error {
        OfferError::Truncated => json!({ "kind": "Truncated" }),
        OfferError::TrailingBytes => json!({ "kind": "TrailingBytes" }),
        OfferError::UnsupportedVersion(version) => json!({
            "kind": "UnsupportedVersion",
            "version": version,
        }),
        OfferError::NoSuites => json!({ "kind": "NoSuites" }),
        OfferError::TooManySuites(count) => json!({
            "kind": "TooManySuites",
            "count": count,
        }),
        OfferError::DuplicateSuite(suite) => json!({
            "kind": "DuplicateSuite",
            "suite": suite_hex(*suite),
        }),
        OfferError::MinPqLevelOutOfRange(level) => json!({
            "kind": "MinPqLevelOutOfRange",
            "level": level,
        }),
        other => panic!("no JSON form for this error: {other}"),
    }
}

fn nego_error_json(error: &NegoError) -> Value {
    match error {
        NegoError::NoMutualSuite => json!({ "kind": "NoMutualSuite" }),
        NegoError::Mismatch { expected, actual } => json!({
            "kind": "Mismatch",
            "expected": suite_hex(*expected),
            "actual": suite_hex(*actual),
        }),
        NegoError::InitiatorMalformed(error) => json!({
            "kind": "InitiatorMalformed",
            "error": offer_error_json(error),
        }),
        NegoError::ResponderMalformed(error) => json!({
            "kind": "ResponderMalformed",
            "error": offer_error_json(error),
        }),
        other => panic!("no JSON form for this error: {other}"),
    }
}

fn nego_result_json(result: Result<SuiteId, NegoError>) -> Value {
    match result {
        Ok(suite) => json!({ "ok": suite_hex(suite) }),
        Err(error) => json!({ "error": nego_error_json(&error) }),
    }
}

fn offer_json(offer: &Offer) -> Value {
    json!({
        "min_pq_level": offer.min_pq_level,
        "suites": offer.suites.iter().map(|suite| suite_hex(*suite)).collect::<Vec<_>>(),
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_result_json(bytes: &[u8]) -> Value {
    match Offer::decode(bytes) {
        Ok(offer) => {
            assert_eq!(
                offer.encode().unwrap(),
                bytes,
                "noncanonical offer accepted"
            );
            json!({
                "version": offer.picr_version,
                "min_pq_level": offer.min_pq_level,
                "suites": offer.suites.iter().map(|suite| suite_hex(*suite)).collect::<Vec<_>>(),
            })
        }
        Err(error) => offer_error_json(&error),
    }
}

fn decode_case_json(bytes: &[u8], mutation: &str) -> Value {
    json!({
        "hex": hex_encode(bytes),
        "mutation": mutation,
        "result": decode_result_json(bytes),
    })
}

fn random_unique_suites(rng: &mut Rng, count: usize) -> Vec<SuiteId> {
    let mut suites = Vec::with_capacity(count);
    while suites.len() < count {
        let id = if rng.percent(75) {
            match rng.below(3) {
                0 => KNOWN_SUITES[rng.usize_below(KNOWN_SUITES.len())],
                1 => UNKNOWN_SUITES[rng.usize_below(UNKNOWN_SUITES.len())],
                _ => NEGO_POOL[rng.usize_below(NEGO_POOL.len())],
            }
        } else {
            (rng.next_u64() & 0xffff) as SuiteId
        };
        if !suites.contains(&id) {
            suites.push(id);
        }
    }
    suites
}

fn random_valid_offer_bytes(rng: &mut Rng) -> Vec<u8> {
    let count = 1 + rng.usize_below(24);
    let suites = random_unique_suites(rng, count);
    let min_pq_level = rng.below(6) as u8;
    Offer::new(min_pq_level, suites)
        .encode()
        .expect("generated decode base offer is valid")
}

fn unchecked_offer_bytes(rng: &mut Rng, count: u8, suites: &[SuiteId]) -> Vec<u8> {
    let mut bytes = PICR_VERSION.to_be_bytes().to_vec();
    bytes.push(rng.below(6) as u8);
    bytes.push(count);
    for suite in suites {
        bytes.extend_from_slice(&suite.to_be_bytes());
    }
    bytes
}

fn random_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.usize_below(141);
    (0..len).map(|_| rng.below(256) as u8).collect()
}

fn flipped_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let pos = rng.usize_below(bytes.len());
    let bit = 1u8 << rng.usize_below(8);
    bytes[pos] ^= bit;
    bytes
}

fn multi_flipped_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let flips = 2 + rng.usize_below(3);
    for _ in 0..flips {
        let pos = rng.usize_below(bytes.len());
        let bit = 1u8 << rng.usize_below(8);
        bytes[pos] ^= bit;
    }
    bytes
}

fn truncated_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let len = rng.usize_below(bytes.len());
    bytes.truncate(len);
    bytes
}

fn truncated_header_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    bytes.truncate(rng.usize_below(4));
    bytes
}

fn trailing_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let extra = 1 + rng.usize_below(8);
    for _ in 0..extra {
        bytes.push(rng.below(256) as u8);
    }
    bytes
}

fn wrong_version_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    const VERSIONS: &[u16] = &[0, 1, 3, 4, 255, 256, 65535];
    let mut bytes = random_valid_offer_bytes(rng);
    let version = VERSIONS[rng.usize_below(VERSIONS.len())];
    bytes[..2].copy_from_slice(&version.to_be_bytes());
    bytes
}

fn count_prefixed_decode_bytes(rng: &mut Rng, count: u8) -> Vec<u8> {
    unchecked_offer_bytes(rng, count, &[])
}

fn inflated_count_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let original = bytes[3] as usize;
    let inflation = 1 + rng.usize_below(MAX_SUITES - original);
    bytes[3] = (original + inflation) as u8;
    bytes
}

fn deflated_count_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    let original = bytes[3] as usize;
    bytes[3] = rng.usize_below(original) as u8;
    bytes
}

fn duplicate_suite_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let count = 2 + rng.usize_below(4);
    let suite = rng.next_u64() as SuiteId;
    let suites = vec![suite; count];
    unchecked_offer_bytes(rng, count as u8, &suites)
}

fn unsorted_suite_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let count = 3 + rng.usize_below(22);
    let mut suites = random_unique_suites(rng, count);
    suites.sort_unstable();
    suites.swap(0, 1);
    Offer::new(rng.below(6) as u8, suites)
        .encode()
        .expect("unsorted suite order is still a valid preference order")
}

fn oversize_suite_decode_bytes(rng: &mut Rng, count: u8) -> Vec<u8> {
    let suites = random_unique_suites(rng, count as usize);
    unchecked_offer_bytes(rng, count, &suites)
}

fn max_count_decode_bytes(rng: &mut Rng) -> Vec<u8> {
    let suites = random_unique_suites(rng, MAX_SUITES);
    Offer::new(rng.below(6) as u8, suites)
        .encode()
        .expect("the suite-count maximum is valid")
}

fn min_pq_level_decode_bytes(rng: &mut Rng, level: u8) -> Vec<u8> {
    let mut bytes = random_valid_offer_bytes(rng);
    bytes[2] = level;
    bytes
}

fn generate_decode(rng: &mut Rng, count: usize, properties: bool) -> Value {
    let mut cases = Vec::with_capacity(count);
    for index in 0..count {
        let (bytes, mutation) = match index % 18 {
            0 => (random_decode_bytes(rng), "random_bytes"),
            1 => (flipped_decode_bytes(rng), "bit_flip"),
            2 => (multi_flipped_decode_bytes(rng), "multi_bit_flip"),
            3 => (truncated_decode_bytes(rng), "truncation"),
            4 => (truncated_header_decode_bytes(rng), "truncated_header"),
            5 => (trailing_decode_bytes(rng), "trailing_garbage"),
            6 => (wrong_version_decode_bytes(rng), "wrong_version"),
            7 => (count_prefixed_decode_bytes(rng, 0), "count_zero"),
            8 => (inflated_count_decode_bytes(rng), "count_inflated"),
            9 => (deflated_count_decode_bytes(rng), "count_deflated"),
            10 => (duplicate_suite_decode_bytes(rng), "duplicate_suite"),
            11 => (unsorted_suite_decode_bytes(rng), "unsorted_suite_valid"),
            12 => (count_prefixed_decode_bytes(rng, 65), "oversize_count_only"),
            13 => (oversize_suite_decode_bytes(rng, 65), "oversize_65"),
            14 => (oversize_suite_decode_bytes(rng, 255), "oversize_255"),
            15 => (max_count_decode_bytes(rng), "max_count_64_valid"),
            16 => (min_pq_level_decode_bytes(rng, 6), "min_pq_level_6"),
            _ => (min_pq_level_decode_bytes(rng, 255), "min_pq_level_255"),
        };
        cases.push(decode_case_json(&bytes, mutation));
    }
    // Append after the mutations so enabling these checks consumes no
    // randomness from the earlier cases. Exercise every legal list length.
    if properties {
        for index in 0..count {
            let suites = random_unique_suites(rng, 1 + index % MAX_SUITES);
            let offer = Offer::new(rng.below(6) as u8, suites);
            let bytes = offer.encode().expect("generated offer must encode");
            assert_eq!(Offer::decode(&bytes), Ok(offer), "round trip {index}");
            cases.push(decode_case_json(&bytes, "round_trip"));
        }
    }
    Value::Array(cases)
}

fn random_offer(rng: &mut Rng) -> Offer {
    let count = 1 + rng.usize_below(5);
    let mut pool = NEGO_POOL.to_vec();
    let mut suites = Vec::with_capacity(count);
    for i in 0..count {
        let j = i + rng.usize_below(pool.len() - i);
        pool.swap(i, j);
        suites.push(pool[i]);
    }
    if count > 1 && rng.percent(12) {
        let source = rng.usize_below(count);
        let mut target = rng.usize_below(count);
        if target == source {
            target = (target + 1) % count;
        }
        suites[target] = suites[source];
    }
    let min_pq_level = if rng.percent(4) {
        6
    } else {
        rng.below(6) as u8
    };
    Offer::new(min_pq_level, suites)
}

fn random_nego_suite(rng: &mut Rng) -> SuiteId {
    NEGO_POOL[rng.usize_below(NEGO_POOL.len())]
}

fn edge_nego_case(ordinal: usize) -> (Offer, Offer, SuiteId, &'static str) {
    match ordinal % 12 {
        0 => (
            Offer::new(0, vec![0x001d]),
            Offer::new(0, vec![0x001d]),
            0x001d,
            "nego_floor_min_zero",
        ),
        1 => (
            Offer::new(5, vec![0x0202]),
            Offer::new(5, vec![0x0202]),
            0x0202,
            "nego_floor_max_equal",
        ),
        2 => (
            Offer::new(5, vec![0x0201]),
            Offer::new(5, vec![0x0201]),
            0x0201,
            "nego_floor_max_blocks_level3",
        ),
        3 => (
            Offer::new(0, vec![0x0202]),
            Offer::new(5, vec![0x0202]),
            0x0202,
            "nego_floor_asymmetric_max",
        ),
        4 => (
            Offer::new(0, vec![0x0000]),
            Offer::new(0, vec![0x0000]),
            0x0000,
            "nego_unknown_suite_zero",
        ),
        5 => (
            Offer::new(0, vec![0xffff]),
            Offer::new(0, vec![0xffff]),
            0xffff,
            "nego_unknown_suite_u16_max",
        ),
        6 => (
            Offer::new(5, vec![0xffff, 0x0202]),
            Offer::new(5, vec![0xffff, 0x0202]),
            0xffff,
            "nego_unknown_u16_max_skipped",
        ),
        7 => (
            Offer::new(6, vec![0x0202]),
            Offer::new(5, vec![0x0202]),
            0x0202,
            "nego_min_level_above_max",
        ),
        8 => (
            Offer::new(5, vec![0x0202]),
            Offer::new(255, vec![0x0202]),
            0x0202,
            "nego_min_level_u8_max",
        ),
        9 => {
            let mut suites = (0..63)
                .map(|index| 0x1000 + index as SuiteId)
                .collect::<Vec<_>>();
            suites.push(0x001d);
            (
                Offer::new(0, suites.clone()),
                Offer::new(0, suites),
                0x001d,
                "nego_exact_max_suites",
            )
        }
        10 => {
            let mut suites = (0..64)
                .map(|index| 0x1000 + index as SuiteId)
                .collect::<Vec<_>>();
            suites.push(0x001d);
            (
                Offer::new(0, suites.clone()),
                Offer::new(0, suites),
                0x001d,
                "nego_above_max_suites",
            )
        }
        _ => (
            Offer::new(0, vec![0xffff, 0xffff]),
            Offer::new(0, vec![0xffff]),
            0xffff,
            "nego_duplicate_u16_max",
        ),
    }
}

fn generate_nego(rng: &mut Rng, count: usize, seed: u64, reg: &SuiteRegistry) -> Value {
    let mut expected_cases = Vec::with_capacity(count);
    let mut verify_cases = Vec::with_capacity(count);
    for index in 0..count {
        let edge = if index % 5 == 4 {
            Some(edge_nego_case(index / 5))
        } else {
            None
        };
        let (initiator, responder, forced_actual, edge_mode) = match edge {
            Some((initiator, responder, actual, mode)) => {
                (initiator, responder, Some(actual), Some(mode))
            }
            None => (random_offer(rng), random_offer(rng), None, None),
        };
        let expected_result = expected(&initiator, &responder, reg);
        let expected_ok = expected_result.as_ref().ok().copied();
        let actual = match forced_actual {
            Some(suite) => suite,
            None => match expected_ok {
                Some(suite) if rng.percent(55) => suite,
                _ => random_nego_suite(rng),
            },
        };
        let verify_result = verify(&initiator, &responder, actual, reg);
        let name = format!("s{seed}_n{index}");
        let mut expected_case = json!({
            "name": name,
            "initiator": offer_json(&initiator),
            "responder": offer_json(&responder),
            "result": nego_result_json(expected_result),
        });
        let mut verify_case = json!({
            "name": name,
            "initiator": offer_json(&initiator),
            "responder": offer_json(&responder),
            "actual": suite_hex(actual),
            "result": nego_result_json(verify_result),
        });
        if let Some(edge_mode) = edge_mode {
            expected_case["edge_mode"] = json!(edge_mode);
            verify_case["edge_mode"] = json!(edge_mode);
        }
        expected_cases.push(expected_case);
        verify_cases.push(verify_case);
    }
    json!({
        "expected": expected_cases,
        "verify": verify_cases,
    })
}

fn usage() -> &'static str {
    "usage: gen_traces --seed N --cases M [--unobservable] [--properties] [--steps N]"
}

fn parse_args() -> Result<Config, String> {
    let mut seed = None;
    let mut cases = None;
    let mut unobservable = false;
    let mut properties = false;
    let mut steps = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        } else if arg == "--seed" {
            let value = args
                .next()
                .ok_or_else(|| format!("--seed needs a value\n{}", usage()))?;
            seed = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed value {value:?}"))?,
            );
        } else if let Some(value) = arg.strip_prefix("--seed=") {
            seed = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed value {value:?}"))?,
            );
        } else if arg == "--unobservable" {
            unobservable = true;
        } else if arg == "--properties" {
            properties = true;
        } else if arg == "--steps" {
            // op_sequence starts with one of each of the six operations.
            let count = args.next().and_then(|s| s.parse::<usize>().ok());
            if !matches!(count, Some(6..)) {
                return Err("--steps needs an integer of at least 6".to_string());
            }
            steps = count;
        } else if arg == "--cases" {
            let value = args
                .next()
                .ok_or_else(|| format!("--cases needs a value\n{}", usage()))?;
            cases = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cases value {value:?}"))?,
            );
        } else if let Some(value) = arg.strip_prefix("--cases=") {
            cases = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cases value {value:?}"))?,
            );
        } else {
            return Err(format!("unknown argument {arg:?}\n{}", usage()));
        }
    }
    let seed = seed.ok_or_else(|| format!("missing --seed\n{}", usage()))?;
    let cases = cases.ok_or_else(|| format!("missing --cases\n{}", usage()))?;
    if cases == 0 {
        return Err("--cases must be above zero".to_string());
    }
    Ok(Config {
        seed,
        cases,
        unobservable,
        properties,
        steps,
    })
}

fn try_main() -> Result<(), String> {
    let config = parse_args()?;
    let registry = build_registry();
    let mut rng = Rng::new(config.seed);
    let mut cases = Vec::with_capacity(config.cases);
    for index in 0..config.cases {
        cases.push(generated_case_json(&mut rng, &config, index, &registry));
    }
    let nego = generate_nego(&mut rng, config.cases, config.seed, &registry);
    let decode = generate_decode(&mut rng, config.cases, config.properties);
    let document = json!({
        "registry": registry_json(),
        "cases": cases,
        "nego": nego,
        "decode": decode,
    });
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    serde_json::to_writer(&mut out, &document).map_err(|e| format!("cannot write JSON: {e}"))?;
    writeln!(&mut out).map_err(|e| format!("cannot write newline: {e}"))?;
    out.flush().map_err(|e| format!("cannot flush JSON: {e}"))
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
