//! Adversarial pin-store vectors in `tests/vectors/pin_adversarial.json`.
//!
//! Same step format as `pin.json` (see tests/vectors/README.md) but a
//! separate file so the shared conformance suites are untouched. These
//! cases document current `last_suite` / `SuiteChanged` behavior on
//! hostile imports, expiry, reset and clock edges; see
//! docs/testing.md.
//!
//! Unlike `json_vectors.rs` this runner compares event lists directly:
//! no case here produces a simultaneous run of `Expired` events, so the
//! canonicalization that file applies is not needed.

use std::path::PathBuf;

use picr_core::*;
use serde_json::{Map, Value, json};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

fn load(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
}

fn suite_id(v: &Value) -> SuiteId {
    let s = v.as_str().expect("suite id must be a string");
    assert!(
        s.starts_with("0x") && s.len() == 6 && s[2..].chars().all(|c| c.is_ascii_hexdigit()),
        "bad suite id {s:?}"
    );
    u16::from_str_radix(&s[2..], 16).unwrap()
}

fn registry_from(entries: &Value) -> SuiteRegistry {
    let suites = entries
        .as_array()
        .expect("registry must be an array")
        .iter()
        .map(|e| {
            let id = suite_id(&e["id"]);
            let pq_level =
                u8::try_from(e["pq_level"].as_u64().unwrap()).expect("vector integer exceeds u8");
            let info = if e["hybrid"].as_bool().unwrap() {
                SuiteInfo::hybrid(pq_level)
            } else {
                SuiteInfo::pq_only(pq_level)
            };
            (id, info)
        })
        .collect();
    SuiteRegistry::new(suites)
}

fn pin_action(v: &Value) -> Action {
    match v.as_str().unwrap() {
        "Log" => Action::Log,
        "Refuse" => Action::Refuse,
        other => panic!("unknown action {other:?}"),
    }
}

fn pin_policy(v: &Value) -> PinPolicy {
    PinPolicy {
        global_min_pq_level: u8::try_from(v["global_min_pq_level"].as_u64().unwrap())
            .expect("vector integer exceeds u8"),
        on_weakened: pin_action(&v["on_weakened"]),
        on_binding_lost: pin_action(&v["on_binding_lost"]),
        on_unknown_suite: pin_action(&v["on_unknown_suite"]),
        max_age: v["max_age"].as_u64().unwrap(),
        capacity: usize::try_from(v["capacity"].as_u64().unwrap())
            .expect("vector integer exceeds usize"),
    }
}

fn pin_session(v: &Value, reg: &SuiteRegistry) -> (Session, bool) {
    let time = v["time"].as_u64().unwrap();
    let suite = if v["suite"].is_null() {
        None
    } else {
        Some(suite_id(&v["suite"]))
    };
    let binding_claimed = v["binding_verified"].as_bool().unwrap();
    if v.get("unobservable").and_then(Value::as_bool) == Some(true) {
        assert!(
            suite.is_none(),
            "unobservable sessions carry no suite field"
        );
        assert!(
            !binding_claimed,
            "unobservable sessions carry no binding claim"
        );
        return (Session::unobservable(time), false);
    }
    if binding_claimed && let Some(suite) = suite {
        let offer = Offer::new(0, vec![suite]);
        if reg.pq_level(suite).is_some() {
            let binding = verify_binding(&offer, &offer, suite, reg)
                .expect("a known suite in a matching offer must verify");
            return (Session::bound(time, binding), false);
        }
        assert!(
            verify_binding(&offer, &offer, suite, reg).is_err(),
            "the vector's unknown-suite binding claim must fail verification"
        );
    }
    // These vectors still use the legacy shared session shape so every
    // port can read them. A binding claim with no known suite was always
    // unbound for pin state; the typed API cannot represent the claim, so
    // report whether the audit metadata expectation must drop it.
    (Session::unbound(time, suite), binding_claimed)
}

fn typed_expect_events(v: &Value, dropped_binding_claim: bool) -> Value {
    let mut events = v.clone();
    if dropped_binding_claim {
        for event in events
            .as_array_mut()
            .expect("expect.events must be an array")
        {
            if let Some(binding_verified) = event.get_mut("binding_verified") {
                *binding_verified = Value::Bool(false);
            }
        }
    }
    events
}

fn pin_record(v: &Value) -> Pin {
    Pin {
        level: u8::try_from(v["level"].as_u64().unwrap()).expect("vector integer exceeds u8"),
        binding: v["binding"].as_bool().unwrap(),
        last_refreshed: v["last_refreshed"].as_u64().unwrap(),
        last_suite: v["last_suite"].as_str().map(|_| suite_id(&v["last_suite"])),
    }
}

fn pin_json(pin: &Pin) -> Value {
    json!({
        "level": pin.level,
        "binding": pin.binding,
        "last_refreshed": pin.last_refreshed,
        "last_suite": match pin.last_suite {
            Some(id) => json!(format!("0x{id:04x}")),
            None => Value::Null,
        },
    })
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Log => "Log",
        Action::Refuse => "Refuse",
    }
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
            Some(id) => json!(format!("0x{id:04x}")),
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
            obj.insert("from".to_string(), json!(format!("0x{from:04x}")));
        }
        EventKind::Expired { level, binding } | EventKind::Reset { level, binding } => {
            let kind = match event.kind {
                EventKind::Expired { .. } => "Expired",
                _ => "Reset",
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

fn assert_events(got: &[AuditEvent<String>], want: &Value, context: &str) {
    let want = want.as_array().expect("expect.events must be an array");
    for event in want {
        for field in ["time", "suite", "binding_verified"] {
            assert!(
                event.get(field).is_some(),
                "{context}: event is missing required audit field {field:?}: {event}"
            );
        }
    }
    assert_eq!(&events_json(got), &Value::Array(want.to_vec()), "{context}");
}

#[test]
fn json_pin_adversarial_cases() {
    let data = load("pin_adversarial.json");
    let reg = registry_from(&data["registry"]);
    for case in data["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let policy = pin_policy(&case["policy"]);
        let mut store = PinStore::<String>::new(policy)
            .unwrap_or_else(|e| panic!("{name}: invalid policy: {e}"));
        if let Some(static_pins) = case.get("static_pins").and_then(Value::as_object) {
            for (peer, level) in static_pins {
                store
                    .set_static_pin(
                        peer.clone(),
                        u8::try_from(level.as_u64().expect("static pin level"))
                            .expect("vector integer exceeds u8"),
                    )
                    .unwrap_or_else(|e| panic!("{name}: invalid static pin: {e}"));
            }
        }
        for (index, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let context = format!("{name} step {index}");
            match step["op"].as_str().expect("step needs an op") {
                "observe" => {
                    let peer = step["peer"].as_str().unwrap().to_string();
                    let (session, dropped_binding_claim) = pin_session(&step["session"], &reg);
                    let authenticated =
                        step["session"]["identity_authenticated"].as_bool().unwrap();
                    let out = if authenticated {
                        let peer = AuthenticatedPeer::authenticate_with(&peer, |_| true)
                            .expect("vector peer is authenticated");
                        store.observe(&peer, &session, &reg)
                    } else {
                        store.observe_unauthenticated(&peer, &session, &reg)
                    };
                    let verdict = match out.verdict {
                        Verdict::Accept => "Accept",
                        Verdict::Refuse => "Refuse",
                    };
                    assert_eq!(
                        verdict,
                        step["expect"]["verdict"].as_str().unwrap(),
                        "{context} verdict"
                    );
                    let expected_events =
                        typed_expect_events(&step["expect"]["events"], dropped_binding_claim);
                    assert_events(&out.events, &expected_events, &context);
                }
                "reset" => {
                    let peer = step["peer"].as_str().unwrap().to_string();
                    let time = step["time"].as_u64().unwrap();
                    let events: Vec<_> = store.reset(&peer, time).into_iter().collect();
                    assert_events(&events, &step["expect"]["events"], &context);
                }
                "restore" => {
                    let peer = step["peer"].as_str().unwrap().to_string();
                    let time = step["time"].as_u64().unwrap();
                    let pin = pin_record(&step["pin"]);
                    let ok = store.restore(peer, pin, time);
                    assert_eq!(
                        ok,
                        step["expect"]["ok"].as_bool().unwrap(),
                        "{context} restore"
                    );
                }
                "query" => {
                    let peer = step["peer"].as_str().unwrap().to_string();
                    let time = step["time"].as_u64().unwrap();
                    assert_eq!(
                        store.required_pq_level(&peer, time),
                        u8::try_from(step["expect"]["required_pq_level"].as_u64().unwrap())
                            .expect("vector integer exceeds u8"),
                        "{context} required_pq_level"
                    );
                    assert_eq!(
                        store.binding_expected(&peer, time),
                        step["expect"]["binding_expected"].as_bool().unwrap(),
                        "{context} binding_expected"
                    );
                }
                "check_pins" => {
                    let mut pins = Map::new();
                    for (peer, pin) in store.iter() {
                        pins.insert(peer.clone(), pin_json(pin));
                    }
                    assert_eq!(
                        &Value::Object(pins),
                        &step["expect"]["pins"],
                        "{context} pins"
                    );
                }
                other => panic!("{context}: unknown op {other:?}"),
            }
        }
    }
}
