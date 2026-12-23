//! Conformance tests that keep `tests/vectors/*.json` in sync with the
//! reference code. The JSON is the language neutral export a second
//! implementation (for example the planned Python port) runs; these
//! tests assert the Rust code produces exactly the recorded results.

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

fn hex_bytes(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex string {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn suite_id(v: &Value) -> SuiteId {
    let s = v.as_str().expect("suite id must be a string");
    assert!(
        s.starts_with("0x") && s.len() == 6 && s[2..].chars().all(|c| c.is_ascii_hexdigit()),
        "bad suite id {s:?}"
    );
    u16::from_str_radix(&s[2..], 16).unwrap()
}

fn suite_list(v: &Value) -> Vec<SuiteId> {
    v.as_array()
        .expect("suites must be an array")
        .iter()
        .map(suite_id)
        .collect()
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

fn registry() -> SuiteRegistry {
    registry_from(&load("registry.json"))
}

fn offer_error(v: &Value) -> OfferError {
    let kind = v["kind"].as_str().expect("error needs a kind");
    match kind {
        "Truncated" => OfferError::Truncated,
        "TrailingBytes" => OfferError::TrailingBytes,
        "UnsupportedVersion" => OfferError::UnsupportedVersion(
            u16::try_from(v["version"].as_u64().unwrap()).expect("vector integer exceeds u16"),
        ),
        "NoSuites" => OfferError::NoSuites,
        "TooManySuites" => OfferError::TooManySuites(
            usize::try_from(v["count"].as_u64().unwrap()).expect("vector integer exceeds usize"),
        ),
        "DuplicateSuite" => OfferError::DuplicateSuite(suite_id(&v["suite"])),
        "MinPqLevelOutOfRange" => OfferError::MinPqLevelOutOfRange(
            u8::try_from(v["level"].as_u64().unwrap()).expect("vector integer exceeds u8"),
        ),
        other => panic!("unknown OfferError kind {other:?}"),
    }
}

fn nego_error(v: &Value) -> NegoError {
    let kind = v["kind"].as_str().expect("error needs a kind");
    match kind {
        "NoMutualSuite" => NegoError::NoMutualSuite,
        "Mismatch" => NegoError::Mismatch {
            expected: suite_id(&v["expected"]),
            actual: suite_id(&v["actual"]),
        },
        "InitiatorMalformed" => NegoError::InitiatorMalformed(offer_error(&v["error"])),
        "ResponderMalformed" => NegoError::ResponderMalformed(offer_error(&v["error"])),
        other => panic!("unknown NegoError kind {other:?}"),
    }
}

fn json_offer(v: &Value) -> Offer {
    Offer {
        picr_version: u16::try_from(v["version"].as_u64().unwrap())
            .expect("vector integer exceeds u16"),
        min_pq_level: u8::try_from(v["min_pq_level"].as_u64().unwrap())
            .expect("vector integer exceeds u8"),
        suites: suite_list(&v["suites"]),
    }
}

fn nego_offer(v: &Value) -> Offer {
    Offer {
        picr_version: PICR_VERSION,
        min_pq_level: u8::try_from(v["min_pq_level"].as_u64().unwrap())
            .expect("vector integer exceeds u8"),
        suites: suite_list(&v["suites"]),
    }
}

#[test]
fn json_registry_loads() {
    let reg = registry();
    assert_eq!(reg.pq_level(0x001d), Some(0));
    assert_eq!(reg.pq_level(0x11ec), Some(3));
    assert_eq!(reg.pq_level(0x0301), Some(5));
    assert_eq!(reg.get(0x11ec), Some(SuiteInfo::hybrid(3)));
    assert_eq!(reg.get(0x0301), Some(SuiteInfo::pq_only(5)));
}

/// `standard_registry.json` must match `SuiteRegistry::standard()`
/// exactly: same version, every listed entry, and nothing else.
#[test]
fn json_standard_registry_matches_code() {
    let data = load("standard_registry.json");
    assert_eq!(
        data["version"].as_u64(),
        Some(u64::from(STANDARD_REGISTRY_VERSION))
    );
    let std_reg = SuiteRegistry::standard();
    let listed = registry_from(&data["suites"]);
    let mut count = 0;
    for id in 0..=u16::MAX {
        assert_eq!(std_reg.get(id), listed.get(id), "suite 0x{id:04x}");
        if std_reg.get(id).is_some() {
            count += 1;
        }
    }
    assert_eq!(count, data["suites"].as_array().unwrap().len());
}

#[test]
fn json_offer_encode_cases() {
    for case in load("offer.json")["encode"].as_array().unwrap().iter() {
        let name = case["name"].as_str().unwrap();
        let offer = json_offer(case);
        let got = offer.encode();
        if let Some(hex) = case.get("hex") {
            let expected = hex_bytes(hex.as_str().unwrap());
            assert_eq!(got.as_deref(), Ok(expected.as_slice()), "{name}");
            assert_eq!(Offer::decode(&expected), Ok(offer), "{name} decode");
        }
        if let Some(err) = case.get("error") {
            assert_eq!(got, Err(offer_error(err)), "{name}");
        }
        assert!(
            case.get("hex").is_some() || case.get("error").is_some(),
            "{name} has neither hex nor error"
        );
    }
}

#[test]
fn json_offer_decode_reject_cases() {
    for case in load("offer.json")["decode_reject"]
        .as_array()
        .unwrap()
        .iter()
    {
        let name = case["name"].as_str().unwrap();
        let bytes = hex_bytes(case["hex"].as_str().unwrap());
        let want = offer_error(&case["error"]);
        assert_eq!(Offer::decode(&bytes), Err(want), "{name}");
    }
}

fn assert_nego_result(result: &Value, got: Result<SuiteId, NegoError>, name: &str) {
    if let Some(ok) = result.get("ok") {
        assert_eq!(got, Ok(suite_id(ok)), "{name}");
    } else {
        assert_eq!(got, Err(nego_error(&result["error"])), "{name}");
    }
}

#[test]
fn json_nego_expected_cases() {
    let reg = registry();
    for case in load("nego.json")["expected"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let i = nego_offer(&case["initiator"]);
        let r = nego_offer(&case["responder"]);
        assert_nego_result(&case["result"], expected(&i, &r, &reg), name);
    }
}

#[test]
fn json_nego_verify_cases() {
    let reg = registry();
    for case in load("nego.json")["verify"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let i = nego_offer(&case["initiator"]);
        let r = nego_offer(&case["responder"]);
        let actual = suite_id(&case["actual"]);
        assert_nego_result(&case["result"], verify(&i, &r, actual, &reg), name);
    }
}

fn pin_action(v: &Value) -> Action {
    match v.as_str().expect("action must be a string") {
        "Log" => Action::Log,
        "Refuse" => Action::Refuse,
        other => panic!("unknown action {other:?}"),
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Log => "Log",
        Action::Refuse => "Refuse",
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
    // The shared JSON format still describes the legacy booleans because the
    // Python and Go ports read it too. A binding claim with no known suite was
    // already treated as unbound for findings and pin state. The typed API
    // cannot represent the claim itself, so report whether this step's audit
    // metadata expectation must account for the dropped claim.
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

/// Sort key for one `Expired` event: (peer, time, suite,
/// binding_verified, level, binding), the order the README gives for
/// canonicalizing a simultaneous purge run.
type ExpiredKey = (String, u64, Option<SuiteId>, bool, u8, bool);

fn expired_key_event(event: &AuditEvent<String>) -> ExpiredKey {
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

fn expired_key_json(event: &Value) -> ExpiredKey {
    (
        event["peer"]
            .as_str()
            .expect("expired event needs a peer")
            .to_string(),
        event.get("time").and_then(Value::as_u64).unwrap_or(0),
        event
            .get("suite")
            .filter(|suite| !suite.is_null())
            .map(suite_id),
        event
            .get("binding_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        u8::try_from(
            event["level"]
                .as_u64()
                .expect("expired event needs a level"),
        )
        .expect("expired event level exceeds u8"),
        event["binding"]
            .as_bool()
            .expect("expired event needs a binding"),
    )
}

/// One capacity purge can expire several records in a single scan. Those
/// `Expired` events are simultaneous victims of one hash table scan and
/// the spec does not give them an order, so before comparing, each
/// consecutive run of `Expired` events in a step's list is sorted on
/// (peer, time, suite, binding_verified, level, binding).
fn canonicalize_expired<T: Clone>(
    items: &[T],
    is_expired: impl Fn(&T) -> bool,
    key: impl Fn(&T) -> ExpiredKey,
) -> Vec<T> {
    let mut result = Vec::with_capacity(items.len());
    let mut index = 0;
    while index < items.len() {
        if !is_expired(&items[index]) {
            result.push(items[index].clone());
            index += 1;
            continue;
        }
        let end = items[index..]
            .iter()
            .position(|item| !is_expired(item))
            .map_or(items.len(), |offset| index + offset);
        let mut run = items[index..end].to_vec();
        run.sort_by_key(&key);
        result.extend(run);
        index = end;
    }
    result
}

fn assert_events(got: &[AuditEvent<String>], want: &Value, context: &str) {
    let want = want.as_array().expect("expect.events must be an array");
    // pin.json carries the full audit metadata on every event, so the
    // vectors cannot silently regress to not checking it.
    for event in want {
        for field in ["time", "suite", "binding_verified"] {
            assert!(
                event.get(field).is_some(),
                "{context}: event is missing required audit field {field:?}: {event}"
            );
        }
    }
    let got = canonicalize_expired(
        got,
        |event| matches!(event.kind, EventKind::Expired { .. }),
        expired_key_event,
    );
    let want = canonicalize_expired(
        want,
        |event| event["kind"].as_str() == Some("Expired"),
        expired_key_json,
    );
    assert_eq!(&events_json(&got), &Value::Array(want), "{context}");
}

#[test]
fn json_pin_store_cases() {
    let data = load("pin.json");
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
                    // The vector records the legacy input claim in audit metadata.
                    // When that claim is unrepresentable in the typed API, the
                    // cloned expectation follows the unbound session Rust actually
                    // observes. Every field, including the metadata, is still
                    // compared exactly after this input translation.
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

/// The optional `"unobservable": true` session marker is additive to the
/// shared pin.json schema (tests/vectors/README.md). The shared
/// `unobservable_*` cases in pin.json replay through `json_pin_store_cases`;
/// this runner-level fixture also exercises the marker's validation directly.
#[test]
fn json_pin_unobservable_marker() {
    let data = load("pin.json");
    let reg = registry_from(&data["registry"]);
    let session = json!({
        "time": 7,
        "identity_authenticated": true,
        "suite": null,
        "binding_verified": false,
        "unobservable": true,
    });
    let (session, dropped_claim) = pin_session(&session, &reg);
    assert!(session.unobservable_evidence());
    assert!(!dropped_claim);

    // Drive the marker through the same observe path the case runner uses:
    // an unobservable session is accepted, emits the unknown-suite global
    // finding plus the transport marker, and never touches the record.
    let mut store = PinStore::<String>::new(PinPolicy::default()).unwrap();
    let peer = "peer".to_string();
    let authenticated = AuthenticatedPeer::authenticate_with(&peer, |_| true)
        .expect("fixture peer is authenticated");
    let out = store.observe(&authenticated, &session, &reg);
    assert_eq!(out.verdict, Verdict::Accept);
    assert!(store.pin(&peer, 7).is_none());
    let expected = json!([
        {
            "peer": "peer",
            "time": 7,
            "suite": null,
            "binding_verified": false,
            "kind": "Finding",
            "action": "Log",
            "finding": "SuiteUnknown",
        },
        {
            "peer": "peer",
            "time": 7,
            "suite": null,
            "binding_verified": false,
            "kind": "TransportUnobserved",
        },
    ]);
    assert_events(&out.events, &expected, "unobservable marker");
}

/// The eight shared unobservable cases are the conformance contract the
/// other ports must replay (spec v0.2 §7.2 "Unobservable sessions"). They
/// must stay in pin.json, and each must contain an unobservable session.
#[test]
fn json_pin_unobservable_shared_cases_present() {
    let data = load("pin.json");
    let cases = data["cases"].as_array().unwrap();
    for name in [
        "unobservable_after_pin_is_not_weakened",
        "unobservable_does_not_create_pin",
        "unobservable_still_fails_static_pin",
        "unobservable_refused_by_global_floor",
        "unobservable_unauthenticated_stops_early",
        "unobservable_unauthenticated_refused_by_global_floor",
        "unobservable_does_not_expire_stale_pin",
        "unobservable_unknown_suite_refuse_policy",
    ] {
        let case = cases
            .iter()
            .find(|case| case["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("pin.json is missing the shared case {name}"));
        let has_unobservable_session = case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["session"]["unobservable"].as_bool() == Some(true));
        assert!(
            has_unobservable_session,
            "{name} has no unobservable session"
        );
    }
}

#[test]
#[should_panic(expected = "unobservable sessions carry no suite field")]
fn json_pin_unobservable_marker_rejects_suite() {
    let data = load("pin.json");
    let reg = registry_from(&data["registry"]);
    pin_session(
        &json!({
            "time": 0,
            "identity_authenticated": true,
            "suite": "0x11ec",
            "binding_verified": false,
            "unobservable": true,
        }),
        &reg,
    );
}

#[test]
#[should_panic(expected = "unobservable sessions carry no binding claim")]
fn json_pin_unobservable_marker_rejects_binding() {
    let data = load("pin.json");
    let reg = registry_from(&data["registry"]);
    pin_session(
        &json!({
            "time": 0,
            "identity_authenticated": true,
            "suite": null,
            "binding_verified": true,
            "unobservable": true,
        }),
        &reg,
    );
}

/// An unobservable session on the unauthenticated path stays
/// unobservable-typed input, but `observe_unauthenticated` returns
/// before the evidence branch (pin.rs), so it emits `Unauthenticated`
/// and global findings only - never `TransportUnobserved`.
#[test]
fn json_pin_unobservable_marker_unauthenticated() {
    let data = load("pin.json");
    let reg = registry_from(&data["registry"]);
    let (session, _) = pin_session(
        &json!({
            "time": 3,
            "identity_authenticated": false,
            "suite": null,
            "binding_verified": false,
            "unobservable": true,
        }),
        &reg,
    );
    assert!(session.unobservable_evidence());
    let mut store = PinStore::<String>::new(PinPolicy::default()).unwrap();
    let out = store.observe_unauthenticated(&"peer".to_string(), &session, &reg);
    assert_eq!(out.verdict, Verdict::Accept);
    let expected = json!([
        {
            "peer": "peer",
            "time": 3,
            "suite": null,
            "binding_verified": false,
            "kind": "Finding",
            "action": "Log",
            "finding": "SuiteUnknown",
        },
        {
            "peer": "peer",
            "time": 3,
            "suite": null,
            "binding_verified": false,
            "kind": "Unauthenticated",
        },
    ]);
    assert_events(
        &out.events,
        &expected,
        "unobservable marker unauthenticated",
    );
}
