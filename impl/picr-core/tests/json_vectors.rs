//! Conformance tests that keep `tests/vectors/*.json` in sync with the
//! reference code. The JSON is the language neutral export a second
//! implementation (for example the planned Python port) runs; these
//! tests assert the Rust code produces exactly the recorded results.

use std::path::PathBuf;

use picr_core::*;
use serde_json::Value;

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

fn registry() -> SuiteRegistry {
    let entries = load("registry.json");
    let suites = entries
        .as_array()
        .expect("registry must be an array")
        .iter()
        .map(|e| {
            let id = suite_id(&e["id"]);
            let pq_level = e["pq_level"].as_u64().unwrap() as u8;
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

fn offer_error(v: &Value) -> OfferError {
    let kind = v["kind"].as_str().expect("error needs a kind");
    match kind {
        "Truncated" => OfferError::Truncated,
        "TrailingBytes" => OfferError::TrailingBytes,
        "UnsupportedVersion" => {
            OfferError::UnsupportedVersion(v["version"].as_u64().unwrap() as u16)
        }
        "NoSuites" => OfferError::NoSuites,
        "TooManySuites" => OfferError::TooManySuites(v["count"].as_u64().unwrap() as usize),
        "DuplicateSuite" => OfferError::DuplicateSuite(suite_id(&v["suite"])),
        "MinPqLevelOutOfRange" => {
            OfferError::MinPqLevelOutOfRange(v["level"].as_u64().unwrap() as u8)
        }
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
        picr_version: v["version"].as_u64().unwrap() as u16,
        min_pq_level: v["min_pq_level"].as_u64().unwrap() as u8,
        suites: suite_list(&v["suites"]),
    }
}

fn nego_offer(v: &Value) -> Offer {
    Offer {
        picr_version: PICR_VERSION,
        min_pq_level: v["min_pq_level"].as_u64().unwrap() as u8,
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
