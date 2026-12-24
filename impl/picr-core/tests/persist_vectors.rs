//! Shared PICRPINS v1 conformance vectors.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use picr_core::{
    MAX_PIN_SNAPSHOT_BYTES, MAX_PIN_SNAPSHOT_KEY_BYTES, Pin, PinPolicy, PinStore, PinStoreLoadError,
};
use serde_json::Value;

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/pin_snapshot.json")
}

fn vectors() -> Value {
    let path = vector_path();
    let mut vectors: Value = serde_json::from_str(
        &fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display())),
    )
    .unwrap_or_else(|err| panic!("invalid JSON in {}: {err}", path.display()));
    vectors["futures"] = Value::Array(vec![vectors["future"].take()]);
    if let Some(path) = std::env::var_os("PICR_SNAPSHOT_CASES") {
        let mut extra: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        for group in ["positive", "negative", "futures"] {
            let cases = extra[group].as_array_mut().unwrap();
            assert!(!cases.is_empty(), "empty generated {group}");
            vectors[group].as_array_mut().unwrap().append(cases);
        }
    }
    vectors
}

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex string");
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn u64_field(value: &Value, field: &str) -> u64 {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a decimal string"))
        .parse()
        .unwrap_or_else(|err| panic!("bad {field}: {err}"))
}

fn suite_field(value: &Value) -> Option<u16> {
    if value.is_null() {
        return None;
    }
    let text = value.as_str().expect("last_suite must be null or a string");
    assert!(
        text.starts_with("0x") && text.len() == 6,
        "bad suite id {text:?}"
    );
    Some(u16::from_str_radix(&text[2..], 16).unwrap())
}

fn vector_pin(value: &Value) -> Pin {
    Pin {
        level: u8::try_from(value["level"].as_u64().unwrap()).expect("vector integer exceeds u8"),
        binding: value["binding"].as_bool().unwrap(),
        last_refreshed: u64_field(value, "last_refreshed"),
        last_suite: suite_field(&value["last_suite"]),
    }
}

fn policy(capacity: usize) -> PinPolicy {
    PinPolicy {
        capacity,
        ..PinPolicy::default()
    }
}

fn pin_map(store: &PinStore<String>) -> BTreeMap<String, Pin> {
    store
        .iter()
        .map(|(peer, pin)| (peer.clone(), *pin))
        .collect()
}

fn expected_map(records: &[Value]) -> BTreeMap<String, Pin> {
    records
        .iter()
        .map(|record| {
            (
                record["peer"].as_str().unwrap().to_string(),
                vector_pin(record),
            )
        })
        .collect()
}

fn temp_file(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("picr-core-vector-{}-{}", std::process::id(), name));
    fs::create_dir(&dir).unwrap();
    dir.join("pins.bin")
}

fn error_kind(err: &PinStoreLoadError) -> &str {
    match err {
        PinStoreLoadError::Corrupt { reason, .. } => reason,
        PinStoreLoadError::UnsupportedVersion { .. } => "unsupported_version",
        other => panic!("unexpected non-vector error kind: {other:?}"),
    }
}

#[test]
fn limits_match_the_shared_values() {
    let vectors = vectors();
    assert_eq!(vectors["max_file_bytes"], MAX_PIN_SNAPSHOT_BYTES);
    assert_eq!(vectors["max_key_bytes"], MAX_PIN_SNAPSHOT_KEY_BYTES);
}

#[test]
fn pin_snapshot_positive_vectors_round_trip_exactly() {
    let vectors = vectors();
    for (index, case) in vectors["positive"].as_array().unwrap().iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let now = u64_field(case, "now");
        let capacity = usize::try_from(case["capacity"].as_u64().unwrap())
            .expect("vector integer exceeds usize");
        let expected_hex = case["hex"].as_str().unwrap();
        let expected_bytes = hex_bytes(expected_hex);
        let records = case["records"].as_array().unwrap();

        let mut written = PinStore::new(policy(capacity)).unwrap();
        for record in records.iter().rev() {
            let peer = record["peer"].as_str().unwrap().to_string();
            assert!(
                written.restore(peer, vector_pin(record)),
                "{name}: expected vector record was rejected"
            );
        }
        let path = temp_file(&format!("positive-{index}"));
        written.save_to_file(&path).unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            expected_bytes,
            "{name}: encoder bytes differ from the shared vector"
        );

        let report = PinStore::<String>::load_from_file_with_report(&path, policy(capacity), now)
            .unwrap_or_else(|err| panic!("{name}: load failed: {err}"));
        assert_eq!(report.future_records, 0, "{name}: unexpected future time");
        assert_eq!(
            pin_map(&report.store),
            expected_map(records),
            "{name}: decoded records differ"
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

#[test]
fn pin_snapshot_negative_vectors_have_canonical_error_kinds() {
    let vectors = vectors();
    for (index, case) in vectors["negative"].as_array().unwrap().iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let path = temp_file(&format!("negative-{index}"));
        fs::write(&path, hex_bytes(case["hex"].as_str().unwrap())).unwrap();
        let capacity = usize::try_from(case["capacity"].as_u64().unwrap_or(100_000))
            .expect("vector integer exceeds usize");
        let err = match PinStore::<String>::load_from_file(&path, policy(capacity)) {
            Ok(_) => panic!("{name}: negative vector unexpectedly loaded"),
            Err(err) => err,
        };
        assert_eq!(
            error_kind(&err),
            case["error"].as_str().unwrap(),
            "{name}: wrong canonical error kind"
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

#[test]
fn pin_snapshot_future_vector_keeps_and_counts_future_timestamps() {
    let vectors = vectors();
    for case in vectors["futures"].as_array().unwrap() {
        check_future(case);
    }
}

fn check_future(case: &Value) {
    let name = case["name"].as_str().unwrap();
    let now = u64_field(case, "now");
    let capacity =
        usize::try_from(case["capacity"].as_u64().unwrap()).expect("vector integer exceeds usize");
    let path = temp_file("future");
    let bytes = hex_bytes(case["hex"].as_str().unwrap());
    fs::write(&path, &bytes).unwrap();

    let report = PinStore::<String>::load_from_file_with_report(&path, policy(capacity), now)
        .unwrap_or_else(|err| panic!("{name}: future vector load failed: {err}"));
    assert_eq!(
        report.future_records,
        usize::try_from(case["future_records"].as_u64().unwrap())
            .expect("vector integer exceeds usize"),
        "{name}"
    );
    assert_eq!(
        pin_map(&report.store),
        expected_map(case["records"].as_array().unwrap()),
        "{name}"
    );
    // A host that loads and saves while its clock is behind changes nothing.
    report.store.save_to_file(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), bytes, "{name}: save after load");
    let _ = fs::remove_dir_all(path.parent().unwrap());
}
