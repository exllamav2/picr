//! EXPERIMENTAL BP-T Noise offer carrier from `spec/bp-t-noise.md`.
//!
//! This module implements only the byte codec and the role-aware binding
//! check. rust-libp2p does not expose the authenticated Noise extension
//! bytes or the required message-timing hook, so this is not a transport
//! integration and must not be presented as one.

use picr_core::{
    NegoError, Offer, OfferError, Role, SuiteId, SuiteRegistry, VerifiedBinding, verify_binding_as,
};

/// `NoiseHandshakePayload.extensions` (field 4, length-delimited).
pub const NOISE_EXTENSIONS_FIELD: u64 = 4;
/// Experimental `NoiseExtensions.picr_offer` (field 1561, length-delimited).
///
/// 1561 is unregistered experimental space: 1025 plus the first 8 bytes of
/// SHA-256("picr_offer"), read big-endian, modulo 1023.
pub const PICR_OFFER_FIELD: u64 = 1561;

const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
const WIRE_BYTES: u64 = 2;
const WIRE_FIXED32: u64 = 5;

/// A present-but-invalid BP-T offer carrier or payload frame.
///
/// The absent carrier state is not an error: [`decode_offer_carrier`]
/// returns `Ok(None)` for it. Every variant here is malformed input and
/// must abort the handshake in every policy mode.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OfferCarrierError {
    /// Protobuf field number zero or above the protobuf maximum.
    InvalidFieldNumber(u64),
    /// A group or otherwise unsupported protobuf wire type.
    UnsupportedWireType(u64),
    /// `extensions` was present with a wire type other than length-delimited.
    WrongExtensionsWireType(u64),
    /// `picr_offer` was present with a wire type other than length-delimited.
    WrongOfferWireType(u64),
    /// More than one `picr_offer` appeared, in one or several extensions entries.
    DuplicateOffer,
    /// A varint ended before its terminal byte.
    TruncatedVarint,
    /// A varint used a redundant terminal zero byte.
    NonMinimalVarint,
    /// A varint exceeded the protobuf uint64 width.
    VarintOverflow,
    /// A fixed64 field ended before eight bytes.
    TruncatedFixed64,
    /// A fixed32 field ended before four bytes.
    TruncatedFixed32,
    /// A length-delimited field declared more bytes than remain.
    LengthExceedsInput,
    /// The carrier framed a byte string that is not a valid PICR offer.
    InvalidOffer(OfferError),
}

impl std::fmt::Display for OfferCarrierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFieldNumber(number) => write!(f, "invalid field number {number}"),
            Self::UnsupportedWireType(wire) => write!(f, "unsupported wire type {wire}"),
            Self::WrongExtensionsWireType(wire) => {
                write!(f, "extensions field has wire type {wire}")
            }
            Self::WrongOfferWireType(wire) => {
                write!(f, "picr_offer field has wire type {wire}")
            }
            Self::DuplicateOffer => write!(f, "duplicate picr_offer field"),
            Self::TruncatedVarint => write!(f, "truncated varint"),
            Self::NonMinimalVarint => write!(f, "non-minimal varint"),
            Self::VarintOverflow => write!(f, "varint overflows uint64"),
            Self::TruncatedFixed64 => write!(f, "truncated fixed64"),
            Self::TruncatedFixed32 => write!(f, "truncated fixed32"),
            Self::LengthExceedsInput => write!(f, "length exceeds remaining input"),
            Self::InvalidOffer(error) => write!(f, "invalid picr offer: {error}"),
        }
    }
}

impl std::error::Error for OfferCarrierError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidOffer(error) => Some(error),
            _ => None,
        }
    }
}

/// Encode `offer` as the standalone field-4 fragment used by the BP-T
/// Noise profile.
///
/// The output is exactly the `extensions` field bytes: tag `22`, the
/// `NoiseExtensions` length, then field 1561 holding the canonical offer
/// bytes. It matches spec section 7 byte-for-byte. Invalid offers are
/// rejected rather than truncated.
pub fn encode_offer_field(offer: &Offer) -> Result<Vec<u8>, OfferError> {
    let offer_bytes = offer.encode()?;
    let mut extensions = Vec::with_capacity(offer_bytes.len() + 4);
    append_bytes_field(&mut extensions, PICR_OFFER_FIELD, &offer_bytes);
    let mut out = Vec::with_capacity(extensions.len() + 3);
    append_bytes_field(&mut out, NOISE_EXTENSIONS_FIELD, &extensions);
    Ok(out)
}

/// Decode the experimental `picr_offer` carried in serialized Noise
/// handshake payload bytes.
///
/// `Ok(Some(offer))` means exactly one valid offer is present. `Ok(None)`
/// is the spec's `BindingAbsent` state and is not an error. Unknown
/// protobuf fields of supported non-group wire types are skipped. Wrong
/// wire types, duplicate offers, non-canonical varints, truncated input,
/// groups, invalid field numbers and invalid offers are rejected.
pub fn decode_offer_carrier(payload: &[u8]) -> Result<Option<Offer>, OfferCarrierError> {
    let mut raw: Option<&[u8]> = None;
    let mut found = 0usize;
    walk_fields(payload, &mut |number, wire, body| {
        if number != NOISE_EXTENSIONS_FIELD {
            return Ok(());
        }
        if wire != WIRE_BYTES {
            return Err(OfferCarrierError::WrongExtensionsWireType(wire));
        }
        let body = body.ok_or(OfferCarrierError::LengthExceedsInput)?;
        walk_fields(body, &mut |number, wire, body| {
            if number != PICR_OFFER_FIELD {
                return Ok(());
            }
            if wire != WIRE_BYTES {
                return Err(OfferCarrierError::WrongOfferWireType(wire));
            }
            found += 1;
            if found > 1 {
                return Err(OfferCarrierError::DuplicateOffer);
            }
            raw = Some(body.ok_or(OfferCarrierError::LengthExceedsInput)?);
            Ok(())
        })
    })?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    Offer::decode(raw)
        .map(Some)
        .map_err(OfferCarrierError::InvalidOffer)
}

/// Run the draft-v0.2 section 5 recompute-and-compare check from one
/// side's point of view.
///
/// `actual` must be the suite authenticated for this Noise session. The
/// returned token is evidence that the check passed; it is the value a
/// future transport integration should feed to the pin-store session
/// evidence. This helper intentionally delegates the negotiation rules
/// to `picr-core` rather than copying them.
pub fn verify_offer_as(
    role: Role,
    local: &Offer,
    remote: &Offer,
    actual: SuiteId,
    registry: &SuiteRegistry,
) -> Result<VerifiedBinding, NegoError> {
    verify_binding_as(role, local, remote, actual, registry)
}

fn append_bytes_field(dst: &mut Vec<u8>, number: u64, body: &[u8]) {
    write_varint(dst, number << 3 | WIRE_BYTES);
    write_varint(dst, body.len() as u64);
    dst.extend_from_slice(body);
}

fn write_varint(dst: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            dst.push(byte);
            return;
        }
        dst.push(byte | 0x80);
    }
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize), OfferCarrierError> {
    let mut value = 0u64;
    for index in 0..10 {
        let Some(&byte) = buf.get(index) else {
            return Err(OfferCarrierError::TruncatedVarint);
        };
        if index == 9 && byte > 1 {
            return Err(OfferCarrierError::VarintOverflow);
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(OfferCarrierError::NonMinimalVarint);
            }
            return Ok((value, index + 1));
        }
    }
    Err(OfferCarrierError::VarintOverflow)
}

type FieldVisitor<'buf, 'visitor> =
    dyn FnMut(u64, u64, Option<&'buf [u8]>) -> Result<(), OfferCarrierError> + 'visitor;

fn walk_fields<'buf>(
    mut buf: &'buf [u8],
    visit: &mut FieldVisitor<'buf, '_>,
) -> Result<(), OfferCarrierError> {
    while !buf.is_empty() {
        let (key, key_len) = read_varint(buf)?;
        buf = &buf[key_len..];
        let number = key >> 3;
        let wire = key & 7;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return Err(OfferCarrierError::InvalidFieldNumber(number));
        }
        let mut body = None;
        match wire {
            WIRE_VARINT => {
                let (_, value_len) = read_varint(buf)?;
                buf = &buf[value_len..];
            }
            WIRE_FIXED64 => {
                if buf.len() < 8 {
                    return Err(OfferCarrierError::TruncatedFixed64);
                }
                buf = &buf[8..];
            }
            WIRE_BYTES => {
                let (length, length_len) = read_varint(buf)?;
                buf = &buf[length_len..];
                if length > buf.len() as u64 {
                    return Err(OfferCarrierError::LengthExceedsInput);
                }
                let (field_body, rest) = buf.split_at(length as usize);
                body = Some(field_body);
                buf = rest;
            }
            WIRE_FIXED32 => {
                if buf.len() < 4 {
                    return Err(OfferCarrierError::TruncatedFixed32);
                }
                buf = &buf[4..];
            }
            other => return Err(OfferCarrierError::UnsupportedWireType(other)),
        }
        visit(number, wire, body)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use picr_core::{MAX_SUITES, PICR_VERSION, group};
    use serde_json::Value;

    fn hex_bytes(value: &str) -> Vec<u8> {
        assert!(value.len().is_multiple_of(2), "odd-length hex {value}");
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
            .collect()
    }

    fn suite_id(value: &Value) -> SuiteId {
        let text = value.as_str().expect("suite id is a string");
        assert!(text.starts_with("0x") && text.len() == 6);
        u16::from_str_radix(&text[2..], 16).expect("suite id is hexadecimal")
    }

    fn suites(value: &Value) -> Vec<SuiteId> {
        value
            .as_array()
            .expect("suites is an array")
            .iter()
            .map(suite_id)
            .collect()
    }

    fn vector_offer(value: &Value) -> Offer {
        Offer {
            picr_version: value["version"].as_u64().expect("offer version") as u16,
            min_pq_level: value["min_pq_level"].as_u64().expect("offer min_pq_level") as u8,
            suites: suites(&value["suites"]),
        }
    }

    fn nego_offer(value: &Value) -> Offer {
        Offer {
            picr_version: PICR_VERSION,
            min_pq_level: value["min_pq_level"].as_u64().expect("offer min_pq_level") as u8,
            suites: suites(&value["suites"]),
        }
    }

    fn offer_error(value: &Value) -> OfferError {
        match value["kind"].as_str().expect("offer error kind") {
            "Truncated" => OfferError::Truncated,
            "TrailingBytes" => OfferError::TrailingBytes,
            "UnsupportedVersion" => {
                OfferError::UnsupportedVersion(value["version"].as_u64().unwrap() as u16)
            }
            "NoSuites" => OfferError::NoSuites,
            "TooManySuites" => OfferError::TooManySuites(value["count"].as_u64().unwrap() as usize),
            "DuplicateSuite" => OfferError::DuplicateSuite(suite_id(&value["suite"])),
            "MinPqLevelOutOfRange" => {
                OfferError::MinPqLevelOutOfRange(value["level"].as_u64().unwrap() as u8)
            }
            other => panic!("unknown offer error kind {other}"),
        }
    }

    fn carrier_error(value: &Value) -> OfferCarrierError {
        let carrier = &value["carrier_error"];
        match carrier["kind"].as_str().expect("carrier error kind") {
            "InvalidFieldNumber" => OfferCarrierError::InvalidFieldNumber(
                carrier["number"].as_u64().expect("field number"),
            ),
            "UnsupportedWireType" => {
                OfferCarrierError::UnsupportedWireType(carrier["wire"].as_u64().expect("wire"))
            }
            "WrongExtensionsWireType" => {
                OfferCarrierError::WrongExtensionsWireType(carrier["wire"].as_u64().expect("wire"))
            }
            "WrongOfferWireType" => {
                OfferCarrierError::WrongOfferWireType(carrier["wire"].as_u64().expect("wire"))
            }
            "DuplicateOffer" => OfferCarrierError::DuplicateOffer,
            "TruncatedVarint" => OfferCarrierError::TruncatedVarint,
            "NonMinimalVarint" => OfferCarrierError::NonMinimalVarint,
            "VarintOverflow" => OfferCarrierError::VarintOverflow,
            "TruncatedFixed64" => OfferCarrierError::TruncatedFixed64,
            "TruncatedFixed32" => OfferCarrierError::TruncatedFixed32,
            "LengthExceedsInput" => OfferCarrierError::LengthExceedsInput,
            "InvalidOffer" => OfferCarrierError::InvalidOffer(offer_error(&value["offer_error"])),
            other => panic!("unknown carrier error kind {other}"),
        }
    }

    fn nego_error(value: &Value) -> NegoError {
        match value["kind"].as_str().expect("negotiation error kind") {
            "NoMutualSuite" => NegoError::NoMutualSuite,
            "Mismatch" => NegoError::Mismatch {
                expected: suite_id(&value["expected"]),
                actual: suite_id(&value["actual"]),
            },
            "InitiatorMalformed" => NegoError::InitiatorMalformed(offer_error(&value["error"])),
            "ResponderMalformed" => NegoError::ResponderMalformed(offer_error(&value["error"])),
            other => panic!("unknown negotiation error kind {other}"),
        }
    }

    fn shared_vector() -> Value {
        serde_json::from_str(include_str!("../../../tests/vectors/bp_t_noise.json"))
            .expect("BP-T Noise vector is valid JSON")
    }

    #[test]
    fn an_error_says_what_is_wrong_and_names_its_cause() {
        use std::error::Error;

        let wire = OfferCarrierError::UnsupportedWireType(3);
        assert_eq!(wire.to_string(), "unsupported wire type 3");
        assert!(wire.source().is_none());

        let offer = OfferCarrierError::InvalidOffer(OfferError::NoSuites);
        assert_eq!(
            offer.to_string(),
            format!("invalid picr offer: {}", OfferError::NoSuites)
        );
        let source = offer.source().expect("the error of the offer");
        assert_eq!(source.to_string(), OfferError::NoSuites.to_string());
    }

    #[test]
    fn shared_decode_vectors_match_byte_for_byte() {
        let mut vector = shared_vector();
        assert_eq!(vector["version"], 1);
        assert_eq!(vector["registry"], "standard");
        let cases = vector["decode"].as_array_mut().expect("decode cases");
        assert!(!cases.is_empty());
        if let Some(path) = std::env::var_os("PICR_NOISE_CASES") {
            let mut extra: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let generated = extra["decode"].as_array_mut().expect("generated cases");
            assert!(!generated.is_empty());
            cases.append(generated);
        }
        let mut names = std::collections::HashSet::new();
        for case in cases {
            let name = case["name"].as_str().expect("case name");
            assert!(names.insert(name), "duplicate decode case {name}");
            let payload = hex_bytes(case["payload_hex"].as_str().expect("payload hex"));
            let got = decode_offer_carrier(&payload);
            match case["expect"]["outcome"].as_str().expect("decode outcome") {
                "present" => {
                    let offer = got
                        .unwrap_or_else(|error| panic!("{name}: unexpected error {error}"))
                        .unwrap_or_else(|| panic!("{name}: offer reported absent"));
                    assert_eq!(offer, vector_offer(&case["expect"]["offer"]), "{name}");
                    let canonical = hex_bytes(
                        case["expect"]["canonical_hex"]
                            .as_str()
                            .expect("canonical hex"),
                    );
                    let encoded = encode_offer_field(&offer).unwrap();
                    assert_eq!(encoded, canonical, "{name}");
                    assert_eq!(decode_offer_carrier(&encoded), Ok(Some(offer)), "{name}");
                }
                "absent" => assert_eq!(got, Ok(None), "{name}"),
                "malformed" => {
                    let error = got.unwrap_err();
                    if case["expect"].get("carrier_error").is_none() {
                        panic!("{name}: malformed case lacks carrier_error");
                    }
                    assert_eq!(error, carrier_error(&case["expect"]), "{name}");
                    let is_invalid_offer =
                        case["expect"]["carrier_error"]["kind"] == "InvalidOffer";
                    if !is_invalid_offer && case["expect"].get("offer_error").is_some() {
                        panic!("{name}: non-InvalidOffer case carries offer_error");
                    }
                }
                other => panic!("{name}: unknown decode outcome {other}"),
            }
        }
    }

    #[test]
    fn shared_verify_vectors_match_core_negotiation() {
        let vector = shared_vector();
        let registry = SuiteRegistry::standard();
        let cases = vector["verify"].as_array().expect("verify cases");
        assert!(!cases.is_empty());
        let mut names = std::collections::HashSet::new();
        for case in cases {
            let name = case["name"].as_str().expect("case name");
            assert!(names.insert(name), "duplicate verify case {name}");
            let role = match case["role"].as_str().expect("role") {
                "initiator" => Role::Initiator,
                "responder" => Role::Responder,
                other => panic!("{name}: unknown role {other}"),
            };
            let local = nego_offer(&case["local"]);
            let remote = nego_offer(&case["remote"]);
            let actual = suite_id(&case["actual"]);
            let got = verify_offer_as(role, &local, &remote, actual, &registry)
                .map(|binding| binding.suite());
            if let Some(ok) = case["result"].get("ok") {
                assert_eq!(got, Ok(suite_id(ok)), "{name}");
            } else {
                assert_eq!(got, Err(nego_error(&case["result"]["error"])), "{name}");
            }
        }
    }

    #[test]
    fn encoder_matches_spec_t1() {
        let responder = Offer::new(3, vec![group::X25519_MLKEM768, group::X25519]);
        assert_eq!(
            encode_offer_field(&responder).unwrap(),
            hex_bytes("220bca61080002030211ec001d")
        );
        let initiator = Offer::new(0, vec![group::X25519]);
        assert_eq!(
            encode_offer_field(&initiator).unwrap(),
            hex_bytes("2209ca610600020001001d")
        );
    }

    #[test]
    fn encoder_uses_multibyte_lengths_at_offer_length_128() {
        let suites = (0x1000..0x1000 + 62).collect();
        let encoded = encode_offer_field(&Offer::new(0, suites)).unwrap();
        assert_eq!(&encoded[..7], &hex_bytes("228401ca618001")[..]);
    }

    #[test]
    fn encoder_rejects_invalid_offer() {
        assert_eq!(
            encode_offer_field(&Offer::new(0, vec![])),
            Err(OfferError::NoSuites)
        );
        assert_eq!(
            encode_offer_field(&Offer::new(6, vec![group::X25519])),
            Err(OfferError::MinPqLevelOutOfRange(6))
        );
    }

    #[test]
    fn decoder_reports_exact_carrier_edges() {
        let cases: &[(&str, OfferCarrierError)] = &[
            (
                "2212ca610600020001001dca610600020001001d",
                OfferCarrierError::DuplicateOffer,
            ),
            (
                "2203c86101",
                OfferCarrierError::WrongOfferWireType(WIRE_VARINT),
            ),
            (
                "2001",
                OfferCarrierError::WrongExtensionsWireType(WIRE_VARINT),
            ),
            ("0200", OfferCarrierError::InvalidFieldNumber(0)),
            ("23", OfferCarrierError::UnsupportedWireType(3)),
            ("26 00", OfferCarrierError::UnsupportedWireType(6)),
            ("a2", OfferCarrierError::TruncatedVarint),
            ("a8860001", OfferCarrierError::NonMinimalVarint),
            ("220500", OfferCarrierError::LengthExceedsInput),
        ];
        for (hex, want) in cases {
            let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
            assert_eq!(
                decode_offer_carrier(&hex_bytes(&compact)),
                Err(want.clone()),
                "{hex}"
            );
        }
    }

    #[test]
    fn decoder_rejects_truncated_fixed_width_unknown_fields() {
        let mut fixed64 = Vec::new();
        write_varint(&mut fixed64, 101 << 3 | WIRE_FIXED64);
        fixed64.extend_from_slice(&[0; 7]);
        assert_eq!(
            decode_offer_carrier(&fixed64),
            Err(OfferCarrierError::TruncatedFixed64)
        );

        let mut fixed32 = Vec::new();
        write_varint(&mut fixed32, 101 << 3 | WIRE_FIXED32);
        fixed32.extend_from_slice(&[0; 3]);
        assert_eq!(
            decode_offer_carrier(&fixed32),
            Err(OfferCarrierError::TruncatedFixed32)
        );
    }

    #[test]
    fn decoder_never_allocates_oversized_declared_length() {
        let mut payload = vec![0x22];
        write_varint(&mut payload, u64::MAX);
        assert_eq!(
            decode_offer_carrier(&payload),
            Err(OfferCarrierError::LengthExceedsInput)
        );
    }

    #[test]
    fn decoder_treats_legacy_field_100_as_absent() {
        // The pre-1561 experimental field 100 is an unknown field now: a
        // v0.2.0-alpha carrier counts as absent, not as an offer.
        assert_eq!(
            decode_offer_carrier(&hex_bytes("220ba206080002030211ec001d")),
            Ok(None)
        );
    }

    #[test]
    fn decoder_accepts_maximum_valid_size() {
        let suites = (0x1000..0x1000 + MAX_SUITES as u16).collect::<Vec<_>>();
        let offer = Offer::new(5, suites);
        let encoded = encode_offer_field(&offer).unwrap();
        assert_eq!(decode_offer_carrier(&encoded), Ok(Some(offer)));
    }
}
