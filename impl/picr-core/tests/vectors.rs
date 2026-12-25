//! Conformance tests for the picr-core v0.2 offer encoding,
//! recompute-and-compare check, and pin store rules.

use std::collections::BTreeMap;

use picr_core::*;

const CLASSICAL: SuiteId = 0x001d;
const HYBRID1: SuiteId = 0x0201;
const HYBRID2: SuiteId = 0x0202;
const HYBRID3: SuiteId = 0x11ec;
const HYBRID5: SuiteId = 0x0205;
const PQ5: SuiteId = 0x0301;
const UNKNOWN: SuiteId = 0x9999;

type TestStore = PinStore<&'static str>;

fn registry() -> SuiteRegistry {
    SuiteRegistry::new(vec![
        (CLASSICAL, SuiteInfo::classical()),
        (HYBRID1, SuiteInfo::hybrid(1)),
        (HYBRID2, SuiteInfo::hybrid(2)),
        (HYBRID3, SuiteInfo::hybrid(3)),
        (HYBRID5, SuiteInfo::hybrid(5)),
        (PQ5, SuiteInfo::pq_only(5)),
    ])
}

fn binding_for(reg: &SuiteRegistry, suite: SuiteId) -> VerifiedBinding {
    let offer = Offer::new(0, vec![suite]);
    verify_binding(&offer, &offer, suite, reg).expect("test binding must verify")
}

fn session(reg: &SuiteRegistry, time: Time, suite: Option<SuiteId>, binding: bool) -> Session {
    if binding {
        let suite = suite.expect("a bound test session needs a suite");
        Session::bound(time, binding_for(reg, suite))
    } else {
        Session::unbound(time, suite)
    }
}

fn auth_peer<K: Clone>(key: K) -> AuthenticatedPeer<K> {
    AuthenticatedPeer::authenticate_with(&key, |_| true).expect("test peer is authenticated")
}

fn snapshot(store: &TestStore) -> BTreeMap<&'static str, Pin> {
    store.iter().map(|(peer, pin)| (*peer, *pin)).collect()
}

fn kinds<K>(outcome: &Outcome<K>) -> Vec<EventKind> {
    outcome.events.iter().map(|event| event.kind).collect()
}

fn finding_actions<K>(outcome: &Outcome<K>) -> Vec<(Finding, Action)> {
    outcome
        .events
        .iter()
        .filter_map(|event| match event.kind {
            EventKind::Finding { finding, action } => Some((finding, action)),
            _ => None,
        })
        .collect()
}

fn new_store(policy: PinPolicy) -> TestStore {
    PinStore::new(policy).expect("test policy must be valid")
}

#[test]
#[should_panic(expected = "duplicate suite id")]
fn suite_registry_rejects_duplicate_ids() {
    let _ = SuiteRegistry::new(vec![
        (HYBRID3, SuiteInfo::hybrid(3)),
        (HYBRID3, SuiteInfo::hybrid(3)),
    ]);
}

#[test]
#[should_panic(expected = "pq_level 6")]
fn suite_registry_rejects_pq_level_above_max() {
    let _ = SuiteRegistry::new(vec![(HYBRID3, SuiteInfo::hybrid(MAX_PQ_LEVEL + 1))]);
}

#[test]
fn standard_registry_contains_every_assigned_group_with_its_level() {
    let reg = SuiteRegistry::standard();
    let entries = [
        (group::SECP256R1, SuiteInfo::classical()),
        (group::SECP384R1, SuiteInfo::classical()),
        (group::SECP521R1, SuiteInfo::classical()),
        (group::X25519, SuiteInfo::classical()),
        (group::X448, SuiteInfo::classical()),
        (group::MLKEM512, SuiteInfo::pq_only(1)),
        (group::MLKEM768, SuiteInfo::pq_only(3)),
        (group::MLKEM1024, SuiteInfo::pq_only(5)),
        (group::SECP256R1_MLKEM768, SuiteInfo::hybrid(3)),
        (group::X25519_MLKEM768, SuiteInfo::hybrid(3)),
        (group::SECP384R1_MLKEM1024, SuiteInfo::hybrid(5)),
        (group::SECP256R1_MLKEM512, SuiteInfo::hybrid(1)),
        (group::MLKEM512_X25519, SuiteInfo::hybrid(1)),
        (group::CURVESM2_MLKEM768, SuiteInfo::hybrid(3)),
        (group::MLKEM1024_X448, SuiteInfo::hybrid(5)),
    ];

    assert_eq!(STANDARD_REGISTRY_VERSION, 2);
    for (id, info) in entries {
        assert_eq!(reg.get(id), Some(info), "group {id:#06x}");
    }
    assert_eq!(
        (group::PRIVATE_USE_START, group::PRIVATE_USE_END),
        (0xfe00, 0xfeff)
    );
    assert_eq!(reg.get(group::PRIVATE_USE_START), None);
}

#[test]
fn suite_info_says_which_components_a_suite_has() {
    let info = |pq_level, hybrid| SuiteInfo { pq_level, hybrid };
    assert_eq!(SuiteInfo::classical(), info(0, false));
    assert_eq!(SuiteInfo::hybrid(3), info(3, true));
    assert_eq!(SuiteInfo::pq_only(3), info(3, false));
}

#[test]
fn standard_with_accepts_private_use_suite() {
    let reg = SuiteRegistry::standard_with(vec![
        (group::PRIVATE_USE_START, SuiteInfo::hybrid(1)),
        (0xfeff, SuiteInfo::pq_only(5)),
    ])
    .unwrap();

    assert_eq!(
        reg.get(group::PRIVATE_USE_START),
        Some(SuiteInfo::hybrid(1))
    );
    assert_eq!(reg.get(0xfeff), Some(SuiteInfo::pq_only(5)));
    assert_eq!(reg.get(group::X25519_MLKEM768), Some(SuiteInfo::hybrid(3)));
}

#[test]
fn standard_with_accepts_newly_assigned_group_but_not_a_redefinition() {
    // A public group the standard table does not list yet can be added.
    let reg = SuiteRegistry::standard_with(vec![(0x11f0, SuiteInfo::hybrid(3))]).unwrap();
    assert_eq!(reg.pq_level(0x11f0), Some(3));
    // A standard entry can never be redefined, e.g. to claim more strength.
    assert_eq!(
        SuiteRegistry::standard_with(vec![(group::X25519, SuiteInfo::hybrid(5))]).err(),
        Some(RegistryError::DuplicateSuite(group::X25519))
    );
    assert_eq!(
        SuiteRegistry::try_new(vec![(0x0001, SuiteInfo::hybrid(MAX_PQ_LEVEL + 1))]).err(),
        Some(RegistryError::LevelAboveMax(0x0001, MAX_PQ_LEVEL + 1))
    );
}

#[test]
fn without_takes_out_the_given_suites_and_nothing_else() {
    let private = group::PRIVATE_USE_START;
    let withdrawn = [group::X25519_MLKEM768, private];
    let all = SuiteRegistry::standard_with(vec![(private, SuiteInfo::hybrid(1))]).unwrap();
    let rest = all.without(&withdrawn).unwrap();

    for suite in 0..=u16::MAX {
        let info = all.get(suite);
        let want = if withdrawn.contains(&suite) {
            assert!(info.is_some(), "the first table lost {suite:#06x}");
            None
        } else {
            info
        };
        assert_eq!(rest.get(suite), want, "{suite:#06x}");
    }
    assert_eq!(rest.check_own_offer(&withdrawn), Err(withdrawn[0]));

    // A wrong id must not pass in silence, also not next to a right one.
    let wrong = all.without(&[private, UNKNOWN, 0x7777]).unwrap_err();
    assert_eq!(wrong, RegistryError::UnknownSuite(UNKNOWN));
    assert_eq!(wrong.to_string(), "suite 0x9999 is not in registry");
    assert_eq!(
        rest.without(&[private]).err(),
        Some(RegistryError::UnknownSuite(private))
    );
}

#[test]
fn pin_policy_validation_reports_each_config_error() {
    let cases = [
        (
            PinPolicy {
                global_min_pq_level: MAX_PQ_LEVEL + 1,
                ..PinPolicy::default()
            },
            ConfigError::GlobalMinAboveMax(MAX_PQ_LEVEL + 1),
        ),
        (
            PinPolicy {
                max_age: 0,
                ..PinPolicy::default()
            },
            ConfigError::ZeroMaxAge,
        ),
        (
            PinPolicy {
                capacity: 0,
                ..PinPolicy::default()
            },
            ConfigError::ZeroCapacity,
        ),
    ];

    for (policy, error) in cases {
        assert_eq!(policy.validate(), Err(error));
        let result: Result<PinStore<&str>, ConfigError> = PinStore::new(policy);
        assert_eq!(result.err(), Some(error));
    }
    assert!(PinStore::<&str>::new(PinPolicy::default()).is_ok());
}

#[test]
fn set_static_pin_rejects_level_above_max() {
    let mut store = new_store(PinPolicy::default());
    assert_eq!(
        store.set_static_pin("peer", MAX_PQ_LEVEL + 1),
        Err(ConfigError::StaticPinAboveMax(MAX_PQ_LEVEL + 1))
    );
    assert_eq!(store.set_static_pin("peer", MAX_PQ_LEVEL), Ok(()));
}

#[test]
fn offer_encode_uses_exact_big_endian_layout() {
    let cases = [
        (
            Offer::new(0, vec![HYBRID3, CLASSICAL]),
            vec![0x00, 0x02, 0x00, 0x02, 0x11, 0xec, 0x00, 0x1d],
        ),
        (
            Offer::new(3, vec![HYBRID3]),
            vec![0x00, 0x02, 0x03, 0x01, 0x11, 0xec],
        ),
        (
            Offer::new(5, vec![HYBRID3, 0x11ed, CLASSICAL]),
            vec![0x00, 0x02, 0x05, 0x03, 0x11, 0xec, 0x11, 0xed, 0x00, 0x1d],
        ),
        (
            Offer::new(0, vec![CLASSICAL]),
            vec![0x00, 0x02, 0x00, 0x01, 0x00, 0x1d],
        ),
    ];

    for (offer, bytes) in cases {
        assert_eq!(offer.encode(), Ok(bytes.clone()));
        assert_eq!(Offer::decode(&bytes), Ok(offer));
    }
}

#[test]
fn offer_encode_decode_roundtrip_at_maximum_suite_count() {
    let suites: Vec<SuiteId> = (0..MAX_SUITES).map(|index| index as SuiteId).collect();
    let offer = Offer::new(0, suites);
    let encoded = offer.encode().expect("64 suites is the valid boundary");

    assert_eq!(encoded.len(), 132);
    assert_eq!(&encoded[..4], &[0x00, 0x02, 0x00, 0x40]);
    for index in 0..MAX_SUITES {
        let offset = 4 + 2 * index;
        assert_eq!(
            u16::from_be_bytes([encoded[offset], encoded[offset + 1]]),
            index as SuiteId
        );
    }
    assert_eq!(Offer::decode(&encoded), Ok(offer));
}

#[test]
fn offer_error_truncated() {
    let truncated_suite_id = [0x00, 0x02, 0x00, 0x01, 0x00];
    assert_eq!(
        Offer::decode(&truncated_suite_id),
        Err(OfferError::Truncated)
    );

    let valid = Offer::new(0, vec![HYBRID3, CLASSICAL]).encode().unwrap();
    for len in 0..valid.len() {
        assert_eq!(Offer::decode(&valid[..len]), Err(OfferError::Truncated));
    }
}

#[test]
fn offer_error_trailing_bytes() {
    let bytes = [0x00, 0x02, 0x00, 0x01, 0x00, 0x1d, 0xff];
    assert_eq!(Offer::decode(&bytes), Err(OfferError::TrailingBytes));
}

#[test]
fn offer_error_unsupported_version() {
    let mut offer = Offer::new(0, vec![CLASSICAL]);
    offer.picr_version = 1;
    assert_eq!(offer.encode(), Err(OfferError::UnsupportedVersion(1)));

    let bytes = [0x00, 0x01, 0x00, 0x01, 0x00, 0x1d];
    assert_eq!(
        Offer::decode(&bytes),
        Err(OfferError::UnsupportedVersion(1))
    );
}

#[test]
fn offer_error_no_suites() {
    let offer = Offer::new(0, vec![]);
    assert_eq!(offer.encode(), Err(OfferError::NoSuites));

    let bytes = [0x00, 0x02, 0x00, 0x00];
    assert_eq!(Offer::decode(&bytes), Err(OfferError::NoSuites));
}

#[test]
fn offer_error_too_many_suites() {
    let offer = Offer::new(0, (0u16..65).collect());
    assert_eq!(offer.encode(), Err(OfferError::TooManySuites(65)));

    let bytes = [0x00, 0x02, 0x00, 0x41];
    assert_eq!(Offer::decode(&bytes), Err(OfferError::TooManySuites(65)));
}

#[test]
fn offer_error_duplicate_suite() {
    let offer = Offer::new(0, vec![HYBRID3, CLASSICAL, HYBRID3]);
    assert_eq!(offer.encode(), Err(OfferError::DuplicateSuite(HYBRID3)));

    let bytes = [0x00, 0x02, 0x00, 0x02, 0x11, 0xec, 0x11, 0xec];
    assert_eq!(
        Offer::decode(&bytes),
        Err(OfferError::DuplicateSuite(HYBRID3))
    );
}

#[test]
fn offer_error_min_pq_level_out_of_range() {
    let offer = Offer::new(MAX_PQ_LEVEL + 1, vec![CLASSICAL]);
    assert_eq!(
        offer.encode(),
        Err(OfferError::MinPqLevelOutOfRange(MAX_PQ_LEVEL + 1))
    );

    let bytes = [0x00, 0x02, 0x06, 0x01, 0x00, 0x1d];
    assert_eq!(
        Offer::decode(&bytes),
        Err(OfferError::MinPqLevelOutOfRange(6))
    );
}

#[test]
fn offer_decode_checks_large_count_before_reading_or_allocating() {
    for count in [65u8, 128, u8::MAX] {
        let bytes = [0x00, 0x02, 0x00, count];
        assert_eq!(
            Offer::decode(&bytes),
            Err(OfferError::TooManySuites(count as usize))
        );
    }
}

#[test]
fn offer_encode_refuses_invalid_offers_instead_of_truncating() {
    let valid_boundary = Offer::new(0, (0u16..64).collect());
    assert!(valid_boundary.encode().is_ok());

    let over_boundary = Offer::new(0, (0u16..65).collect());
    assert_eq!(over_boundary.encode(), Err(OfferError::TooManySuites(65)));
}

#[test]
fn expected_uses_initiator_preference_order() {
    let reg = registry();
    let responder = Offer::new(0, vec![PQ5, HYBRID3]);

    let hybrid_first = Offer::new(0, vec![HYBRID3, PQ5, CLASSICAL]);
    assert_eq!(expected(&hybrid_first, &responder, &reg), Ok(HYBRID3));

    let pq_first = Offer::new(0, vec![PQ5, HYBRID3, CLASSICAL]);
    assert_eq!(expected(&pq_first, &responder, &reg), Ok(PQ5));
}

#[test]
fn expected_enforces_initiator_min_pq_level() {
    let reg = registry();
    let initiator = Offer::new(4, vec![HYBRID3, PQ5]);
    let responder = Offer::new(0, vec![HYBRID3, PQ5]);
    assert_eq!(expected(&initiator, &responder, &reg), Ok(PQ5));
}

#[test]
fn expected_enforces_responder_min_pq_level() {
    let reg = registry();
    let initiator = Offer::new(0, vec![HYBRID3, PQ5, CLASSICAL]);
    let responder = Offer::new(4, vec![PQ5, HYBRID3, CLASSICAL]);
    assert_eq!(expected(&initiator, &responder, &reg), Ok(PQ5));
}

#[test]
fn expected_skips_unknown_suite_ids() {
    let reg = registry();
    let initiator = Offer::new(0, vec![UNKNOWN, HYBRID3]);
    let responder = Offer::new(0, vec![HYBRID3, UNKNOWN]);
    assert_eq!(expected(&initiator, &responder, &reg), Ok(HYBRID3));
}

#[test]
fn expected_allows_classical_when_floor_zero() {
    let reg = registry();
    let initiator = Offer::new(0, vec![CLASSICAL]);
    let responder = Offer::new(0, vec![HYBRID3, CLASSICAL]);
    assert_eq!(expected(&initiator, &responder, &reg), Ok(CLASSICAL));
}

#[test]
fn expected_returns_no_mutual_suite() {
    let reg = registry();

    let disjoint_initiator = Offer::new(0, vec![HYBRID3]);
    let disjoint_responder = Offer::new(0, vec![CLASSICAL]);
    assert_eq!(
        expected(&disjoint_initiator, &disjoint_responder, &reg),
        Err(NegoError::NoMutualSuite)
    );

    let initiator = Offer::new(0, vec![CLASSICAL, HYBRID3]);
    let responder = Offer::new(4, vec![CLASSICAL, HYBRID3]);
    assert_eq!(
        expected(&initiator, &responder, &reg),
        Err(NegoError::NoMutualSuite)
    );
}

#[test]
fn expected_wraps_malformed_offer_errors() {
    let reg = registry();
    let good = Offer::new(0, vec![HYBRID3]);
    let duplicate = Offer::new(0, vec![HYBRID3, HYBRID3]);

    assert_eq!(
        expected(&duplicate, &good, &reg),
        Err(NegoError::InitiatorMalformed(OfferError::DuplicateSuite(
            HYBRID3
        )))
    );
    assert_eq!(
        expected(&good, &duplicate, &reg),
        Err(NegoError::ResponderMalformed(OfferError::DuplicateSuite(
            HYBRID3
        )))
    );
}

#[test]
fn verify_accepts_expected_suite() {
    let reg = registry();
    let initiator = Offer::new(0, vec![PQ5, HYBRID3]);
    let responder = Offer::new(0, vec![PQ5, HYBRID3]);
    assert_eq!(verify(&initiator, &responder, PQ5, &reg), Ok(PQ5));
}

#[test]
fn verify_reports_mismatch() {
    let reg = registry();
    let initiator = Offer::new(0, vec![PQ5, HYBRID3]);
    let responder = Offer::new(0, vec![PQ5, HYBRID3]);
    assert_eq!(
        verify(&initiator, &responder, HYBRID3, &reg),
        Err(NegoError::Mismatch {
            expected: PQ5,
            actual: HYBRID3
        })
    );
}

#[test]
fn verify_propagates_no_mutual_suite() {
    let reg = registry();
    let initiator = Offer::new(0, vec![HYBRID3]);
    let responder = Offer::new(0, vec![CLASSICAL]);
    assert_eq!(
        verify(&initiator, &responder, CLASSICAL, &reg),
        Err(NegoError::NoMutualSuite)
    );
}

#[test]
fn verify_as_places_local_and_remote_offers_in_role_order() {
    let reg = registry();
    let initiator = Offer::new(0, vec![HYBRID5, HYBRID3]);
    let responder = Offer::new(0, vec![HYBRID3, HYBRID5]);

    assert_eq!(
        verify_as(Role::Initiator, &initiator, &responder, HYBRID5, &reg),
        Ok(HYBRID5)
    );
    assert_eq!(
        verify_as(Role::Responder, &responder, &initiator, HYBRID5, &reg),
        Ok(HYBRID5)
    );
}

#[test]
fn authenticated_peer_result_follows_transport_check_and_caller_keeps_key() {
    let key = String::from("peer");
    assert!(AuthenticatedPeer::authenticate_with(&key, |_| false).is_none());
    assert_eq!(key, "peer");
    let authenticated = AuthenticatedPeer::authenticate_with(&key, |candidate| candidate == &key)
        .expect("matching transport check authenticates");
    assert_eq!(authenticated.key(), &key);
}

#[test]
fn verified_binding_carries_verified_suite_and_picr_version() {
    let reg = registry();
    let initiator = Offer::new(0, vec![HYBRID5, HYBRID3]);
    let responder = Offer::new(0, vec![HYBRID3, HYBRID5]);

    let binding = verify_binding_as(Role::Initiator, &initiator, &responder, HYBRID5, &reg)
        .expect("matching suite must verify");
    assert_eq!(binding.suite(), HYBRID5);
    assert_eq!(binding.picr_version(), PICR_VERSION);
    let session = Session::bound(7, binding);
    assert_eq!(session.suite(), Some(HYBRID5));
    assert!(session.binding_verified());
}

#[test]
fn pin_unauthenticated_session_touches_no_state_but_global_floor_refuses() {
    let reg = registry();
    let policy = PinPolicy {
        global_min_pq_level: 1,
        ..PinPolicy::default()
    };
    let mut store = new_store(policy);

    let unauthenticated_strong = session(&reg, 0, Some(HYBRID3), false);
    let outcome = store.observe_unauthenticated(&"peer", &unauthenticated_strong, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(kinds(&outcome), vec![EventKind::Unauthenticated]);
    assert!(store.is_empty());

    let authenticated_strong = session(&reg, 1, Some(HYBRID3), false);
    store.observe(&auth_peer("peer"), &authenticated_strong, &reg);
    let before = snapshot(&store);

    let unauthenticated_weak = session(&reg, 2, Some(CLASSICAL), false);
    let outcome = store.observe_unauthenticated(&"peer", &unauthenticated_weak, &reg);
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        kinds(&outcome),
        vec![
            EventKind::Finding {
                finding: Finding::BelowGlobalFloor {
                    floor: 1,
                    actual: 0
                },
                action: Action::Refuse,
            },
            EventKind::Unauthenticated,
        ]
    );
    assert_eq!(snapshot(&store), before);
}

#[test]
fn pin_static_pin_is_not_applied_to_unauthenticated_sessions() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    store.set_static_pin("peer", 5).unwrap();

    let unauthenticated = session(&reg, 0, Some(CLASSICAL), false);
    let outcome = store.observe_unauthenticated(&"peer", &unauthenticated, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(kinds(&outcome), vec![EventKind::Unauthenticated]);

    let authenticated = session(&reg, 1, Some(CLASSICAL), false);
    let outcome = store.observe(&auth_peer("peer"), &authenticated, &reg);
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&outcome),
        vec![(
            Finding::BelowStaticPin {
                pinned: 5,
                actual: 0,
            },
            Action::Refuse,
        )]
    );
    assert!(store.is_empty());
}

#[test]
fn pin_level_zero_without_binding_is_not_evidence() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 10,
        ..PinPolicy::default()
    });

    let classical = session(&reg, 0, Some(CLASSICAL), false);
    let outcome = store.observe(&auth_peer("peer"), &classical, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert!(outcome.events.is_empty());
    assert!(store.is_empty());

    let first_pq = session(&reg, 1, Some(HYBRID1), false);
    store.observe(&auth_peer("peer"), &first_pq, &reg);
    assert_eq!(store.pin(&"peer", 1).unwrap().last_refreshed, 1);

    let classical_later = session(&reg, 5, Some(CLASSICAL), false);
    store.observe(&auth_peer("peer"), &classical_later, &reg);
    assert_eq!(store.pin(&"peer", 9).unwrap().last_refreshed, 1);

    let at_expiry = session(&reg, 11, Some(HYBRID1), false);
    let outcome = store.observe(&auth_peer("peer"), &at_expiry, &reg);
    assert!(kinds(&outcome).iter().any(|kind| matches!(
        kind,
        EventKind::Expired {
            level: 1,
            binding: false
        }
    )));
}

#[test]
fn pin_pq_session_without_binding_refreshes_watermark() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 100,
        ..PinPolicy::default()
    });

    let first = session(&reg, 0, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &first, &reg);
    assert_eq!(kinds(&outcome), vec![EventKind::Raised { from: 0, to: 3 }]);

    let refresh = session(&reg, 50, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &refresh, &reg);
    assert!(outcome.events.is_empty());
    assert_eq!(store.pin(&"peer", 50).unwrap().last_refreshed, 50);

    let later = session(&reg, 101, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &later, &reg);
    assert!(
        !kinds(&outcome)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
    assert_eq!(store.pin(&"peer", 101).unwrap().last_refreshed, 101);
}

#[test]
fn pin_binding_is_evidence_independently_of_pq_level() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    let classical_bound = session(&reg, 0, Some(CLASSICAL), true);
    let outcome = store.observe(&auth_peer("classical-peer"), &classical_bound, &reg);
    assert_eq!(kinds(&outcome), vec![EventKind::BindingPinned]);
    assert_eq!(
        store.pin(&"classical-peer", 0),
        Some(Pin {
            level: 0,
            binding: true,
            last_refreshed: 0,
            last_suite: Some(CLASSICAL),
        })
    );

    let pq_unbound = session(&reg, 1, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("pq-peer"), &pq_unbound, &reg);
    assert_eq!(kinds(&outcome), vec![EventKind::Raised { from: 0, to: 3 }]);
    assert!(!store.pin(&"pq-peer", 1).unwrap().binding);

    let pq_bound = session(&reg, 2, Some(HYBRID3), true);
    let outcome = store.observe(&auth_peer("pq-peer"), &pq_bound, &reg);
    assert_eq!(kinds(&outcome), vec![EventKind::BindingPinned]);
    assert!(store.pin(&"pq-peer", 2).unwrap().binding);
}

#[test]
fn pin_bound_classical_refreshes_level_zero_binding_pin() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 10,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(CLASSICAL), true),
        &reg,
    );
    let unbound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(
        finding_actions(&unbound),
        vec![(Finding::BindingLost, Action::Log)]
    );
    assert_eq!(store.pin(&"peer", 1).unwrap().last_refreshed, 0);

    let bound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 5, Some(CLASSICAL), true),
        &reg,
    );
    assert!(bound.events.is_empty());
    assert_eq!(store.pin(&"peer", 5).unwrap().last_refreshed, 5);

    let live = store.observe(
        &auth_peer("peer"),
        &session(&reg, 14, Some(CLASSICAL), true),
        &reg,
    );
    assert!(
        !kinds(&live)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
}

#[test]
fn pin_bound_session_below_watermark_is_weakened_and_does_not_refresh() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 10,
        on_weakened: Action::Log,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    // A verified binding covers only what its offers list, not the earlier
    // choice that led to them, so it is compared against the level too.
    let low_bound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 5, Some(CLASSICAL), true),
        &reg,
    );
    assert_eq!(
        kinds(&low_bound),
        vec![
            EventKind::Finding {
                finding: Finding::SuiteWeakened {
                    pinned: 3,
                    actual: 0,
                },
                action: Action::Log,
            },
            EventKind::BindingPinned,
        ]
    );
    assert_eq!(store.pin(&"peer", 5).unwrap().last_refreshed, 0);

    let at_expiry = store.observe(
        &auth_peer("peer"),
        &session(&reg, 10, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(
        kinds(&at_expiry),
        vec![
            EventKind::Expired {
                level: 3,
                binding: true,
            },
            EventKind::Finding {
                finding: Finding::PostExpiryBindingLost,
                action: Action::Log,
            },
            EventKind::Raised { from: 0, to: 3 },
        ]
    );
}

#[test]
fn pin_binding_lost_is_logged_but_still_refreshes_when_logged() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 100,
        ..PinPolicy::default()
    });

    let bound = session(&reg, 0, Some(HYBRID3), true);
    store.observe(&auth_peer("peer"), &bound, &reg);

    let unbound = session(&reg, 50, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &unbound, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(
        kinds(&outcome),
        vec![EventKind::Finding {
            finding: Finding::BindingLost,
            action: Action::Log,
        }]
    );
    assert_eq!(store.pin(&"peer", 50).unwrap().last_refreshed, 50);
}

#[test]
fn pin_binding_lost_refuse_prevents_refresh() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_binding_lost: Action::Refuse,
        max_age: 100,
        ..PinPolicy::default()
    });

    let bound = session(&reg, 0, Some(HYBRID3), true);
    store.observe(&auth_peer("peer"), &bound, &reg);
    let before = snapshot(&store);

    let unbound = session(&reg, 50, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &unbound, &reg);
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        kinds(&outcome),
        vec![EventKind::Finding {
            finding: Finding::BindingLost,
            action: Action::Refuse,
        }]
    );
    assert_eq!(snapshot(&store), before);
    assert_eq!(store.pin(&"peer", 50).unwrap().last_refreshed, 0);
}

#[test]
fn pin_refused_session_changes_nothing() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Refuse,
        ..PinPolicy::default()
    });

    let first = session(&reg, 0, Some(HYBRID3), false);
    store.observe(&auth_peer("peer"), &first, &reg);
    let before = snapshot(&store);

    let weakened = session(&reg, 1, Some(HYBRID1), false);
    let outcome = store.observe(&auth_peer("peer"), &weakened, &reg);
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        kinds(&outcome),
        vec![EventKind::Finding {
            finding: Finding::SuiteWeakened {
                pinned: 3,
                actual: 1,
            },
            action: Action::Refuse,
        }]
    );
    assert_eq!(snapshot(&store), before);
}

#[test]
fn pin_refused_session_does_not_delete_stale_record() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        global_min_pq_level: 1,
        max_age: 10,
        ..PinPolicy::default()
    });

    let first = session(&reg, 0, Some(HYBRID3), false);
    store.observe(&auth_peer("peer"), &first, &reg);
    let before = snapshot(&store);

    let refused = session(&reg, 10, Some(CLASSICAL), false);
    let outcome = store.observe(&auth_peer("peer"), &refused, &reg);
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(snapshot(&store), before);
}

#[test]
fn pin_lazy_expiry_deletes_record_and_reports_post_expiry() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 10,
        ..PinPolicy::default()
    });

    let first = session(&reg, 0, Some(HYBRID3), false);
    store.observe(&auth_peer("peer"), &first, &reg);

    let expired_contact = session(&reg, 10, Some(CLASSICAL), false);
    let outcome = store.observe(&auth_peer("peer"), &expired_contact, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(
        kinds(&outcome),
        vec![
            EventKind::Expired {
                level: 3,
                binding: false,
            },
            EventKind::Finding {
                finding: Finding::PostExpiryBelowPrior {
                    prior: 3,
                    actual: 0
                },
                action: Action::Log,
            },
        ]
    );
    assert!(store.is_empty());
    assert!(store.pin(&"peer", 10).is_none());
}

#[test]
fn pin_post_expiry_below_prior_is_always_logged_not_refused() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Refuse,
        max_age: 10,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 10, Some(HYBRID1), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(
        kinds(&outcome),
        vec![
            EventKind::Expired {
                level: 3,
                binding: false,
            },
            EventKind::Finding {
                finding: Finding::PostExpiryBelowPrior {
                    prior: 3,
                    actual: 1,
                },
                action: Action::Log,
            },
            EventKind::Raised { from: 0, to: 1 },
        ]
    );
    assert_eq!(store.pin(&"peer", 10).unwrap().level, 1);
}

#[test]
fn pin_capacity_purges_stale_records_before_accepting_new_peer() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        capacity: 2,
        max_age: 10,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("old"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    store.observe(
        &auth_peer("live"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    store.observe(
        &auth_peer("live"),
        &session(&reg, 9, Some(HYBRID3), false),
        &reg,
    );

    let outcome = store.observe(
        &auth_peer("new"),
        &session(&reg, 10, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(outcome.events.len(), 2);
    assert_eq!(outcome.events[0].peer, "old");
    assert_eq!(outcome.events[0].time, 10);
    assert_eq!(outcome.events[0].suite, None);
    assert!(!outcome.events[0].binding_verified);
    assert_eq!(
        outcome.events[0].kind,
        EventKind::Expired {
            level: 3,
            binding: false,
        }
    );
    assert_eq!(outcome.events[1].peer, "new");
    assert_eq!(outcome.events[1].kind, EventKind::Raised { from: 0, to: 3 });

    assert_eq!(store.len(), 2);
    assert!(store.pin(&"old", 10).is_none());
    assert!(store.pin(&"live", 10).is_some());
    assert!(store.pin(&"new", 10).is_some());
}

#[test]
fn pin_capacity_never_evicts_live_pin_and_emits_store_full() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        capacity: 1,
        max_age: 100,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("first"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let before = snapshot(&store);

    let newcomer = session(&reg, 1, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("new"), &newcomer, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(outcome.events[0].peer, "new");
    assert_eq!(outcome.events[0].time, 1);
    assert_eq!(outcome.events[0].suite, Some(HYBRID3));
    assert_eq!(outcome.events[0].kind, EventKind::StoreFull);

    assert_eq!(store.len(), 1);
    assert!(store.pin(&"first", 1).is_some());
    assert!(store.iter().all(|(peer, _)| *peer != "new"));
    assert_eq!(snapshot(&store), before);
}

#[test]
fn pin_reset_deletes_record_but_leaves_static_pin() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    store.set_static_pin("peer", 2).unwrap();

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), true),
        &reg,
    );
    let reset = store.reset(&"peer", 5);
    assert_eq!(
        reset,
        Some(AuditEvent {
            peer: "peer",
            time: 5,
            suite: None,
            binding_verified: false,
            kind: EventKind::Reset {
                level: 3,
                binding: true,
            },
        })
    );
    assert!(store.pin(&"peer", 5).is_none());
    assert!(store.is_empty());
    assert_eq!(store.required_pq_level(&"peer", 5), 2);

    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 6, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&outcome),
        vec![(
            Finding::BelowStaticPin {
                pinned: 2,
                actual: 0
            },
            Action::Refuse
        )]
    );
    assert!(store.is_empty());
}

#[test]
fn pin_static_pin_violation_always_refuses() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    store.set_static_pin("peer", 2).unwrap();

    for time in [0, 1_000_000] {
        let outcome = store.observe(
            &auth_peer("peer"),
            &session(&reg, time, Some(HYBRID1), false),
            &reg,
        );
        assert_eq!(outcome.verdict, Verdict::Refuse);
        assert_eq!(
            kinds(&outcome),
            vec![EventKind::Finding {
                finding: Finding::BelowStaticPin {
                    pinned: 2,
                    actual: 1,
                },
                action: Action::Refuse,
            }]
        );
    }
    assert!(store.is_empty());
}

#[test]
fn pin_required_pq_level_and_binding_expected_use_live_state() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        global_min_pq_level: 1,
        max_age: 10,
        ..PinPolicy::default()
    });
    store.set_static_pin("peer", 2).unwrap();

    assert_eq!(store.required_pq_level(&"stranger", 0), 1);
    assert!(!store.binding_expected(&"stranger", 0));

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), true),
        &reg,
    );
    assert_eq!(store.required_pq_level(&"peer", 1), 3);
    assert!(store.binding_expected(&"peer", 1));

    assert_eq!(store.required_pq_level(&"peer", 10), 2);
    assert!(!store.binding_expected(&"peer", 10));
}

#[test]
fn pin_restore_validates_levels_and_capacity() {
    let valid = Pin {
        level: 3,
        binding: true,
        last_refreshed: 0,
        last_suite: Some(HYBRID3),
    };

    let mut validation_store = new_store(PinPolicy::default());
    let high_level = Pin {
        level: MAX_PQ_LEVEL + 1,
        ..valid
    };
    assert!(!validation_store.restore("bad-level", high_level));
    assert!(validation_store.is_empty());

    assert!(validation_store.restore("good", valid));
    assert_eq!(validation_store.pin(&"good", 0), Some(valid));

    let mut capped = new_store(PinPolicy {
        capacity: 1,
        ..PinPolicy::default()
    });
    assert!(capped.restore("first", valid));
    assert!(!capped.restore("second", valid));

    let replacement = Pin { level: 2, ..valid };
    assert!(capped.restore("first", replacement));
    assert_eq!(capped.len(), 1);
    assert_eq!(capped.pin(&"first", 0), Some(replacement));
}

#[test]
fn pin_restore_rejects_inconsistent_records() {
    let mut store = new_store(PinPolicy::default());
    let valid_binding_only = Pin {
        level: 0,
        binding: true,
        last_refreshed: 0,
        last_suite: Some(CLASSICAL),
    };
    let valid_pq_only = Pin {
        level: 3,
        binding: false,
        last_refreshed: 0,
        last_suite: Some(HYBRID3),
    };

    assert!(!store.restore(
        "no-evidence",
        Pin {
            level: 0,
            binding: false,
            last_refreshed: 0,
            last_suite: None,
        },
    ));
    assert!(!store.restore(
        "high-level",
        Pin {
            level: MAX_PQ_LEVEL + 1,
            binding: true,
            last_refreshed: 0,
            last_suite: None,
        },
    ));
    assert!(store.is_empty());

    assert!(store.restore("binding-only", valid_binding_only));
    assert!(store.restore("pq-only", valid_pq_only));
    assert_eq!(store.len(), 2);
}

#[test]
fn pin_last_refreshed_never_moves_backwards() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        max_age: 60,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    store.observe(
        &auth_peer("peer"),
        &session(&reg, 90, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(store.pin(&"peer", 90).unwrap().last_refreshed, 90);

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 50, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(store.pin(&"peer", 90).unwrap().last_refreshed, 90);

    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 149, Some(HYBRID3), false),
        &reg,
    );
    assert!(
        !kinds(&outcome)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
    assert_eq!(store.pin(&"peer", 149).unwrap().last_refreshed, 149);
}

#[test]
fn pin_unknown_suite_is_level_zero() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    for (peer, suite) in [("unbound-unknown", Some(UNKNOWN)), ("unbound-none", None)] {
        let outcome = store.observe(&auth_peer(peer), &session(&reg, 0, suite, false), &reg);
        assert_eq!(outcome.verdict, Verdict::Accept);
        assert_eq!(
            kinds(&outcome),
            vec![EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log,
            }]
        );
        assert!(store.pin(&peer, 0).is_none());
    }

    // The old API's bound-unknown and bound-none inputs cannot be built:
    // verification refuses the unknown suite, and no token exists for a
    // missing suite. The old logic already decided findings and pin state as if they were unbound.
    let unknown_offer = Offer::new(0, vec![UNKNOWN]);
    assert_eq!(
        verify_binding(&unknown_offer, &unknown_offer, UNKNOWN, &reg),
        Err(NegoError::NoMutualSuite)
    );

    let mut refusing = new_store(PinPolicy {
        on_unknown_suite: Action::Refuse,
        ..PinPolicy::default()
    });
    let outcome = refusing.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(UNKNOWN), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&outcome),
        vec![(Finding::SuiteUnknown, Action::Refuse)]
    );
    assert!(refusing.is_empty());
}

#[test]
fn pin_suite_weakened_reports_exact_levels() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Log,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID5), false),
        &reg,
    );
    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(HYBRID1), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(
        kinds(&outcome),
        vec![EventKind::Finding {
            finding: Finding::SuiteWeakened {
                pinned: 5,
                actual: 1,
            },
            action: Action::Log,
        }]
    );
    let pin = store.pin(&"peer", 1).unwrap();
    assert_eq!(pin.level, 5);
    assert_eq!(pin.last_refreshed, 0);
}

#[test]
fn mlkem1024x448_raises_pin() {
    // 0x11ef (MLKEM1024X448, level 5) is in the standard table, so a pin
    // at level 3 set by X25519MLKEM768 is raised, not refused.
    let reg = SuiteRegistry::standard();
    let mut store = new_store(PinPolicy::default());

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(0x11ec), false),
        &reg,
    );
    assert_eq!(store.pin(&"peer", 0).unwrap().level, 3);

    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(0x11ef), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(
        kinds(&outcome),
        vec![
            EventKind::Raised { from: 3, to: 5 },
            EventKind::SuiteChanged { from: 0x11ec },
        ]
    );
    assert_eq!(store.pin(&"peer", 1).unwrap().level, 5);
}

#[test]
fn mlkem512_after_level3_pin_is_still_refused() {
    // 0x11e9 (SecP256r1MLKEM512, level 1) is below a level 3 pin set by
    // 0x11ec, so the default block stays in force.
    let reg = SuiteRegistry::standard();
    let mut store = new_store(PinPolicy::default());

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(0x11ec), false),
        &reg,
    );
    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(0x11e9), false),
        &reg,
    );
    assert_eq!(outcome.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&outcome),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 1,
            },
            Action::Refuse,
        )]
    );
    assert_eq!(store.pin(&"peer", 1).unwrap().level, 3);
}

#[test]
fn pin_audit_events_carry_session_context() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    let bound = session(&reg, 42, Some(HYBRID3), true);

    let outcome = store.observe(&auth_peer("peer"), &bound, &reg);
    assert_eq!(outcome.events.len(), 2);
    for event in &outcome.events {
        assert_eq!(event.peer, "peer");
        assert_eq!(event.time, 42);
        assert_eq!(event.suite, Some(HYBRID3));
        assert!(event.binding_verified);
    }

    let reset = store.reset(&"peer", 43).unwrap();
    assert_eq!(reset.peer, "peer");
    assert_eq!(reset.time, 43);
    assert_eq!(reset.suite, None);
    assert!(!reset.binding_verified);
}

#[test]
fn registry_check_own_offer_names_first_unknown_suite() {
    let reg = registry();
    assert_eq!(reg.check_own_offer(&[HYBRID3, CLASSICAL]), Ok(()));
    assert_eq!(
        reg.check_own_offer(&[HYBRID3, UNKNOWN, 0x7777]),
        Err(UNKNOWN)
    );
}

#[test]
fn standard_registry_forbids_repeats_and_hybrid_does_not_break_ties() {
    assert_eq!(
        SuiteRegistry::standard_with(vec![(group::X25519, SuiteInfo::classical())]).err(),
        Some(RegistryError::DuplicateSuite(group::X25519))
    );
    let reg = SuiteRegistry::standard();
    let pure = group::MLKEM768;
    let hybrid = group::X25519_MLKEM768;
    for (a, b) in [(pure, hybrid), (hybrid, pure)] {
        let i = Offer::new(3, vec![a, b]);
        let r = Offer::new(3, vec![b, a]);
        assert_eq!(expected(&i, &r, &reg), Ok(a));
    }
}
