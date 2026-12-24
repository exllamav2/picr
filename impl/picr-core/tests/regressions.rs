//! Regression tests for security review findings, restated against the
//! v0.2 API.

use picr_core::*;

const CLASSICAL: SuiteId = 0x001d;
const HYBRID1: SuiteId = 0x0201;
const HYBRID2: SuiteId = 0x0202;
const HYBRID3: SuiteId = 0x11ec;
const HYBRID5: SuiteId = 0x0205;

type TestStore = PinStore<&'static str>;

fn registry() -> SuiteRegistry {
    SuiteRegistry::new(vec![
        (CLASSICAL, SuiteInfo::classical()),
        (HYBRID1, SuiteInfo::hybrid(1)),
        (HYBRID2, SuiteInfo::hybrid(2)),
        (HYBRID3, SuiteInfo::hybrid(3)),
        (HYBRID5, SuiteInfo::hybrid(5)),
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

// Named policies make the two supported postures explicit while keeping
// PinPolicy::default() as the reference enforce posture.
#[test]
fn named_policies_enforce_matches_default() {
    assert_eq!(PinPolicy::enforce(), PinPolicy::default());
    assert_eq!(PinPolicy::enforce().on_weakened, Action::Refuse);
    assert_eq!(PinPolicy::enforce().on_binding_lost, Action::Log);
    assert_eq!(PinPolicy::enforce().on_unknown_suite, Action::Log);
}

#[test]
fn named_policies_report_only_differs_only_in_weakened_action() {
    let expected = PinPolicy {
        on_weakened: Action::Log,
        ..PinPolicy::default()
    };
    assert_eq!(PinPolicy::report_only(), expected);
    assert_ne!(PinPolicy::report_only(), PinPolicy::enforce());
}

#[test]
fn named_policies_enforce_refuses_and_report_only_logs_weakening() {
    let reg = registry();
    let mut enforcing = new_store(PinPolicy::enforce());
    let mut reporting = new_store(PinPolicy::report_only());

    for store in [&mut enforcing, &mut reporting] {
        let raised = store.observe(
            &auth_peer("peer"),
            &session(&reg, 0, Some(HYBRID3), false),
            &reg,
        );
        assert_eq!(raised.verdict, Verdict::Accept);
    }

    let weakened = session(&reg, 1, Some(CLASSICAL), false);
    let refused = enforcing.observe(&auth_peer("peer"), &weakened, &reg);
    assert_eq!(refused.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&refused),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Refuse
        )]
    );

    let accepted = reporting.observe(&auth_peer("peer"), &weakened, &reg);
    assert_eq!(accepted.verdict, Verdict::Accept);
    assert_eq!(
        finding_actions(&accepted),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Log
        )]
    );
}

// Weakness: unbound hybrid sessions were ignored as evidence, so starvation expired the floor.
#[test]
fn unbound_hybrid_starvation_is_gone() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Log,
        max_age: 10,
        ..PinPolicy::default()
    });

    for time in [0, 5] {
        let outcome = store.observe(
            &auth_peer("peer"),
            &session(&reg, time, Some(HYBRID3), false),
            &reg,
        );
        assert_eq!(outcome.verdict, Verdict::Accept);
    }
    let continued = store.observe(
        &auth_peer("peer"),
        &session(&reg, 11, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(continued.verdict, Verdict::Accept);
    assert!(
        !kinds(&continued)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
    assert_eq!(store.pin(&"peer", 11).unwrap().last_refreshed, 11);

    let stripped = store.observe(
        &auth_peer("peer"),
        &session(&reg, 12, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(
        finding_actions(&stripped),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Log
        )]
    );
}

// Weakness: unauthenticated input moved the epoch waterline and blocked later honest evidence.
#[test]
fn unauthenticated_epoch_poisoning_is_gone() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    let poison = session(&reg, 0, Some(CLASSICAL), false);
    let outcome = store.observe_unauthenticated(&"peer", &poison, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(kinds(&outcome), vec![EventKind::Unauthenticated]);
    assert!(store.is_empty());

    let honest = session(&reg, 1, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &honest, &reg);
    assert_eq!(outcome.verdict, Verdict::Accept);
    assert_eq!(kinds(&outcome), vec![EventKind::Raised { from: 0, to: 3 }]);
    assert_eq!(store.pin(&"peer", 1).unwrap().level, 3);
}

// Weakness: broad hybrid classes hid a drop from level 5 to level 1.
#[test]
fn within_class_downgrade_is_visible_as_pq_level_drop() {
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
    assert_eq!(
        finding_actions(&outcome),
        vec![(
            Finding::SuiteWeakened {
                pinned: 5,
                actual: 1
            },
            Action::Log
        )]
    );
    assert_eq!(store.pin(&"peer", 1).unwrap().level, 5);
}

#[test]
fn default_pinned_weakening_refuses_and_log_is_explicit_opt_out() {
    let reg = registry();

    let mut strict = new_store(PinPolicy::default());
    strict.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let before = strict.pin(&"peer", 0).unwrap();
    let refused = strict.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(refused.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&refused),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Refuse
        )]
    );
    assert_eq!(strict.pin(&"peer", 1), Some(before));

    let mut logging = new_store(PinPolicy {
        on_weakened: Action::Log,
        ..PinPolicy::default()
    });
    logging.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let accepted = logging.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(accepted.verdict, Verdict::Accept);
    assert_eq!(
        finding_actions(&accepted),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Log
        )]
    );
    assert_eq!(logging.pin(&"peer", 1).unwrap().level, 3);
}

// Weakness: bounded nonce cache eviction made an old weak offer look new.
#[test]
fn nonce_eviction_replay_is_gone_by_construction() {
    let offer = Offer {
        picr_version: PICR_VERSION,
        min_pq_level: 0,
        suites: vec![HYBRID3],
    };
    assert_eq!(offer.encode().unwrap().len(), 6);

    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    let repeated = session(&reg, 7, Some(HYBRID3), false);

    let first = store.observe(&auth_peer("peer"), &repeated, &reg);
    let second = store.observe(&auth_peer("peer"), &repeated, &reg);
    assert_eq!(first.verdict, Verdict::Accept);
    assert_eq!(second.verdict, Verdict::Accept);
    assert!(second.events.is_empty());
    assert_eq!(store.pin(&"peer", 7).unwrap().level, 3);
}

// Weakness: reset left epoch and nonce state behind and rejected honest handshakes after reimage.
#[test]
fn reset_leftover_state_is_gone() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    let original = session(&reg, 0, Some(HYBRID3), false);

    store.observe(&auth_peer("peer"), &original, &reg);
    let reset = store.reset(&"peer", 1).unwrap();
    assert_eq!(
        reset.kind,
        EventKind::Reset {
            level: 3,
            binding: false,
        }
    );
    assert!(store.is_empty());

    let resumed = session(&reg, 2, Some(HYBRID3), false);
    let outcome = store.observe(&auth_peer("peer"), &resumed, &reg);
    let mut fresh = new_store(PinPolicy::default());
    let fresh_outcome = fresh.observe(&auth_peer("peer"), &resumed, &reg);
    assert_eq!(outcome, fresh_outcome);
    assert_eq!(store.pin(&"peer", 2), fresh.pin(&"peer", 2));
}

// Weakness: an out of order completion time moved the refresh watermark backwards.
#[test]
fn refresh_watermark_never_moves_backwards() {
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
    store.observe(
        &auth_peer("peer"),
        &session(&reg, 50, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(store.pin(&"peer", 90).unwrap().last_refreshed, 90);

    let later = store.observe(
        &auth_peer("peer"),
        &session(&reg, 149, Some(HYBRID3), false),
        &reg,
    );
    assert!(
        !kinds(&later)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
}

// Weakness: local policy controlled suite ranking, so honest copies could compute different answers.
#[test]
fn independent_registries_with_shared_attributes_agree() {
    let left = SuiteRegistry::new(vec![
        (HYBRID3, SuiteInfo::hybrid(3)),
        (HYBRID1, SuiteInfo::hybrid(1)),
        (0x9000, SuiteInfo::pq_only(5)),
    ]);
    let right = SuiteRegistry::new(vec![
        (0x9001, SuiteInfo::classical()),
        (HYBRID1, SuiteInfo::hybrid(1)),
        (HYBRID3, SuiteInfo::hybrid(3)),
    ]);
    let initiator = Offer::new(0, vec![HYBRID3, HYBRID1]);
    let responder = Offer::new(0, vec![HYBRID1, HYBRID3]);

    assert_eq!(expected(&initiator, &responder, &left), Ok(HYBRID3));
    assert_eq!(expected(&initiator, &responder, &right), Ok(HYBRID3));
}

// Weakness: the selected peer policy decided suite class, so evidence depended on policy choice.
#[test]
fn suite_class_policy_confusion_is_gone() {
    let reg = registry();
    assert_eq!(reg.get(HYBRID3), Some(SuiteInfo::hybrid(3)));

    let initiator = Offer::new(0, vec![HYBRID3]);
    let responder = Offer::new(0, vec![HYBRID3]);
    assert_eq!(verify(&initiator, &responder, HYBRID3, &reg), Ok(HYBRID3));

    let mut store = new_store(PinPolicy::default());
    let outcome = store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(kinds(&outcome), vec![EventKind::Raised { from: 0, to: 3 }]);
}

// Weakness: oversized lengths were truncated when encoding instead of rejected.
#[test]
fn oversized_offer_length_truncation_is_gone() {
    let suites: Vec<SuiteId> = (0u16..65).collect();
    let offer = Offer::new(0, suites);
    assert_eq!(offer.encode(), Err(OfferError::TooManySuites(65)));

    let boundary = Offer::new(0, (0u16..64).collect());
    assert!(boundary.encode().is_ok());
}

// Weakness: length truncation and ambiguous concatenation made distinct offers share bytes.
#[test]
fn offer_encoding_collisions_are_gone() {
    let first = Offer::new(0, vec![HYBRID1, HYBRID3]);
    let second = Offer::new(0, vec![HYBRID3, HYBRID1]);
    let third = Offer::new(1, vec![HYBRID1, HYBRID3]);

    let first_bytes = first.encode().unwrap();
    let second_bytes = second.encode().unwrap();
    let third_bytes = third.encode().unwrap();
    assert_ne!(first_bytes, second_bytes);
    assert_ne!(first_bytes, third_bytes);
    assert_eq!(Offer::decode(&first_bytes), Ok(first));
    assert_eq!(Offer::decode(&second_bytes), Ok(second));
    assert_eq!(Offer::decode(&third_bytes), Ok(third));
}

// Weakness: post expiry downgrades were missed when the weaker suite stayed in one broad class.
#[test]
fn post_expiry_any_lower_level_is_reported() {
    let reg = registry();

    for (suite, actual) in [(CLASSICAL, 0u8), (HYBRID1, 1), (HYBRID2, 2)] {
        let mut store = new_store(PinPolicy {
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
            &session(&reg, 10, Some(suite), false),
            &reg,
        );
        assert!(finding_actions(&outcome).contains(&(
            Finding::PostExpiryBelowPrior { prior: 3, actual },
            Action::Log,
        )));
    }

    let mut equal_level_store = new_store(PinPolicy {
        max_age: 10,
        ..PinPolicy::default()
    });
    equal_level_store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let equal = equal_level_store.observe(
        &auth_peer("peer"),
        &session(&reg, 10, Some(HYBRID3), false),
        &reg,
    );
    assert!(!equal.events.iter().any(|event| matches!(
        event.kind,
        EventKind::Finding {
            finding: Finding::PostExpiryBelowPrior { .. },
            ..
        }
    )));
}

// Weakness: later valid contact no longer refreshed a pin after a degradation finding.
#[test]
fn weakened_finding_does_not_block_later_refresh() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Log,
        max_age: 60,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    let weakened = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(HYBRID1), false),
        &reg,
    );
    assert_eq!(
        finding_actions(&weakened),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 1
            },
            Action::Log
        )]
    );

    let refreshed = store.observe(
        &auth_peer("peer"),
        &session(&reg, 2, Some(HYBRID3), false),
        &reg,
    );
    assert!(refreshed.events.is_empty());
    assert_eq!(store.pin(&"peer", 2).unwrap().last_refreshed, 2);

    let later = store.observe(
        &auth_peer("peer"),
        &session(&reg, 61, Some(HYBRID3), false),
        &reg,
    );
    assert!(
        !kinds(&later)
            .iter()
            .any(|kind| matches!(kind, EventKind::Expired { .. }))
    );
}

// Weakness: confirmation-only storage let forced classical sessions erase strong evidence silently.
#[test]
fn strong_evidence_survives_forced_classical_session() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Log,
        ..PinPolicy::default()
    });

    let strong = store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID5), true),
        &reg,
    );
    assert_eq!(
        kinds(&strong),
        vec![
            EventKind::Raised { from: 0, to: 5 },
            EventKind::BindingPinned
        ]
    );

    let stripped = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(stripped.verdict, Verdict::Accept);
    assert_eq!(
        finding_actions(&stripped),
        vec![
            (
                Finding::SuiteWeakened {
                    pinned: 5,
                    actual: 0,
                },
                Action::Log,
            ),
            (Finding::BindingLost, Action::Log),
        ]
    );
    let pin = store.pin(&"peer", 1).unwrap();
    assert_eq!(pin.level, 5);
    assert!(pin.binding);
}

// Weakness: an unbound final confirmation laundered away earlier binding evidence.
#[test]
fn binding_evidence_survives_next_unbound_session() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    let bound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID5), true),
        &reg,
    );
    assert_eq!(
        kinds(&bound),
        vec![
            EventKind::Raised { from: 0, to: 5 },
            EventKind::BindingPinned
        ]
    );

    let unbound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(HYBRID5), false),
        &reg,
    );
    assert_eq!(
        finding_actions(&unbound),
        vec![(Finding::BindingLost, Action::Log)]
    );
    let pin = store.pin(&"peer", 1).unwrap();
    assert_eq!(pin.level, 5);
    assert!(pin.binding);
}

// Weakness: the minimum across confirmations capped the watermark below an observed level.
#[test]
fn watermark_is_max_not_min_of_observed_levels() {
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
    let lower = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(
        finding_actions(&lower),
        vec![(
            Finding::SuiteWeakened {
                pinned: 5,
                actual: 3,
            },
            Action::Log,
        )]
    );
    assert_eq!(store.pin(&"peer", 1).unwrap().level, 5);
}

// Weakness: timing control over confirmations suppressed upgrades indefinitely.
#[test]
fn upgrade_raises_immediately_after_lower_pin() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    let lower = store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(kinds(&lower), vec![EventKind::Raised { from: 0, to: 3 }]);
    let higher = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(HYBRID5), false),
        &reg,
    );
    assert_eq!(
        kinds(&higher),
        vec![
            EventKind::Raised { from: 3, to: 5 },
            EventKind::SuiteChanged { from: HYBRID3 },
        ]
    );
    assert_eq!(
        store.pin(&"peer", 1),
        Some(Pin {
            level: 5,
            binding: false,
            last_refreshed: 1,
            last_suite: Some(HYBRID5),
        })
    );
}

// Weakness: capacity purge hid expired evidence, leaving only the documented maintenance event.
#[test]
fn capacity_purge_reports_expired_victim_level_and_binding() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        capacity: 2,
        max_age: 10,
        ..PinPolicy::default()
    });

    store.observe(
        &auth_peer("victim"),
        &session(&reg, 0, Some(HYBRID5), true),
        &reg,
    );
    store.observe(
        &auth_peer("sybil-1"),
        &session(&reg, 0, Some(HYBRID5), true),
        &reg,
    );
    store.observe(
        &auth_peer("sybil-1"),
        &session(&reg, 9, Some(HYBRID5), true),
        &reg,
    );
    assert!(store.pin(&"victim", 9).is_some());

    let purge = store.observe(
        &auth_peer("sybil-2"),
        &session(&reg, 11, Some(HYBRID5), true),
        &reg,
    );
    let victim_expiry = purge
        .events
        .iter()
        .find(|event| event.peer == "victim")
        .expect("purge must name the expired victim");
    assert_eq!(victim_expiry.time, 11);
    assert_eq!(victim_expiry.suite, None);
    assert!(!victim_expiry.binding_verified);
    assert_eq!(
        victim_expiry.kind,
        EventKind::Expired {
            level: 5,
            binding: true,
        }
    );
    assert!(store.pin(&"victim", 11).is_none());

    let stripped = store.observe(
        &auth_peer("victim"),
        &session(&reg, 12, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(stripped.verdict, Verdict::Accept);
    assert!(
        stripped.events.is_empty(),
        "after the documented purge there is no per-session expiry finding"
    );
}

// Weakness: a host that started with a wrong clock lost its pins, because restore rejected their times.
#[test]
fn restore_keeps_a_refresh_ahead_of_the_clock() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Refuse,
        max_age: 60,
        ..PinPolicy::default()
    });
    let pin = Pin {
        level: 3,
        binding: false,
        last_refreshed: 1000,
        last_suite: Some(HYBRID3),
    };
    assert!(store.restore("peer", pin));

    for time in [10, 1000, 1059] {
        assert_eq!(store.pin(&"peer", time), Some(pin));
        let weak = session(&reg, time, Some(CLASSICAL), false);
        let out = store.observe(&auth_peer("peer"), &weak, &reg);
        assert_eq!(out.verdict, Verdict::Refuse, "at {time}");
    }
    // A refresh with the wrong clock does not move the time back.
    let strong = session(&reg, 20, Some(HYBRID3), false);
    store.observe(&auth_peer("peer"), &strong, &reg);
    assert_eq!(store.pin(&"peer", 1059), Some(pin));
    assert_eq!(store.pin(&"peer", 1060), None);
}

// Weakness: restore accepted evidence-free records that observe could never make.
#[test]
fn restore_rejects_empty_evidence() {
    let mut store = new_store(PinPolicy::default());

    assert!(!store.restore(
        "empty",
        Pin {
            level: 0,
            binding: false,
            last_refreshed: 0,
            last_suite: None,
        },
    ));
    assert!(store.is_empty());
    assert!(store.restore(
        "binding",
        Pin {
            level: 0,
            binding: true,
            last_refreshed: 0,
            last_suite: Some(CLASSICAL),
        },
    ));
}

// Weakness: registry attribute skew makes honest peers compute different expectations.
#[test]
fn registry_attribute_skew_fails_at_least_one_side() {
    let x = 0x5000;
    let y = 0x3000;
    let reg_i = SuiteRegistry::new(vec![(x, SuiteInfo::hybrid(5)), (y, SuiteInfo::hybrid(3))]);
    let reg_r = SuiteRegistry::new(vec![(x, SuiteInfo::classical()), (y, SuiteInfo::hybrid(3))]);
    let initiator = Offer::new(1, vec![x, y]);
    let responder = Offer::new(1, vec![x, y]);

    assert_eq!(reg_i.check_own_offer(&initiator.suites), Ok(()));
    assert_eq!(reg_r.check_own_offer(&responder.suites), Ok(()));
    assert_eq!(expected(&initiator, &responder, &reg_i), Ok(x));
    assert_eq!(expected(&initiator, &responder, &reg_r), Ok(y));

    for actual in u16::MIN..=u16::MAX {
        let initiator_side = verify(&initiator, &responder, actual, &reg_i);
        let responder_side = verify(&initiator, &responder, actual, &reg_r);
        assert!(
            initiator_side.is_err() || responder_side.is_err(),
            "both sides accepted {actual:#06x} under skewed registries"
        );
        assert_eq!(initiator_side.ok(), (actual == x).then_some(x));
        assert_eq!(responder_side.ok(), (actual == y).then_some(y));
    }
}

// Weakness: passing local then remote to verify made the responder check the reverse order.
#[test]
fn verify_as_keeps_both_sides_on_same_expected_suite() {
    let reg = registry();
    let initiator = Offer::new(0, vec![HYBRID5, HYBRID3]);
    let responder = Offer::new(0, vec![HYBRID3, HYBRID5]);

    assert_eq!(verify(&initiator, &responder, HYBRID5, &reg), Ok(HYBRID5));
    assert_eq!(
        verify(&responder, &initiator, HYBRID5, &reg),
        Err(NegoError::Mismatch {
            expected: HYBRID3,
            actual: HYBRID5,
        })
    );

    assert_eq!(
        verify_as(Role::Initiator, &initiator, &responder, HYBRID5, &reg),
        Ok(HYBRID5)
    );
    assert_eq!(
        verify_as(Role::Responder, &responder, &initiator, HYBRID5, &reg),
        Ok(HYBRID5)
    );
}

// Weakness: a stripped offer extension was invisible because classical binding evidence was discarded.
#[test]
fn bound_classical_session_pins_binding_and_later_unbound_is_binding_lost() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());

    let bound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(CLASSICAL), true),
        &reg,
    );
    assert_eq!(kinds(&bound), vec![EventKind::BindingPinned]);
    assert_eq!(
        store.pin(&"peer", 0),
        Some(Pin {
            level: 0,
            binding: true,
            last_refreshed: 0,
            last_suite: Some(CLASSICAL),
        })
    );

    let unbound = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(unbound.verdict, Verdict::Accept);
    assert_eq!(
        finding_actions(&unbound),
        vec![(Finding::BindingLost, Action::Log)]
    );
    assert_eq!(
        store.pin(&"peer", 1),
        Some(Pin {
            level: 0,
            binding: true,
            last_refreshed: 0,
            last_suite: Some(CLASSICAL),
        })
    );
}

// Second review: with different preference orders the result depends on who
// dials. A verified binding does not exempt the lower result (draft-v0.2 §7.2
// rule 3), so it is refused below the pin. Offers ordered strongest first
// avoid this.
#[test]
fn different_preference_orders_refuse_below_the_pin() {
    let reg = registry();
    let mut alice = new_store(PinPolicy {
        on_weakened: Action::Refuse,
        ..PinPolicy::default()
    });
    let alice_offer = Offer::new(0, vec![CLASSICAL, HYBRID3]);
    let bob_offer = Offer::new(0, vec![HYBRID3, CLASSICAL]);

    // Bob dials: his order picks the hybrid, and Alice pins Bob at level 3.
    let binding =
        verify_binding_as(Role::Responder, &alice_offer, &bob_offer, HYBRID3, &reg).unwrap();
    let first = alice.observe(&auth_peer("bob"), &Session::bound(0, binding), &reg);
    assert_eq!(first.verdict, Verdict::Accept);
    assert_eq!(alice.pin(&"bob", 0).unwrap().level, 3);

    // Alice dials: her own order honestly picks classical. The offers
    // verify, but a binding covers only what the offers list, so the store
    // cannot tell this from a downgrade and refuses it.
    let binding =
        verify_binding_as(Role::Initiator, &alice_offer, &bob_offer, CLASSICAL, &reg).unwrap();
    let second = alice.observe(&auth_peer("bob"), &Session::bound(1, binding), &reg);
    assert_eq!(second.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&second),
        vec![(
            Finding::SuiteWeakened {
                pinned: 3,
                actual: 0
            },
            Action::Refuse
        )]
    );

    // With both offers ordered strongest first, either side's order picks
    // the hybrid, and the session is accepted.
    let alice_offer = Offer::new(0, vec![HYBRID3, CLASSICAL]);
    let binding =
        verify_binding_as(Role::Initiator, &alice_offer, &bob_offer, HYBRID3, &reg).unwrap();
    let third = alice.observe(&auth_peer("bob"), &Session::bound(2, binding), &reg);
    assert_eq!(third.verdict, Verdict::Accept);
    assert!(finding_actions(&third).is_empty());
}

// Second review: Session accepted binding_verified with no suite, a state no
// successful verify() can produce, and pinned a binding from it. The typed
// API makes that state impossible to build.
#[test]
fn binding_claim_without_a_known_suite_cannot_be_built() {
    let reg = registry();
    let unknown = 0x7777;
    let offer = Offer::new(0, vec![unknown]);
    assert_eq!(
        verify_binding(&offer, &offer, unknown, &reg),
        Err(NegoError::NoMutualSuite)
    );

    // The legacy inputs were already treated as unbound for findings and pin state. Observing the
    // representable unbound sessions preserves that behavior.
    let mut store = new_store(PinPolicy::default());
    store.observe(&auth_peer("peer"), &session(&reg, 0, None, false), &reg);
    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(unknown), false),
        &reg,
    );
    assert!(store.pin(&"peer", 0).is_none());
}

#[test]
fn verified_binding_from_another_registry_is_not_effective_here() {
    let unknown = 0x7777;
    let entries = vec![
        (CLASSICAL, SuiteInfo::classical()),
        (HYBRID1, SuiteInfo::hybrid(1)),
        (HYBRID3, SuiteInfo::hybrid(3)),
        (HYBRID5, SuiteInfo::hybrid(5)),
    ];
    let narrow = SuiteRegistry::new(entries.clone());
    let mut wide_entries = entries;
    wide_entries.push((unknown, SuiteInfo::hybrid(3)));
    let wide = SuiteRegistry::new(wide_entries);

    let offer = Offer::new(0, vec![unknown]);
    let binding = verify_binding(&offer, &offer, unknown, &wide)
        .expect("the wider registry can verify the suite");
    let mut store = new_store(PinPolicy::default());
    let outcome = store.observe(&auth_peer("peer"), &Session::bound(0, binding), &narrow);

    assert_eq!(
        finding_actions(&outcome),
        vec![(Finding::SuiteUnknown, Action::Log)]
    );
    assert!(store.pin(&"peer", 0).is_none());
}

// Fifth review: clear_static_pin had no coverage at all. Clearing must
// remove the refusal for that peer only and leave other peers' static
// pins and learned pins alone.
#[test]
fn clear_static_pin_removes_only_that_peers_refusal() {
    let reg = registry();
    let mut store = new_store(PinPolicy::default());
    store.set_static_pin("pinned", 3).unwrap();
    store.set_static_pin("other", 5).unwrap();
    store.observe(
        &auth_peer("learned"),
        &session(&reg, 0, Some(HYBRID3), false),
        &reg,
    );

    let refused = store.observe(
        &auth_peer("pinned"),
        &session(&reg, 0, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(refused.verdict, Verdict::Refuse);
    assert_eq!(
        finding_actions(&refused),
        vec![(
            Finding::BelowStaticPin {
                pinned: 3,
                actual: 0
            },
            Action::Refuse
        )]
    );

    store.clear_static_pin(&"pinned");
    let accepted = store.observe(
        &auth_peer("pinned"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(accepted.verdict, Verdict::Accept);
    assert!(finding_actions(&accepted).is_empty());
    assert_eq!(store.required_pq_level(&"pinned", 1), 0);

    let still_refused = store.observe(
        &auth_peer("other"),
        &session(&reg, 1, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(still_refused.verdict, Verdict::Refuse);
    assert_eq!(store.required_pq_level(&"other", 1), 5);

    assert_eq!(
        store.pin(&"learned", 1),
        Some(Pin {
            level: 3,
            binding: false,
            last_refreshed: 0,
            last_suite: Some(HYBRID3),
        })
    );

    // Clearing a peer with no static pin is a no-op.
    store.clear_static_pin(&"absent");
    store.clear_static_pin(&"pinned");
    let again = store.observe(
        &auth_peer("other"),
        &session(&reg, 2, Some(HYBRID3), false),
        &reg,
    );
    assert_eq!(again.verdict, Verdict::Refuse);
}

// Second review: once a binding only pin expired, a later unbound session
// was completely silent.
#[test]
fn post_expiry_binding_loss_is_reported() {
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
    let later = store.observe(
        &auth_peer("peer"),
        &session(&reg, 20, Some(CLASSICAL), false),
        &reg,
    );
    assert!(finding_actions(&later).contains(&(Finding::PostExpiryBindingLost, Action::Log)));
}

// Cost fix: a full store of live pins skipped nothing and rescanned every
// record on each new peer. The purge now keeps a lower bound on the next
// possible expiry. These pin that the bound never hides a stale record.
#[test]
fn purge_bound_covers_restored_stale_record() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        capacity: 1,
        max_age: 10,
        ..PinPolicy::default()
    });
    let old = Pin {
        level: 5,
        binding: true,
        last_refreshed: 0,
        last_suite: Some(HYBRID5),
    };
    assert!(store.restore("old", old));
    let out = store.observe(
        &auth_peer("new"),
        &session(&reg, 20, Some(HYBRID5), true),
        &reg,
    );
    assert!(kinds(&out).contains(&EventKind::Expired {
        level: 5,
        binding: true,
    }));
    assert!(!kinds(&out).contains(&EventKind::StoreFull));
    assert!(store.pin(&"new", 20).is_some());
}

#[test]
fn purge_bound_is_recomputed_after_a_purge() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        capacity: 2,
        max_age: 100,
        ..PinPolicy::default()
    });
    store.observe(
        &auth_peer("a"),
        &session(&reg, 0, Some(HYBRID5), true),
        &reg,
    );
    store.observe(
        &auth_peer("b"),
        &session(&reg, 50, Some(HYBRID5), true),
        &reg,
    );
    // Full and nothing stale yet: StoreFull, no purge events.
    let early = store.observe(
        &auth_peer("x"),
        &session(&reg, 99, Some(HYBRID5), true),
        &reg,
    );
    assert_eq!(kinds(&early), vec![EventKind::StoreFull]);
    // At 100 only "a" is stale.
    let first = store.observe(
        &auth_peer("c"),
        &session(&reg, 100, Some(HYBRID5), true),
        &reg,
    );
    assert!(store.pin(&"a", 100).is_none());
    assert!(store.pin(&"c", 100).is_some());
    assert!(!kinds(&first).contains(&EventKind::StoreFull));
    // At 149 nothing is stale; at 150 "b" is.
    let mid = store.observe(
        &auth_peer("y"),
        &session(&reg, 149, Some(HYBRID5), true),
        &reg,
    );
    assert_eq!(kinds(&mid), vec![EventKind::StoreFull]);
    let second = store.observe(
        &auth_peer("d"),
        &session(&reg, 150, Some(HYBRID5), true),
        &reg,
    );
    assert!(!kinds(&second).contains(&EventKind::StoreFull));
    assert!(store.pin(&"d", 150).is_some());
}

// The key typed-evidence requirement: a host must be able to say
// "refuse a measured downgrade, but only log a session the
// transport cannot observe". The two inputs share one wire behavior, so
// they need different encodings. An unobservable session is not a
// measured level 0, so it must not mint SuiteWeakened or BindingLost.
#[test]
fn unobservable_session_logs_instead_of_weakening() {
    let reg = registry();
    let mut store = new_store(PinPolicy {
        on_weakened: Action::Refuse,
        ..PinPolicy::default()
    });
    // The pin is created bound, so the unbound classical session below
    // it is both a measured downgrade and a lost binding, and the later
    // absence of BindingLost on the unobservable session is a real
    // signal rather than a vacuous one.
    store.observe(
        &auth_peer("peer"),
        &session(&reg, 0, Some(HYBRID3), true),
        &reg,
    );
    assert_eq!(store.pin(&"peer", 0).unwrap().level, 3);
    assert!(store.pin(&"peer", 0).unwrap().binding);

    // A session the store measured is a real downgrade and is refused.
    let measured = store.observe(
        &auth_peer("peer"),
        &session(&reg, 1, Some(CLASSICAL), false),
        &reg,
    );
    assert_eq!(measured.verdict, Verdict::Refuse);
    assert!(measured.events.iter().any(|event| {
        event.kind
            == EventKind::Finding {
                finding: Finding::SuiteWeakened {
                    pinned: 3,
                    actual: 0,
                },
                action: Action::Refuse,
            }
    }));

    // The refused session changed nothing, so the pin is still level 3.
    // A session the transport cannot observe is only logged: global
    // findings and the provenance event, but no per-peer finding and no
    // record read or write.
    let out = store.observe(&auth_peer("peer"), &Session::unobservable(2), &reg);
    assert_eq!(out.verdict, Verdict::Accept);
    assert!(
        out.events
            .iter()
            .any(|event| event.kind == EventKind::TransportUnobserved)
    );
    assert!(out.events.iter().any(|event| {
        matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteUnknown,
                action: Action::Log,
            }
        )
    }));
    assert!(!out.events.iter().any(|event| {
        matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::SuiteWeakened { .. } | Finding::BindingLost,
                ..
            }
        )
    }));
    let pin = store.pin(&"peer", 2).unwrap();
    assert_eq!(pin.level, 3);
    assert!(pin.binding);
    assert_eq!(pin.last_refreshed, 0);

    // An unobservable session still cannot waive a static pin: the pin
    // is a host-asserted floor, not evidence about the peer.
    store.set_static_pin("floored", 1).unwrap();
    let floored = store.observe(&auth_peer("floored"), &Session::unobservable(3), &reg);
    assert_eq!(floored.verdict, Verdict::Refuse);
    assert!(floored.events.iter().any(|event| {
        matches!(
            event.kind,
            EventKind::Finding {
                finding: Finding::BelowStaticPin { .. },
                action: Action::Refuse,
            }
        )
    }));
    assert!(
        floored
            .events
            .iter()
            .any(|event| { event.kind == EventKind::TransportUnobserved })
    );
}

/// Mutation survivor: `PinStore::policy()` returned the configured
/// policy and nothing asserted on it. The accessor is public API, so
/// returning a default policy would silently mislead hosts inspecting
/// the store configuration.
#[test]
fn store_policy_accessor_returns_the_configured_policy() {
    let policy = PinPolicy {
        global_min_pq_level: 2,
        on_weakened: Action::Refuse,
        on_binding_lost: Action::Log,
        on_unknown_suite: Action::Refuse,
        max_age: 30,
        capacity: 2,
    };
    let store = new_store(policy.clone());
    assert_eq!(store.policy(), &policy);
}

/// Mutation survivors: both `Display` impls survived as empty bodies.
/// Error text is the only diagnostic a host gets for a rejected policy
/// or a failed negotiation; assert the messages stay informative.
#[test]
fn error_display_messages_stay_informative() {
    assert_eq!(
        format!("{}", ConfigError::GlobalMinAboveMax(9)),
        format!("global_min_pq_level 9 above {MAX_PQ_LEVEL}")
    );
    assert_eq!(
        format!("{}", ConfigError::StaticPinAboveMax(9)),
        format!("static pin level 9 above {MAX_PQ_LEVEL}")
    );
    assert_eq!(
        format!("{}", ConfigError::ZeroMaxAge),
        "max_age must be above zero"
    );
    assert_eq!(
        format!("{}", ConfigError::ZeroCapacity),
        "capacity must be above zero"
    );

    assert_eq!(
        format!("{}", NegoError::NoMutualSuite),
        "no mutual suite meets both floors"
    );
    assert_eq!(
        format!(
            "{}",
            NegoError::Mismatch {
                expected: 0x11ec,
                actual: 0x001d
            }
        ),
        "negotiated 0x001d but the offers imply 0x11ec"
    );
    assert_eq!(
        format!("{}", NegoError::InitiatorMalformed(OfferError::Truncated)),
        "initiator offer malformed: offer truncated"
    );
    assert_eq!(
        format!("{}", NegoError::ResponderMalformed(OfferError::NoSuites)),
        "responder offer malformed: offer lists no suites"
    );
}

// Cross-port aliasing audit: pin records are value types in Rust. Mutating
// a restore input, getter result, or copied iterator value cannot rewrite
// the store through a shared reference.
#[test]
fn pin_restore_getter_and_iter_do_not_alias_store_state() {
    fn corrupt(pin: &mut Pin) {
        pin.level = 0;
        pin.binding = false;
        pin.last_refreshed = 999;
        pin.last_suite = Some(HYBRID5);
    }

    let mut store = new_store(PinPolicy::default());
    let original = Pin {
        level: 3,
        binding: true,
        last_refreshed: 0,
        last_suite: Some(HYBRID3),
    };

    let mut input = original;
    assert!(store.restore("peer", input));
    corrupt(&mut input);
    assert_eq!(store.pin(&"peer", 0), Some(original));

    let mut returned = store.pin(&"peer", 0).expect("restored pin is live");
    corrupt(&mut returned);
    assert_eq!(store.pin(&"peer", 0), Some(original));

    let mut exported = {
        let (_, pin) = store.iter().next().expect("one stored pin");
        *pin
    };
    corrupt(&mut exported);
    assert_eq!(store.pin(&"peer", 0), Some(original));
}

// Spec draft-v0.2.md §7.1 "Reference defaults" table, field by field.
#[test]
fn pin_policy_defaults_match_spec_reference_table() {
    let policy = PinPolicy::default();
    assert_eq!(policy.global_min_pq_level, 0);
    assert_eq!(policy.on_weakened, Action::Refuse);
    assert_eq!(policy.on_binding_lost, Action::Log);
    assert_eq!(policy.on_unknown_suite, Action::Log);
    assert_eq!(policy.max_age, 180 * DAY);
    assert_eq!(policy.capacity, 100_000);
}

fn offer_with_version(picr_version: u16, min_pq_level: u8, suites: Vec<SuiteId>) -> Offer {
    Offer {
        picr_version,
        min_pq_level,
        suites,
    }
}

// Negotiation names the malformed side and the version it rejected.
#[test]
fn unsupported_version_is_reported_per_side() {
    let reg = registry();
    let valid = Offer::new(0, vec![HYBRID3, HYBRID1]);
    let stale = offer_with_version(PICR_VERSION - 1, 0, vec![HYBRID3, HYBRID1]);
    let future = offer_with_version(PICR_VERSION + 1, 0, vec![HYBRID3, HYBRID1]);

    assert_eq!(
        expected(&stale, &valid, &reg),
        Err(NegoError::InitiatorMalformed(
            OfferError::UnsupportedVersion(PICR_VERSION - 1)
        ))
    );
    assert_eq!(
        expected(&valid, &future, &reg),
        Err(NegoError::ResponderMalformed(
            OfferError::UnsupportedVersion(PICR_VERSION + 1)
        ))
    );
}

// With both offers malformed the initiator is reported first, whichever
// role the caller played.
#[test]
fn both_offers_unsupported_version_reports_initiator_first() {
    let reg = registry();
    let initiator = offer_with_version(PICR_VERSION - 1, 0, vec![HYBRID3]);
    let responder = offer_with_version(PICR_VERSION + 1, 0, vec![HYBRID3]);

    let want = NegoError::InitiatorMalformed(OfferError::UnsupportedVersion(PICR_VERSION - 1));
    assert_eq!(expected(&initiator, &responder, &reg), Err(want.clone()));
    assert_eq!(
        verify_as(Role::Initiator, &initiator, &responder, HYBRID3, &reg),
        Err(want.clone())
    );
    assert_eq!(
        verify_as(Role::Responder, &responder, &initiator, HYBRID3, &reg),
        Err(want)
    );
}

// The version check runs before the other structural checks, so a bad
// version is reported even when the suite list is empty and the floor is
// out of range.
#[test]
fn unsupported_version_precedes_other_offer_checks() {
    let reg = registry();
    let initiator = offer_with_version(PICR_VERSION + 1, 9, vec![]);
    let responder = Offer::new(0, vec![HYBRID3]);

    assert_eq!(
        expected(&initiator, &responder, &reg),
        Err(NegoError::InitiatorMalformed(
            OfferError::UnsupportedVersion(PICR_VERSION + 1)
        ))
    );
}
