//! Property-based tests for the v0.2 offer encoding, negotiation
//! predicate, and pin store invariants.

use std::collections::BTreeMap;

use picr_core::*;
use proptest::collection;
use proptest::prelude::*;
use proptest::sample;

const TEST_CASES: u32 = 2048;
const ID_SPACE: u16 = 32;

fn valid_offer_strategy() -> impl Strategy<Value = Offer> {
    let ids: Vec<SuiteId> = (0..ID_SPACE).collect();
    (
        0u8..=MAX_PQ_LEVEL,
        sample::subsequence(ids, 1usize..=8).prop_shuffle(),
    )
        .prop_map(|(min_pq_level, suites)| Offer::new(min_pq_level, suites))
}

fn registry_entries_strategy() -> impl Strategy<Value = Vec<(SuiteId, SuiteInfo)>> {
    collection::vec(
        (any::<bool>(), 0u8..=MAX_PQ_LEVEL, any::<bool>()),
        ID_SPACE as usize..=ID_SPACE as usize,
    )
    .prop_map(|spec| {
        let mut entries: Vec<(SuiteId, SuiteInfo)> = spec
            .into_iter()
            .enumerate()
            .filter_map(|(id, (included, pq_level, hybrid))| {
                if !included {
                    return None;
                }
                let info = if pq_level == 0 {
                    SuiteInfo::classical()
                } else if hybrid {
                    SuiteInfo::hybrid(pq_level)
                } else {
                    SuiteInfo::pq_only(pq_level)
                };
                Some((id as SuiteId, info))
            })
            .collect();
        if entries.is_empty() {
            entries.push((0, SuiteInfo::hybrid(3)));
        }
        entries
    })
}

fn registry_strategy() -> impl Strategy<Value = SuiteRegistry> {
    registry_entries_strategy().prop_map(SuiteRegistry::new)
}

fn negotiation_case_strategy() -> impl Strategy<Value = (SuiteRegistry, Offer, Offer)> {
    (
        registry_strategy(),
        valid_offer_strategy(),
        valid_offer_strategy(),
    )
}

fn negotiation_pair_case_strategy()
-> impl Strategy<Value = (Vec<(SuiteId, SuiteInfo)>, Offer, Offer)> {
    (
        registry_entries_strategy(),
        valid_offer_strategy(),
        valid_offer_strategy(),
    )
}

fn verify_as_case_strategy() -> impl Strategy<Value = (SuiteRegistry, Offer, Offer, SuiteId)> {
    (
        registry_strategy(),
        valid_offer_strategy(),
        valid_offer_strategy(),
        any::<SuiteId>(),
    )
}

fn action_strategy() -> impl Strategy<Value = Action> {
    prop_oneof![3 => Just(Action::Log), 1 => Just(Action::Refuse)]
}

fn global_floor_strategy() -> impl Strategy<Value = u8> {
    prop_oneof![
        3 => Just(0u8),
        2 => 1u8..=3,
        1 => 4u8..=MAX_PQ_LEVEL,
    ]
}

fn pin_policy_strategy() -> impl Strategy<Value = PinPolicy> {
    (
        global_floor_strategy(),
        action_strategy(),
        action_strategy(),
        action_strategy(),
        1u64..=120,
        1usize..=5,
    )
        .prop_map(
            |(
                global_min_pq_level,
                on_weakened,
                on_binding_lost,
                on_unknown_suite,
                max_age,
                capacity,
            )| {
                PinPolicy {
                    global_min_pq_level,
                    on_weakened,
                    on_binding_lost,
                    on_unknown_suite,
                    max_age,
                    capacity,
                }
            },
        )
}

#[derive(Clone, Copy, Debug)]
struct SessionSeed {
    peer: u8,
    time: Time,
    authenticated: bool,
    suite: Option<SuiteId>,
    binding: bool,
    reset_before: bool,
}

impl SessionSeed {
    fn session(self, registry: &SuiteRegistry) -> Session {
        if self.binding
            && let Some(suite) = self.suite
            && registry.pq_level(suite).is_some()
        {
            let offer = Offer::new(0, vec![suite]);
            let binding = verify_binding(&offer, &offer, suite, registry)
                .expect("a known suite in a matching offer must verify");
            return Session::bound(self.time, binding);
        }
        // A legacy binding claim with no known suite was already treated as
        // unbound. The typed API cannot represent it, so the generator maps
        // it to the decision-equivalent unbound input.
        Session::unbound(self.time, self.suite)
    }

    fn observe_with_session(
        self,
        store: &mut PinStore<u8>,
        registry: &SuiteRegistry,
    ) -> (Session, Outcome<u8>) {
        let session = self.session(registry);
        let outcome = if self.authenticated {
            let peer = AuthenticatedPeer::authenticate_with(&self.peer, |_| true)
                .expect("test peer is authenticated");
            store.observe(&peer, &session, registry)
        } else {
            store.observe_unauthenticated(&self.peer, &session, registry)
        };
        (session, outcome)
    }

    fn observe(self, store: &mut PinStore<u8>, registry: &SuiteRegistry) -> Outcome<u8> {
        self.observe_with_session(store, registry).1
    }
}

fn suite_choice_strategy() -> impl Strategy<Value = Option<SuiteId>> {
    prop_oneof![
        1 => Just(None),
        8 => (0u16..ID_SPACE).prop_map(Some),
        2 => (ID_SPACE..(ID_SPACE + 8)).prop_map(Some),
    ]
}

fn session_seed_strategy() -> impl Strategy<Value = SessionSeed> {
    (
        0u8..4,
        0u64..400,
        prop_oneof![3 => Just(true), 1 => Just(false)],
        suite_choice_strategy(),
        any::<bool>(),
        prop_oneof![15 => Just(false), 1 => Just(true)],
    )
        .prop_map(
            |(peer, time, authenticated, suite, binding, reset_before)| SessionSeed {
                peer,
                time,
                authenticated,
                suite,
                binding,
                reset_before,
            },
        )
}

fn session_sequence_strategy() -> impl Strategy<Value = Vec<SessionSeed>> {
    collection::vec(session_seed_strategy(), 0usize..=12).prop_map(|mut seeds| {
        seeds.sort_by_key(|seed| seed.time);
        seeds
    })
}

fn pin_case_strategy() -> impl Strategy<Value = (PinPolicy, SuiteRegistry, Vec<SessionSeed>)> {
    (
        pin_policy_strategy(),
        registry_strategy(),
        session_sequence_strategy(),
    )
}

fn roomy_pin_case_strategy() -> impl Strategy<Value = (PinPolicy, SuiteRegistry, Vec<SessionSeed>)>
{
    (
        pin_policy_strategy().prop_map(|mut policy| {
            policy.capacity = 8;
            policy
        }),
        registry_strategy(),
        session_sequence_strategy(),
    )
}

fn snapshot(store: &PinStore<u8>) -> BTreeMap<u8, Pin> {
    store.iter().map(|(peer, pin)| (*peer, *pin)).collect()
}

#[derive(Clone, Copy, Debug)]
struct ModelPin {
    level: u8,
    binding: bool,
    last_refreshed: Time,
}

fn model_is_stale(policy: &PinPolicy, pin: &ModelPin, now: Time) -> bool {
    now.saturating_sub(pin.last_refreshed) >= policy.max_age
}

fn evidence_level(registry: &SuiteRegistry, suite: Option<SuiteId>) -> u8 {
    suite.and_then(|id| registry.pq_level(id)).unwrap_or(0)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(TEST_CASES))]

    #[test]
    fn offer_roundtrip(offer in valid_offer_strategy()) {
        let encoded = offer.encode().unwrap();
        prop_assert_eq!(encoded.len(), 4 + 2 * offer.suites.len());
        prop_assert_eq!(Offer::decode(&encoded), Ok(offer));
    }

    #[test]
    fn offer_encoding_is_injective(
        (first, second) in (valid_offer_strategy(), valid_offer_strategy())
    ) {
        let first_bytes = first.encode().unwrap();
        let second_bytes = second.encode().unwrap();
        if first == second {
            prop_assert_eq!(first_bytes, second_bytes);
        } else {
            prop_assert_ne!(first_bytes, second_bytes);
        }
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(
        bytes in collection::vec(any::<u8>(), 0usize..=160)
    ) {
        let _ = Offer::decode(&bytes);
    }

    #[test]
    fn verify_as_is_symmetric_between_roles(
        (registry, first, second, actual) in verify_as_case_strategy()
    ) {
        prop_assert_eq!(
            verify_as(Role::Initiator, &first, &second, actual, &registry),
            verify_as(Role::Responder, &second, &first, actual, &registry)
        );
    }

    #[test]
    fn expected_is_same_for_both_peers(
        (entries, initiator, responder) in negotiation_pair_case_strategy()
    ) {
        let initiator_registry = SuiteRegistry::new(entries.clone());
        let mut reversed_entries = entries;
        reversed_entries.reverse();
        let responder_registry = SuiteRegistry::new(reversed_entries);

        let initiator_side = expected(&initiator, &responder, &initiator_registry);
        let initiator_wire = Offer::decode(&initiator.encode().unwrap()).unwrap();
        let responder_wire = Offer::decode(&responder.encode().unwrap()).unwrap();
        let responder_side = expected(&initiator_wire, &responder_wire, &responder_registry);

        prop_assert_eq!(initiator_side, responder_side);
    }

    #[test]
    fn expected_result_is_in_both_offers_and_meets_both_floors(
        (registry, initiator, responder) in negotiation_case_strategy()
    ) {
        if let Ok(suite) = expected(&initiator, &responder, &registry) {
            prop_assert!(initiator.suites.contains(&suite));
            prop_assert!(responder.suites.contains(&suite));
            let level = registry.pq_level(suite).unwrap();
            prop_assert!(level >= initiator.min_pq_level);
            prop_assert!(level >= responder.min_pq_level);
        }
    }

    #[test]
    fn unauthenticated_sessions_never_change_store_state(
        (policy, registry, seeds) in pin_case_strategy()
    ) {
        let mut store = PinStore::new(policy).unwrap();
        for seed in seeds {
            let before = snapshot(&store);
            let outcome = seed.observe(&mut store, &registry);
            if !seed.authenticated {
                prop_assert_eq!(snapshot(&store), before);
                let saw_unauthenticated = outcome
                    .events
                    .iter()
                    .any(|event| matches!(event.kind, EventKind::Unauthenticated));
                prop_assert!(saw_unauthenticated);
            }
        }
    }

    #[test]
    fn refused_sessions_never_change_store_state(
        (policy, registry, seeds) in pin_case_strategy()
    ) {
        let mut store = PinStore::new(policy).unwrap();
        for seed in seeds {
            let before = snapshot(&store);
            let outcome = seed.observe(&mut store, &registry);
            if outcome.verdict == Verdict::Refuse {
                prop_assert_eq!(snapshot(&store), before);
            }
        }
    }

    #[test]
    fn watermark_never_decreases_except_by_expiry_or_reset(
        (policy, registry, seeds) in pin_case_strategy()
    ) {
        let mut store = PinStore::new(policy).unwrap();
        for seed in seeds {
            let before = snapshot(&store);
            let mut reset_peer = false;
            if seed.reset_before {
                reset_peer = store.reset(&seed.peer, seed.time).is_some();
            }
            let outcome = seed.observe(&mut store, &registry);
            let after = snapshot(&store);

            let mut peers: Vec<u8> = before.keys().chain(after.keys()).copied().collect();
            peers.sort_unstable();
            peers.dedup();
            for peer in peers {
                let before_level = before.get(&peer).map_or(0, |pin| pin.level);
                let after_level = after.get(&peer).map_or(0, |pin| pin.level);
                if after_level < before_level {
                    let expired = outcome.events.iter().any(|event| {
                        event.peer == peer && matches!(event.kind, EventKind::Expired { .. })
                    });
                    let reset = reset_peer && peer == seed.peer;
                    prop_assert!(
                        expired || reset,
                        "peer {peer} watermark dropped from {before_level} to {after_level} without expiry or reset"
                    );
                }
            }
        }
    }

    #[test]
    fn store_len_never_exceeds_capacity(
        (policy, registry, seeds) in pin_case_strategy()
    ) {
        let capacity = policy.capacity;
        let mut store = PinStore::new(policy).unwrap();
        prop_assert!(store.len() <= capacity);
        for seed in seeds {
            seed.observe(&mut store, &registry);
            prop_assert!(store.len() <= capacity);
        }
    }

    #[test]
    fn required_pq_level_is_never_below_global_floor(
        (policy, registry, seeds) in pin_case_strategy()
    ) {
        let floor = policy.global_min_pq_level;
        let mut store = PinStore::new(policy).unwrap();
        for seed in seeds {
            seed.observe(&mut store, &registry);
            for peer in 0u8..4 {
                prop_assert!(store.required_pq_level(&peer, seed.time) >= floor);
            }
        }
    }

    #[test]
    fn pin_level_and_binding_match_accepted_evidence_since_epoch(
        (policy, registry, seeds) in roomy_pin_case_strategy()
    ) {
        let mut store = PinStore::new(policy.clone()).unwrap();
        let mut model: BTreeMap<u8, ModelPin> = BTreeMap::new();

        for seed in seeds {
            if seed.reset_before {
                let _ = store.reset(&seed.peer, seed.time);
                model.remove(&seed.peer);
            }

            let (session, outcome) = seed.observe_with_session(&mut store, &registry);

            let stale_peers: Vec<u8> = model
                .iter()
                .filter(|(_, pin)| model_is_stale(&policy, pin, seed.time))
                .map(|(peer, _)| *peer)
                .collect();
            for peer in stale_peers {
                model.remove(&peer);
            }

            let level = evidence_level(&registry, session.suite());
            let bound = session.binding_verified()
                && session.suite().and_then(|s| registry.pq_level(s)).is_some();
            let evidence = level > 0 || bound;
            if outcome.verdict == Verdict::Accept && seed.authenticated && evidence {
                let entry = model.entry(seed.peer).or_insert(ModelPin {
                    level: 0,
                    binding: false,
                    last_refreshed: seed.time,
                });
                if level > entry.level {
                    entry.level = level;
                }
                if bound {
                    entry.binding = true;
                }
                if level >= entry.level {
                    entry.last_refreshed = entry.last_refreshed.max(seed.time);
                }
            }

            for peer in 0u8..4 {
                let actual = store.pin(&peer, seed.time);
                let expected = model.get(&peer).copied();
                prop_assert_eq!(
                    actual.is_some(),
                    expected.is_some(),
                    "live pin presence mismatch for peer {} at time {}",
                    peer,
                    seed.time
                );
                if let (Some(actual), Some(expected)) = (actual, expected) {
                    prop_assert_eq!(
                        actual.level,
                        expected.level,
                        "peer {} level is not the maximum accepted evidence",
                        peer
                    );
                    prop_assert_eq!(
                        actual.binding,
                        expected.binding,
                        "peer {} binding does not match accepted bound evidence",
                        peer
                    );
                    prop_assert_eq!(
                        actual.last_refreshed,
                        expected.last_refreshed,
                        "peer {} refresh time does not match sessions at the watermark",
                        peer
                    );
                }
            }
        }
    }
}
