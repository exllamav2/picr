//! Generative pin-store harness: randomized observe/restore/reset and
//! export/restore round-trip sequences over a skewed clock, asserting
//! the invariants docs/research/018-pin-import-adversarial.md pins down:
//!
//! - capacity is never exceeded (`iter().count() <= capacity`);
//! - `learn()` emits `Raised`, `BindingPinned` and `SuiteChanged` exactly
//!   when the pre-learn record and session imply them, with the fields
//!   the record actually held. The expected-event model is computed from
//!   a snapshot of the store taken before each `observe`, so a forged or
//!   suppressed audit event is a counterexample, not a silent pass;
//! - the maintenance audit events are counted exactly: one lazy `Expired`
//!   for the observed peer iff its record was stale and the session was
//!   authenticated, `stale_others` purge `Expired` events iff the insert
//!   path ran the capacity purge, and one `StoreFull` iff the post-purge
//!   store was still full. Audit emission and deletion are checked as
//!   separate effects: a refused or unauthenticated session must leave
//!   the pin map untouched, an accepted stale record is actually replaced
//!   or absent as the learn model implies, purge victims are actually
//!   gone, and a record that disappears without an authorized deletion
//!   fails the run;
//! - a record's `level` never decreases during its lifetime. The only
//!   ways a level can drop are expiry-delete, `reset`, `restore`
//!   overwrite, or capacity purge. Floors are cleared from the state
//!   machine's authorized deletion points, not merely from `Expired`
//!   events, because a refused session reports expiry without deleting;
//! - `restore` accepts exactly the records spec 7.5 says it must accept,
//!   and a successful restore leaves the store holding exactly the
//!   restored `Pin` while a rejected restore leaves the map untouched;
//! - `iter()` -> `restore()` round-trips losslessly.
//!
//! The clock is a random walk that may move backwards. Spec 7.6 makes a
//! non-decreasing clock a host obligation, so this harness asserts only
//! the skew-robust invariants above; it does not assume monotonicity.
//! Any counterexample proptest finds should be minimized and pinned as a
//! vector in tests/vectors/pin_adversarial.json.
//!
//! The typed evidence API decides which binding claims are representable:
//! a generated binding flag becomes `Session::bound` only for a suite the
//! registry knows; a missing or unknown suite necessarily yields
//! `Session::unbound`, matching the shared-vector translation. This is an
//! observable-session harness. `Session::unobservable` is covered by the
//! exhaustive model check, the typed JSON-vector runner, and the Rust
//! guard tests rather than being folded into this legacy operation shape.

use std::collections::BTreeMap;

use picr_core::*;
use proptest::prelude::*;

const PEERS: u8 = 4;
const N_PEERS: usize = PEERS as usize;

// Suite ids by strategy index. Registry levels: 0x0017/0x001d/0x001e -> 0,
// 0x0200 -> 1, 0x0201/0x11eb/0x11ec -> 3, 0x0202/0x11ed/0xfe00 -> 5.
// None, 0xffff and 0x9999 have no registry entry (unknown suite).
const SUITES: [Option<SuiteId>; 10] = [
    None,
    Some(0x0017),
    Some(0x001d),
    Some(0x0200),
    Some(0x0201),
    Some(0x11ec),
    Some(0x0202),
    Some(0x11ed),
    Some(0xfe00),
    Some(0xffff),
];

fn registry() -> SuiteRegistry {
    let entries = [
        (0x0017u16, SuiteInfo::pq_only(0)),
        (0x001du16, SuiteInfo::pq_only(0)),
        (0x001eu16, SuiteInfo::pq_only(0)),
        (0x0200u16, SuiteInfo::pq_only(1)),
        (0x0201u16, SuiteInfo::pq_only(3)),
        (0x0202u16, SuiteInfo::pq_only(5)),
        (0x11ebu16, SuiteInfo::hybrid(3)),
        (0x11ecu16, SuiteInfo::hybrid(3)),
        (0x11edu16, SuiteInfo::hybrid(5)),
        (0xfe00u16, SuiteInfo::hybrid(5)),
    ];
    SuiteRegistry::new(entries.to_vec())
}

/// Build the strongest session evidence the typed API can represent for
/// this generated claim. A binding claim is meaningful only for a suite
/// the registry knows; otherwise the typed API represents the session as
/// unbound, just as the shared-vector translation does.
fn typed_session(
    time: Time,
    suite: Option<SuiteId>,
    binding: bool,
    reg: &SuiteRegistry,
) -> Session {
    if binding
        && let Some(suite) = suite
        && reg.pq_level(suite).is_some()
    {
        let offer = Offer::new(0, vec![suite]);
        let verified = verify_binding(&offer, &offer, suite, reg)
            .expect("a known suite in a matching offer must verify");
        return Session::bound(time, verified);
    }
    Session::unbound(time, suite)
}

#[derive(Clone, Copy, Debug)]
enum Op {
    /// peer, suite index, authenticated, binding_verified, clock delta
    Observe(u8, u8, bool, bool, i32),
    /// peer, level, binding, last_refreshed, last_suite, clock delta
    Restore(u8, u8, bool, u64, Option<u16>, i32),
    /// peer, clock delta
    Reset(u8, i32),
    /// clock delta; export every record, restore into a fresh store,
    /// require the pin maps to be identical.
    RoundTrip(i32),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let peer = 0u8..PEERS;
    let suite = 0u8..SUITES.len() as u8;
    let flag = any::<bool>();
    let dt = -100i32..300i32;
    let level = 0u8..=6u8; // 6 is above MAX_PQ_LEVEL: restore must refuse
    let lr = 0u64..500u64;
    let ls = prop_oneof![
        Just(None),
        prop::sample::select(SUITES.iter().flatten().copied().collect::<Vec<_>>()).prop_map(Some),
        Just(Some(0xffffu16)),
        Just(Some(0x9999u16)),
    ];
    prop_oneof![
        (peer.clone(), suite.clone(), flag, flag, dt.clone())
            .prop_map(|(p, s, a, b, d)| Op::Observe(p, s, a, b, d)),
        (peer.clone(), level, flag, lr.clone(), ls, dt.clone())
            .prop_map(|(p, l, b, r, s, d)| Op::Restore(p, l, b, r, s, d)),
        (peer.clone(), dt.clone()).prop_map(|(p, d)| Op::Reset(p, d)),
        dt.prop_map(Op::RoundTrip),
    ]
}

fn policy_strategy() -> impl Strategy<Value = PinPolicy> {
    (
        0u8..=3u8,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        1u64..=100u64,
        // Capped at the peer count so a full store is reachable.
        1usize..=N_PEERS,
    )
        .prop_map(|(floor, w, bl, u, age, cap)| PinPolicy {
            global_min_pq_level: floor,
            on_weakened: if w { Action::Refuse } else { Action::Log },
            on_binding_lost: if bl { Action::Refuse } else { Action::Log },
            on_unknown_suite: if u { Action::Refuse } else { Action::Log },
            max_age: age,
            capacity: cap,
        })
}

fn pin_map(store: &PinStore<u8>) -> BTreeMap<u8, Pin> {
    store.iter().map(|(k, p)| (*k, *p)).collect()
}

/// Re-raise or clear the level floor for every peer from the records the
/// store actually holds, asserting the floor was never undercut.
fn resync(
    store: &PinStore<u8>,
    floor: &mut [Option<u8>; N_PEERS],
    ctx: &str,
) -> Result<(), TestCaseError> {
    for peer in 0..PEERS {
        let record = store.iter().find(|(k, _)| **k == peer).map(|(_, p)| *p);
        match record {
            Some(pin) => {
                if let Some(f) = floor[peer as usize] {
                    prop_assert!(
                        pin.level >= f,
                        "{}: peer {} record level {} dropped below floor {}",
                        ctx,
                        peer,
                        pin.level,
                        f
                    );
                }
                floor[peer as usize] = Some(pin.level);
            }
            None => {
                // A record may only be absent after a death signal
                // (Expired/Reset) already cleared its floor. Anything
                // else is an unaudited deletion.
                prop_assert!(
                    floor[peer as usize].is_none(),
                    "{}: peer {} record vanished without an Expired/Reset signal",
                    ctx,
                    peer
                );
                floor[peer as usize] = None;
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn pin_store_invariants(
        (policy, statics, ops) in (
            policy_strategy(),
            // 0 means no static pin; 1..=MAX_PQ_LEVEL pins that minimum.
            prop::collection::vec(0u8..=MAX_PQ_LEVEL, N_PEERS)
                .prop_map(|v| {
                    let mut a = [0u8; N_PEERS];
                    a.copy_from_slice(&v);
                    a
                }),
            prop::collection::vec(op_strategy(), 1..60),
        )
    ) {
        let reg = registry();
        let mut store = PinStore::<u8>::new(policy.clone()).expect("strategy yields valid policies");
        for (peer, &level) in statics.iter().enumerate() {
            if level > 0 {
                store
                    .set_static_pin(peer as u8, level)
                    .expect("strategy yields valid static pins");
            }
        }
        let mut floor = [None::<u8>; N_PEERS];
        let mut now: i64 = 0;

        for (index, op) in ops.iter().enumerate() {
            match *op {
                Op::Observe(peer, suite_idx, auth, binding, dt) => {
                    now = (now + i64::from(dt)).clamp(0, i64::MAX);
                    let time = now as u64;
                    let ctx = format!("op {index} Observe peer={peer} t={time}");
                    let suite = SUITES[suite_idx as usize];
                    let session = typed_session(time, suite, binding, &reg);
                    let before = pin_map(&store);
                    let prior = before.get(&peer).copied();
                    let stale = prior.is_some_and(|p| {
                        time.saturating_sub(p.last_refreshed) >= policy.max_age
                    });
                    let outcome = if auth {
                        let peer = AuthenticatedPeer::authenticate_with(&peer, |_| true)
                            .expect("the generated peer is authenticated");
                        store.observe(&peer, &session, &reg)
                    } else {
                        store.observe_unauthenticated(&peer, &session, &reg)
                    };

                    // Audit-field invariant: every event for the observed
                    // peer is a session event carrying the session's
                    // fields; every event for another peer is a purge
                    // maintenance event carrying none.
                    for e in &outcome.events {
                        if e.peer == peer {
                            prop_assert_eq!(e.time, time, "{}: event time", ctx);
                            prop_assert_eq!(e.suite, session.suite(), "{}: event suite", ctx);
                            prop_assert_eq!(
                                e.binding_verified, session.binding_verified(),
                                "{}: event binding_verified", ctx
                            );
                        } else {
                            prop_assert!(e.suite.is_none(), "{}: maintenance event suite", ctx);
                            prop_assert!(!e.binding_verified, "{}: maintenance event binding", ctx);
                            prop_assert_eq!(e.time, time, "{}: maintenance event time", ctx);
                        }
                    }

                    // The event model is computed from the pre-observe
                    // snapshot, mirroring observe()/learn() in pin.rs.
                    let known = suite.and_then(|id| reg.pq_level(id));
                    let level = known.unwrap_or(0);
                    let bound = session.binding_verified() && known.is_some();
                    // observe() returns before the stale-delete/learn block
                    // for unauthenticated sessions, so nothing is deleted
                    // and learn() never runs for them.
                    let reached_learn =
                        outcome.verdict == Verdict::Accept && auth;
                    let self_deleted = reached_learn && stale;
                    let learn_prior = if self_deleted { None } else { prior };
                    // learn() early-returns for level 0 unbound sessions,
                    // before any capacity check or purge.
                    let evidence = level > 0 || bound;
                    let absent_in_learn = learn_prior.is_none();
                    let len_at_learn = before.len() - usize::from(self_deleted);
                    // purge() removes every record stale at `time`; the
                    // observed peer's own record, if any, was already
                    // deleted above, so the purge set is exactly the other
                    // stale records.
                    let stale_other_peers: Vec<u8> = before
                        .iter()
                        .filter(|(k, p)| {
                            **k != peer
                                && time.saturating_sub(p.last_refreshed) >= policy.max_age
                        })
                        .map(|(k, _)| *k)
                        .collect();
                    let stale_others = stale_other_peers.len();
                    // learn() purges only when inserting a record for an
                    // absent peer into a full store, then refuses with
                    // StoreFull if still full afterwards.
                    let purge_ran = reached_learn
                        && evidence
                        && absent_in_learn
                        && len_at_learn >= policy.capacity;
                    let store_full = purge_ran
                        && len_at_learn.saturating_sub(stale_others) >= policy.capacity;
                    let learn_ran = reached_learn && evidence && !store_full;
                    let prior_level = learn_prior.map_or(0, |p| p.level);

                    let raised: Vec<_> = outcome
                        .events
                        .iter()
                        .filter(|e| matches!(e.kind, EventKind::Raised { .. }))
                        .collect();
                    prop_assert_eq!(
                        raised.len(),
                        (learn_ran && level > prior_level) as usize,
                        "{}: Raised count (level={} prior={:?} full={})",
                        ctx, level, learn_prior, store_full
                    );
                    if let Some(EventKind::Raised { from, to }) = raised.first().map(|e| e.kind) {
                        prop_assert_eq!(from, prior_level, "{}: Raised.from", ctx);
                        prop_assert_eq!(to, level, "{}: Raised.to", ctx);
                    }

                    let bound_events = outcome
                        .events
                        .iter()
                        .filter(|e| matches!(e.kind, EventKind::BindingPinned))
                        .count();
                    prop_assert_eq!(
                        bound_events,
                        (learn_ran && bound && !learn_prior.is_some_and(|p| p.binding)) as usize,
                        "{}: BindingPinned count", ctx
                    );

                    let changed: Vec<_> = outcome
                        .events
                        .iter()
                        .filter(|e| matches!(e.kind, EventKind::SuiteChanged { .. }))
                        .collect();
                    prop_assert_eq!(
                        changed.len(),
                        (learn_ran
                            && learn_prior.is_some_and(|p| {
                                level >= p.level
                                    && p.last_suite.is_some()
                                    && p.last_suite != session.suite()
                            })) as usize,
                        "{}: SuiteChanged count (prior={:?} suite={:?} level={})",
                        ctx, learn_prior, session.suite(), level
                    );
                    if let Some(EventKind::SuiteChanged { from }) = changed.first().map(|e| e.kind) {
                        prop_assert_eq!(
                            Some(from),
                            learn_prior.and_then(|p| p.last_suite),
                            "{}: SuiteChanged.from must equal the stored last_suite", ctx
                        );
                    }

                    // Exact counts for the audit events emitted outside
                    // learn()'s level events: a missing one is as much a
                    // violation as a forged one.
                    let expired_self: Vec<_> = outcome
                        .events
                        .iter()
                        .filter(|e| {
                            e.peer == peer && matches!(e.kind, EventKind::Expired { .. })
                        })
                        .collect();
                    prop_assert_eq!(
                        expired_self.len(),
                        usize::from(stale && auth),
                        "{}: lazy Expired count", ctx
                    );
                    if let (Some(p), Some(e)) = (prior, expired_self.first())
                        && let EventKind::Expired { level: el, binding: eb } = e.kind
                    {
                        prop_assert_eq!(el, p.level, "{}: Expired.level", ctx);
                        prop_assert_eq!(eb, p.binding, "{}: Expired.binding", ctx);
                    }

                    let expired_others = outcome
                        .events
                        .iter()
                        .filter(|e| {
                            e.peer != peer && matches!(e.kind, EventKind::Expired { .. })
                        })
                        .count();
                    prop_assert_eq!(
                        expired_others,
                        if purge_ran { stale_others } else { 0 },
                        "{}: purge Expired count (purge_ran={} stale_others={})",
                        ctx, purge_ran, stale_others
                    );

                    let store_full_events = outcome
                        .events
                        .iter()
                        .filter(|e| matches!(e.kind, EventKind::StoreFull))
                        .count();
                    prop_assert_eq!(
                        store_full_events,
                        usize::from(store_full),
                        "{}: StoreFull count", ctx
                    );

                    // State effects are separate from audit emission.
                    // Unauthenticated sessions return before per-peer
                    // state, and refused sessions change nothing at all.
                    let after = pin_map(&store);
                    if !auth {
                        prop_assert_eq!(
                            &after,
                            &before,
                            "{}: unauthenticated observe changed the pin map",
                            ctx
                        );
                    }
                    if outcome.verdict == Verdict::Refuse {
                        prop_assert_eq!(
                            &after,
                            &before,
                            "{}: refused observe changed the pin map",
                            ctx
                        );
                    }

                    // When learn sees no prior record, it either inserts
                    // exactly one fresh record or leaves the peer absent.
                    // This makes a missing stale-record deletion visible:
                    // reusing the old record cannot have these exact fields.
                    if learn_prior.is_none() {
                        let actual = after.get(&peer).copied();
                        if learn_ran {
                            let expected_pin = Pin {
                                level,
                                binding: bound,
                                last_refreshed: time,
                                last_suite: session.suite(),
                            };
                            prop_assert_eq!(
                                actual,
                                Some(expected_pin),
                                "{}: fresh learn stored the wrong record",
                                ctx
                            );
                        } else {
                            prop_assert_eq!(
                                actual,
                                None,
                                "{}: absent-peer learn left a record behind",
                                ctx
                            );
                        }
                    }

                    // Purge events and purge deletion are separate effects.
                    // Every stale other record the model says purge must
                    // remove has to be gone afterwards.
                    if purge_ran {
                        for dead_peer in &stale_other_peers {
                            prop_assert!(
                                !after.contains_key(dead_peer),
                                "{}: purge victim peer {} was not deleted",
                                ctx,
                                dead_peer
                            );
                        }
                    }

                    // Clear floors only at deletion points authorized by
                    // the state machine. In particular, a lazy Expired
                    // emitted on a refused session is not a deletion.
                    if self_deleted {
                        floor[peer as usize] = None;
                    }
                    if purge_ran {
                        for dead_peer in &stale_other_peers {
                            floor[*dead_peer as usize] = None;
                        }
                    }
                    resync(&store, &mut floor, &ctx)?;
                    prop_assert!(
                        store.iter().count() <= policy.capacity,
                        "{}: capacity exceeded", ctx
                    );
                }
                Op::Restore(peer, level, binding, lr, ls, dt) => {
                    now = (now + i64::from(dt)).clamp(0, i64::MAX);
                    let time = now as u64;
                    let ctx = format!("op {index} Restore peer={peer} t={time}");
                    let pin = Pin {
                        level,
                        binding,
                        last_refreshed: lr,
                        last_suite: ls,
                    };
                    let before = pin_map(&store);
                    let absent = !before.contains_key(&peer);
                    // Spec 7.5 acceptance predicate, independently stated.
                    let spec_accept = !(level > MAX_PQ_LEVEL
                        || (level == 0 && !binding)
                        || lr > time
                        || (absent && before.len() >= policy.capacity));
                    let ok = store.restore(peer, pin, time);
                    prop_assert_eq!(
                        ok, spec_accept,
                        "{}: restore acceptance diverges from spec 7.5", ctx
                    );
                    if ok {
                        // A successful restore writes the record
                        // wholesale: the store must now hold exactly the
                        // Pin that was passed in, nothing else.
                        prop_assert_eq!(
                            pin_map(&store).get(&peer).copied(),
                            Some(pin),
                            "{}: restore reported ok but stored a different record",
                            ctx
                        );
                        // The floor becomes the restored level.
                        floor[peer as usize] = Some(level);
                    } else {
                        // A rejected restore must not touch the store.
                        prop_assert_eq!(
                            pin_map(&store),
                            before,
                            "{}: rejected restore changed the pin map",
                            ctx
                        );
                    }
                    resync(&store, &mut floor, &ctx)?;
                    prop_assert!(
                        store.iter().count() <= policy.capacity,
                        "{}: capacity exceeded", ctx
                    );
                }
                Op::Reset(peer, dt) => {
                    now = (now + i64::from(dt)).clamp(0, i64::MAX);
                    let time = now as u64;
                    let ctx = format!("op {index} Reset peer={peer} t={time}");
                    let before = pin_map(&store);
                    let prior = before.get(&peer).copied();
                    let event = store.reset(&peer, time);
                    if let Some(p) = prior {
                        let e = event.as_ref().unwrap_or_else(|| {
                            panic!("{}: reset of an existing record returned no event", ctx)
                        });
                        prop_assert_eq!(e.peer, peer, "{}: Reset peer", ctx);
                        prop_assert_eq!(e.time, time, "{}: Reset time", ctx);
                        prop_assert!(e.suite.is_none() && !e.binding_verified);
                        if let EventKind::Reset { level, binding } = e.kind {
                            prop_assert_eq!(level, p.level, "{}: Reset.level", ctx);
                            prop_assert_eq!(binding, p.binding, "{}: Reset.binding", ctx);
                        } else {
                            prop_assert!(false, "{}: expected Reset kind", ctx);
                        }
                        let mut want = before.clone();
                        want.remove(&peer);
                        prop_assert_eq!(
                            &pin_map(&store),
                            &want,
                            "{}: reset did not remove exactly its peer record",
                            ctx
                        );
                    } else {
                        prop_assert!(
                            event.is_none(),
                            "{}: reset of an absent peer emitted an event",
                            ctx
                        );
                        prop_assert_eq!(
                            &pin_map(&store),
                            &before,
                            "{}: reset of an absent peer changed the pin map",
                            ctx
                        );
                    }
                    floor[peer as usize] = None;
                    resync(&store, &mut floor, &ctx)?;
                }
                Op::RoundTrip(dt) => {
                    now = (now + i64::from(dt)).clamp(0, i64::MAX);
                    let time = now as u64;
                    let ctx = format!("op {index} RoundTrip t={time}");
                    let exported = pin_map(&store);
                    let mut fresh = PinStore::<u8>::new(policy.clone()).expect("valid policy");
                    for (peer, pin) in &exported {
                        prop_assert!(
                            fresh.restore(*peer, *pin, time.max(pin.last_refreshed)),
                            "{}: round-trip restore refused a live export for peer {}: {:?}",
                            ctx, peer, pin
                        );
                    }
                    prop_assert_eq!(
                        exported,
                        pin_map(&fresh),
                        "{}: export/restore round-trip changed the pin map", ctx
                    );
                }
            }
        }
    }
}
