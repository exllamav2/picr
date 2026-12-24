use libp2p::PeerId;
use picr_core::{EventKind, PinPolicy};
use picr_libp2p::Guard;

#[test]
fn lowering_audit_capacity_keeps_only_the_newest_events() {
    let guard = Guard::new(PinPolicy::default()).unwrap();
    let first = PeerId::random();
    let second = PeerId::random();
    guard.observe_unobservable(&first);
    let other = guard.clone().with_audit_capacity(1);
    let newest = other.observe_unobservable(&second);
    assert_eq!(guard.stats().accepted, 2);
    assert_eq!(guard.drain_events(), newest.events[1..]);
    assert_eq!(other.dropped_events(), 3);
}

#[test]
fn lowering_audit_capacity_to_zero_discards_the_backlog() {
    let guard = Guard::new(PinPolicy::default()).unwrap();
    let first = guard.observe_unobservable(&PeerId::random());
    assert_eq!(first.events[1].kind, EventKind::TransportUnobserved);
    let other = guard.clone().with_audit_capacity(0);
    assert!(guard.drain_events().is_empty());
    assert_eq!(other.dropped_events(), 2);
    assert_eq!(other.stats().transport_unobserved, 1);
}
