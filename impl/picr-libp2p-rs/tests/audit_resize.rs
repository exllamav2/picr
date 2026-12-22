use libp2p::PeerId;
use picr_core::{EventKind, PinPolicy};
use picr_libp2p::PicrHandle;

#[test]
fn lowering_audit_capacity_keeps_only_the_newest_events() {
    let handle = PicrHandle::new(PinPolicy::default()).unwrap();
    let first = PeerId::random();
    let second = PeerId::random();
    handle.observe_unknown_suite(&first);
    let other = handle.clone().with_audit_capacity(1);
    let newest = other.observe_unknown_suite(&second);
    assert_eq!(handle.stats().accepted, 2);
    assert_eq!(handle.drain_events(), newest.events[1..]);
    assert_eq!(other.dropped_events(), 3);
}

#[test]
fn lowering_audit_capacity_to_zero_discards_the_backlog() {
    let handle = PicrHandle::new(PinPolicy::default()).unwrap();
    let first = handle.observe_unknown_suite(&PeerId::random());
    assert_eq!(first.events[1].kind, EventKind::TransportUnobserved);
    let other = handle.clone().with_audit_capacity(0);
    assert!(handle.drain_events().is_empty());
    assert_eq!(other.dropped_events(), 2);
    assert_eq!(other.stats().transport_unobserved, 1);
}
