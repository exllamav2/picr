//! PICR reference core, v0.2.
//!
//! The state machines are pure logic, with no cryptography and no network
//! I/O. The host transport carries the offers inside its authenticated
//! handshake (a binding profile, spec §6) and runs the actual key exchange.
//! Optional std-only helpers persist a string-keyed pin store atomically to
//! a local file. This crate answers two questions:
//!
//! 1. [`verify_binding`]: did this handshake negotiate what both
//!    authenticated offers say it should have? (per handshake, spec §5)
//! 2. [`PinStore::observe`]: given what this peer has actually run with
//!    us before, is this session weaker, and what should be logged or
//!    refused? (across handshakes, spec §7)
//!
//! Typical host flow, before the first application byte:
//!
//! ```
//! use picr_core::*;
//!
//! let reg = SuiteRegistry::standard();
//! let init = Offer::new(0, vec![group::X25519_MLKEM768, group::X25519]);
//! let resp = Offer::new(0, vec![group::X25519_MLKEM768, group::X25519]);
//!
//! // Transport negotiated the hybrid: matches what the offers imply.
//! let binding = verify_binding(&init, &resp, group::X25519_MLKEM768, &reg).unwrap();
//!
//! // Feed what actually ran to the pin store, keyed by peer identity.
//! // The true in this example stands in for the transport identity check.
//! let mut pins = PinStore::new(PinPolicy::default()).unwrap();
//! let key = "peer-a";
//! let peer = AuthenticatedPeer::authenticate_with(&key, |_| true).unwrap();
//! let session = Session::bound(1_000, binding);
//! let out = pins.observe(&peer, &session, &reg);
//! assert_eq!(out.verdict, Verdict::Accept);
//! assert_eq!(pins.required_pq_level(&"peer-a", 2_000), 3);
//!
//! // Later, an attacker strips the hybrid and the peers settle on X25519.
//! // This is a new connection, so the transport produces a new identity token.
//! let peer = AuthenticatedPeer::authenticate_with(&key, |_| true).unwrap();
//! let stripped = Session::unbound(5_000, Some(group::X25519));
//! let out = pins.observe(&peer, &stripped, &reg);
//! assert!(out.events.iter().any(|e| matches!(
//!     e.kind,
//!     EventKind::Finding { finding: Finding::SuiteWeakened { pinned: 3, actual: 0 }, .. }
//! )));
//! ```

#![warn(missing_docs)]
// An error type that another release may extend is #[non_exhaustive].
#![warn(clippy::exhaustive_enums)]

pub mod nego;
pub mod offer;
pub mod persist;
pub mod pin;
pub mod suite;

pub use nego::{
    NegoError, Role, VerifiedBinding, expected, verify, verify_as, verify_binding,
    verify_binding_as,
};
pub use offer::{MAX_SUITES, Offer, OfferError, PICR_VERSION};
pub use persist::{
    MAX_PIN_SNAPSHOT_BYTES, MAX_PIN_SNAPSHOT_KEY_BYTES, PIN_SNAPSHOT_VERSION, PinSnapshotStamp,
    PinStoreEncodeError, PinStoreLoadError, PinStoreLoadReport, PinStoreSaveError, create_pin_file,
    load_pins, save_pins,
};
pub use pin::{
    Action, AuditEvent, AuthenticatedPeer, ConfigError, DAY, EventKind, Finding, Outcome, Pin,
    PinPolicy, PinStore, Session, SessionEvidence, Time, Verdict,
};
pub use suite::{
    MAX_PQ_LEVEL, RegistryError, STANDARD_REGISTRY_VERSION, SuiteId, SuiteInfo, SuiteRegistry,
    group,
};
