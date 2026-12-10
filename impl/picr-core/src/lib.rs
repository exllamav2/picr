//! PICR reference core, v0.2.
//!
//! Pure logic, no cryptography and no I/O. The host transport carries
//! the offers inside its authenticated handshake (a binding profile,
//! spec §6) and runs the actual key exchange. This crate answers two
//! questions:
//!
//! 1. [`verify`]: did this handshake negotiate what both authenticated
//!    offers say it should have? (per handshake, spec §5)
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
//! let suite = verify(&init, &resp, group::X25519_MLKEM768, &reg).unwrap();
//!
//! // Feed what actually ran to the pin store, keyed by peer identity.
//! let mut pins = PinStore::new(PinPolicy::default()).unwrap();
//! let session = Session {
//!     time: 1_000,
//!     identity_authenticated: true,
//!     suite: Some(suite),
//!     binding_verified: true,
//! };
//! let out = pins.observe(&"peer-a", &session, &reg);
//! assert_eq!(out.verdict, Verdict::Accept);
//! assert_eq!(pins.required_pq_level(&"peer-a", 2_000), 3);
//!
//! // Later, an attacker strips the hybrid and the peers settle on X25519.
//! let stripped = Session { time: 5_000, suite: Some(group::X25519), binding_verified: false, ..session };
//! let out = pins.observe(&"peer-a", &stripped, &reg);
//! assert!(out.events.iter().any(|e| matches!(
//!     e.kind,
//!     EventKind::Finding { finding: Finding::SuiteWeakened { pinned: 3, actual: 0 }, .. }
//! )));
//! ```

pub mod nego;
pub mod offer;
pub mod pin;
pub mod suite;

pub use nego::{NegoError, Role, expected, verify, verify_as};
pub use offer::{MAX_SUITES, Offer, OfferError, PICR_VERSION};
pub use pin::{
    Action, AuditEvent, ConfigError, DAY, EventKind, Finding, Outcome, Pin, PinPolicy, PinStore,
    Session, Time, Verdict,
};
pub use suite::{
    MAX_PQ_LEVEL, RegistryError, STANDARD_REGISTRY_VERSION, SuiteId, SuiteInfo, SuiteRegistry,
    group,
};
