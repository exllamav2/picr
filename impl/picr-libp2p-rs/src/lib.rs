//! PICR learned-floor integration for rust-libp2p security upgrades.
//!
//! This crate implements the cross-session half of PICR for TCP-style
//! libp2p security upgrades. The wrapper runs after Noise or TLS has
//! authenticated the peer and before the muxer receives the stream. It
//! records what ran in a shared `PinStore<PeerId>` and fails the upgrade
//! when the store returns `Refuse`.
//!
//! [`Behaviour`] judges the connections of a swarm that no wrapper has judged,
//! for example because the program has forgotten to wrap a security protocol.
//!
//! No current rust-libp2p release carries PICR offers in its security
//! handshake, so every session is observed as `Session::unbound`. The
//! per-handshake PICR check needs upstream libp2p-noise changes and is
//! deliberately not emulated here.
//!
//! `security_config` adds the experimental negotiation check of
//! `spec/bp-c-libp2p.md`. Two peers that run it compare their security
//! protocols inside the secured channel, which also covers their first
//! connection.

#![warn(missing_docs)]
// An error type that another release may extend is #[non_exhaustive].
#![warn(clippy::exhaustive_enums)]

mod behaviour;
pub mod bp_t_noise;
mod error;
mod evidence;
mod guard;
mod marks;
mod negotiation;
mod quic;
mod security;
mod transport;

mod upgrade;

pub use picr_core;
#[doc(inline)]
pub use picr_core::create_pin_file;

pub use behaviour::Behaviour;
pub use error::{GuardError, RefusedError};
pub use evidence::{GuardedConnection, GuardedStream, StreamEvidence};
pub use guard::{
    DEFAULT_AUDIT_CAPACITY, DialAdvice, Guard, GuardId, GuardStats, PinFileOpenError,
    PinFileStatus, ProtocolSuite, SuiteReport, default_protocol_suite,
};
pub use negotiation::{CheckedStream, NegotiationError, NegotiationErrorKind};
pub use quic::{QuicOutput, quic_transport};
pub use transport::self_securing_transport;

pub use security::{
    CheckedSecurity, CheckedSecurityError, ProtocolListError, SecurityConfigError, SecurityPair,
    security_config,
};
pub use upgrade::{GuardedSecurity, noise_config, tls_config};
