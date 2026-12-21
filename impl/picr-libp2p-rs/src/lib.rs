//! PICR learned-floor integration for rust-libp2p security upgrades.
//!
//! This crate implements the cross-session half of PICR for TCP-style
//! libp2p security upgrades. The wrapper runs after Noise or TLS has
//! authenticated the peer and before the muxer receives the stream. It
//! records what ran in a shared `PinStore<PeerId>` and fails the upgrade
//! when the store returns `Refuse`.
//!
//! No current rust-libp2p release carries PICR offers in its security
//! handshake, so every session is observed as `Session::unbound`. The
//! per-handshake PICR check needs upstream libp2p-noise changes and is
//! deliberately not emulated here.

pub mod bp_t_noise;
mod evidence;
mod handle;
mod quic;
mod upgrade;

pub use picr_core;

pub use evidence::SessionEvidence;
pub use handle::{
    DEFAULT_AUDIT_CAPACITY, DialAdvice, GuardStats, PicrHandle, ProtocolSuite,
    default_protocol_suite,
};
pub use quic::{QuicOutput, QuicTransportError, quic_transport};
pub use upgrade::{PicrError, PicrSecurity, noise_config, tls_config};
