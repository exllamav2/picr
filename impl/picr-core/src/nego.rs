//! The recompute-and-compare check (spec v0.2 §5).
//!
//! Both peers hold both authenticated offers, compute `expected`, and
//! abort before sending anything they would regret if the suite the
//! transport actually negotiated differs. Nothing here is transmitted.
//!
//! `expected` depends only on the two offers and the shared suite
//! registry, so both peers compute the same answer. Unknown suites are
//! skipped. That is safe only because a host never offers a suite its
//! own registry does not know (check with
//! [`crate::SuiteRegistry::check_own_offer`]): then any suite in both
//! offers is known to both registries, with the same attributes since
//! the table is shared. A host that breaks the rule can abort honest
//! handshakes during a registry rollout.

use crate::offer::{Offer, OfferError};
use crate::suite::{SuiteId, SuiteRegistry};

/// Evidence that the recompute-and-compare check passed when this token
/// was produced.
///
/// There is no public constructor. The only public way to obtain this
/// token is [`verify_binding`] or [`verify_binding_as`], and both return
/// it only after the check succeeds. The suite inside is therefore the
/// suite the check confirmed, not a separate host claim.
///
/// The token does not carry a transcript or connection freshness marker.
/// It prevents accidentally writing a binding flag without running the
/// check. It cannot prevent deliberate reuse across connections, so hosts
/// must use the token returned by the check for the connection being
/// observed.
///
/// ```compile_fail
/// use picr_core::VerifiedBinding;
/// // This does not compile outside the crate: the fields are private.
/// let token = VerifiedBinding { suite: 0x001d, picr_version: 2 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBinding {
    suite: SuiteId,
    picr_version: u16,
}

impl VerifiedBinding {
    /// The suite the check confirmed.
    pub fn suite(&self) -> SuiteId {
        self.suite
    }

    /// The PICR version in the verified offers.
    pub fn picr_version(&self) -> u16 {
        self.picr_version
    }
}

/// Why [`expected`] or [`verify_binding`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegoError {
    InitiatorMalformed(OfferError),
    ResponderMalformed(OfferError),
    /// No suite is in both offers and at or above both minimum PQ levels.
    NoMutualSuite,
    /// The transport negotiated something other than `expected`.
    Mismatch {
        expected: SuiteId,
        actual: SuiteId,
    },
}

/// The suite negotiation must produce absent an attacker: the first
/// suite in the initiator's order that the responder also offered and
/// whose PQ level meets both peers' minimum.
pub fn expected(i: &Offer, r: &Offer, reg: &SuiteRegistry) -> Result<SuiteId, NegoError> {
    i.validate().map_err(NegoError::InitiatorMalformed)?;
    r.validate().map_err(NegoError::ResponderMalformed)?;
    let floor = i.min_pq_level.max(r.min_pq_level);
    i.suites
        .iter()
        .copied()
        .find(|&s| r.suites.contains(&s) && reg.pq_level(s).is_some_and(|l| l >= floor))
        .ok_or(NegoError::NoMutualSuite)
}

/// Check the transport's actual choice against `expected` and return
/// proof of the verified binding on success.
///
/// Arguments are always (initiator's offer, responder's offer), whichever
/// side calls it. Hosts should normally call [`verify_binding_as`], which
/// takes the local role and orders them correctly.
pub fn verify_binding(
    i: &Offer,
    r: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<VerifiedBinding, NegoError> {
    let e = expected(i, r, reg)?;
    if e == actual {
        Ok(VerifiedBinding {
            suite: e,
            picr_version: i.picr_version,
        })
    } else {
        Err(NegoError::Mismatch {
            expected: e,
            actual,
        })
    }
}

/// Check the transport's actual choice against `expected`. Returns the
/// verified suite on success.
///
/// Arguments are always (initiator's offer, responder's offer), whichever
/// side calls it. Hosts should normally call [`verify_as`], which takes
/// the local role and orders them correctly. When the result will be fed
/// to a [`crate::PinStore`], call [`verify_binding_as`] instead and keep
/// its token.
pub fn verify(
    i: &Offer,
    r: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<SuiteId, NegoError> {
    verify_binding(i, r, actual, reg).map(|binding| binding.suite())
}

impl std::fmt::Display for NegoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NegoError::InitiatorMalformed(e) => write!(f, "initiator offer malformed: {e}"),
            NegoError::ResponderMalformed(e) => write!(f, "responder offer malformed: {e}"),
            NegoError::NoMutualSuite => write!(f, "no mutual suite meets both floors"),
            NegoError::Mismatch { expected, actual } => write!(
                f,
                "negotiated {actual:#06x} but the offers imply {expected:#06x}"
            ),
        }
    }
}

impl std::error::Error for NegoError {}

/// Which side of the handshake this host played.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum Role {
    Initiator,
    Responder,
}

/// [`verify_binding`] from one side's point of view. Takes this host's
/// own offer and the peer's, and puts them in initiator, responder order.
/// Prefer this to calling `verify_binding` directly: passing
/// `(mine, theirs)` on both sides makes the two peers check different
/// things.
pub fn verify_binding_as(
    role: Role,
    local: &Offer,
    remote: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<VerifiedBinding, NegoError> {
    match role {
        Role::Initiator => verify_binding(local, remote, actual, reg),
        Role::Responder => verify_binding(remote, local, actual, reg),
    }
}

/// [`verify`] from one side's point of view. Takes this host's own offer
/// and the peer's, and puts them in initiator, responder order. Prefer
/// this to calling `verify` directly: passing `(mine, theirs)` to
/// `verify` on both sides makes the two peers check different things.
/// When the result will be fed to a [`crate::PinStore`], call
/// [`verify_binding_as`] instead and keep its token.
pub fn verify_as(
    role: Role,
    local: &Offer,
    remote: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<SuiteId, NegoError> {
    verify_binding_as(role, local, remote, actual, reg).map(|binding| binding.suite())
}
