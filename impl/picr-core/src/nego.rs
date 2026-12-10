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

#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Check the transport's actual choice against `expected`. Returns the
/// verified suite on success.
///
/// Arguments are always (initiator's offer, responder's offer), whichever
/// side calls it. Hosts should normally call [`verify_as`], which takes
/// the local role and orders them correctly.
pub fn verify(
    i: &Offer,
    r: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<SuiteId, NegoError> {
    let e = expected(i, r, reg)?;
    if e == actual {
        Ok(e)
    } else {
        Err(NegoError::Mismatch {
            expected: e,
            actual,
        })
    }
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
pub enum Role {
    Initiator,
    Responder,
}

/// [`verify`] from one side's point of view. Takes this host's own offer
/// and the peer's, and puts them in initiator, responder order. Prefer
/// this to calling `verify` directly: passing `(mine, theirs)` to
/// `verify` on both sides makes the two peers check different things.
pub fn verify_as(
    role: Role,
    local: &Offer,
    remote: &Offer,
    actual: SuiteId,
    reg: &SuiteRegistry,
) -> Result<SuiteId, NegoError> {
    match role {
        Role::Initiator => verify(local, remote, actual, reg),
        Role::Responder => verify(remote, local, actual, reg),
    }
}
