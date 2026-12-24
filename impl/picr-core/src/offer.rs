//! The `PicrOffer` record and its canonical encoding (spec v0.2 §4).
//!
//! v0.2 offer: a version, a minimum PQ level, and the suites in
//! preference order. v0.1's `rank_policy_id`, `capabilities`,
//! `policy_epoch` and `nonce` are gone: ranking is the offer order,
//! floors are attributes from the shared registry, and freshness comes
//! from the transcript the offer is bound into (binding profile), not
//! from fields inside it.
//!
//! Encoding, all integers big-endian:
//!
//! ```text
//! u16 picr_version
//! u8  min_pq_level
//! u8  n_suites            (1 to MAX_SUITES)
//! n_suites x u16 suite id (preference order, never sorted)
//! ```
//!
//! Every field is fixed width or length prefixed, lengths are checked
//! before they are written, and decoding rejects trailing bytes, so the
//! encoding is injective (vector V11).

use crate::suite::{MAX_PQ_LEVEL, SuiteId};

/// The PICR version that this crate writes and accepts.
pub const PICR_VERSION: u16 = 2;

/// Upper bound on suites in one offer. Real deployments offer a handful;
/// the bound keeps decoding cheap and the length prefix unambiguous.
pub const MAX_SUITES: usize = 64;

/// What one peer offers for a handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// [`PICR_VERSION`] in every valid offer.
    pub picr_version: u16,
    /// This peer will not accept a suite below this PQ level (0 to 5).
    pub min_pq_level: u8,
    /// Preference order, most preferred first.
    pub suites: Vec<SuiteId>,
}

/// Why an offer is not valid.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OfferError {
    /// The input ends before the offer does.
    Truncated,
    /// Bytes follow the last suite.
    TrailingBytes,
    /// The offer has this version instead of [`PICR_VERSION`].
    UnsupportedVersion(u16),
    /// The offer lists no suite.
    NoSuites,
    /// The offer lists this many suites, more than [`MAX_SUITES`].
    TooManySuites(usize),
    /// The offer lists this suite twice.
    DuplicateSuite(SuiteId),
    /// The minimum PQ level is this one, above [`MAX_PQ_LEVEL`].
    MinPqLevelOutOfRange(u8),
}

impl Offer {
    /// An offer of the current version. [`Offer::validate`] and
    /// [`Offer::encode`] check it, this function does not.
    pub fn new(min_pq_level: u8, suites: Vec<SuiteId>) -> Self {
        Offer {
            picr_version: PICR_VERSION,
            min_pq_level,
            suites,
        }
    }

    /// Encode. Fails instead of truncating when the offer is outside the
    /// valid domain.
    pub fn encode(&self) -> Result<Vec<u8>, OfferError> {
        self.validate()?;
        let mut out = Vec::with_capacity(4 + 2 * self.suites.len());
        out.extend_from_slice(&self.picr_version.to_be_bytes());
        out.push(self.min_pq_level);
        // validate() bounds the count to MAX_SUITES, which fits in u8.
        out.push(self.suites.len() as u8);
        for s in &self.suites {
            out.extend_from_slice(&s.to_be_bytes());
        }
        Ok(out)
    }

    /// Strict decode followed by `validate`. A failure here is a
    /// present-but-malformed binding and aborts in every policy mode (R4).
    pub fn decode(buf: &[u8]) -> Result<Offer, OfferError> {
        let mut r = Reader { buf, pos: 0 };
        let picr_version = r.u16()?;
        let min_pq_level = r.u8()?;
        let n = r.u8()? as usize;
        if n > MAX_SUITES {
            return Err(OfferError::TooManySuites(n));
        }
        let mut suites = Vec::with_capacity(n);
        for _ in 0..n {
            suites.push(r.u16()?);
        }
        if r.pos != buf.len() {
            return Err(OfferError::TrailingBytes);
        }
        let offer = Offer {
            picr_version,
            min_pq_level,
            suites,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Structural checks. Unknown suite ids are allowed: a newer peer may
    /// offer suites an older one has never heard of, and those simply
    /// never match (spec v0.2 §5).
    pub fn validate(&self) -> Result<(), OfferError> {
        if self.picr_version != PICR_VERSION {
            return Err(OfferError::UnsupportedVersion(self.picr_version));
        }
        if self.min_pq_level > MAX_PQ_LEVEL {
            return Err(OfferError::MinPqLevelOutOfRange(self.min_pq_level));
        }
        if self.suites.is_empty() {
            return Err(OfferError::NoSuites);
        }
        if self.suites.len() > MAX_SUITES {
            return Err(OfferError::TooManySuites(self.suites.len()));
        }
        for (i, s) in self.suites.iter().enumerate() {
            if self.suites[..i].contains(s) {
                return Err(OfferError::DuplicateSuite(*s));
            }
        }
        Ok(())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], OfferError> {
        let end = self.pos.checked_add(n).ok_or(OfferError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(OfferError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, OfferError> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, OfferError> {
        Ok(u16::from_be_bytes(self.bytes(2)?.try_into().unwrap()))
    }
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OfferError::Truncated => write!(f, "offer truncated"),
            OfferError::TrailingBytes => write!(f, "trailing bytes after offer"),
            OfferError::UnsupportedVersion(v) => write!(f, "unsupported PICR version {v}"),
            OfferError::NoSuites => write!(f, "offer lists no suites"),
            OfferError::TooManySuites(n) => {
                write!(f, "offer lists {n} suites, more than {MAX_SUITES}")
            }
            OfferError::DuplicateSuite(s) => write!(f, "suite {s:#06x} listed twice"),
            OfferError::MinPqLevelOutOfRange(l) => {
                write!(f, "min_pq_level {l} above {MAX_PQ_LEVEL}")
            }
        }
    }
}

impl std::error::Error for OfferError {}
