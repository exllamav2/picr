//! Suite identifiers and the suite registry (spec v0.2 §3).
//!
//! A suite id is a codepoint in one shared table, like a TLS named
//! group. Its security attributes are properties of the suite, not of
//! anyone's preference order, so two peers can never disagree about how
//! strong a suite is. Preference is expressed only by the order of a
//! peer's offer.

/// Opaque suite identifier. Per threat T5 a suite id commits to its
/// parameter sizes, so two strengths never share an id.
pub type SuiteId = u16;

/// Highest meaningful PQ level (NIST security categories 1 to 5).
pub const MAX_PQ_LEVEL: u8 = 5;

/// Security attributes of a suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SuiteInfo {
    /// NIST security category of the post-quantum key exchange component,
    /// 1 to 5, or 0 if the suite has none (classical only). This is the
    /// attribute floors and pins are expressed in: it is what decides
    /// whether recorded traffic survives a future quantum attacker.
    pub pq_level: u8,
    /// Whether the suite also has a classical key exchange component
    /// (hybrid). Recorded for audit; floors do not depend on it (spec v0.2
    /// §11 Q1 explains why).
    pub hybrid: bool,
}

impl SuiteInfo {
    /// A suite without a post-quantum component.
    pub const fn classical() -> Self {
        SuiteInfo {
            pq_level: 0,
            hybrid: false,
        }
    }

    /// A suite with a classical component and a post-quantum one of this
    /// level.
    pub const fn hybrid(pq_level: u8) -> Self {
        SuiteInfo {
            pq_level,
            hybrid: true,
        }
    }

    /// A suite with only a post-quantum component, of this level.
    pub const fn pq_only(pq_level: u8) -> Self {
        SuiteInfo {
            pq_level,
            hybrid: false,
        }
    }
}

/// The shared codepoint table. Every deployment that talks to another
/// must agree on it; it is append-only and an id is never reassigned.
#[derive(Clone, Debug, Default)]
pub struct SuiteRegistry {
    suites: Vec<(SuiteId, SuiteInfo)>,
}

impl SuiteRegistry {
    /// Rejects a duplicate id or a `pq_level` above `MAX_PQ_LEVEL`, since
    /// either makes the table meaningless.
    pub fn try_new(suites: Vec<(SuiteId, SuiteInfo)>) -> Result<Self, RegistryError> {
        for (i, (s, info)) in suites.iter().enumerate() {
            if suites[..i].iter().any(|(t, _)| t == s) {
                return Err(RegistryError::DuplicateSuite(*s));
            }
            if info.pq_level > MAX_PQ_LEVEL {
                return Err(RegistryError::LevelAboveMax(*s, info.pq_level));
            }
        }
        Ok(SuiteRegistry { suites })
    }

    /// Like [`SuiteRegistry::try_new`], for tables written in code. Panics
    /// on the same errors.
    pub fn new(suites: Vec<(SuiteId, SuiteInfo)>) -> Self {
        match SuiteRegistry::try_new(suites) {
            Ok(r) => r,
            Err(e) => panic!("{e}"),
        }
    }

    /// The attributes of a suite, or `None` if this registry does not know
    /// it.
    pub fn get(&self, suite: SuiteId) -> Option<SuiteInfo> {
        self.suites
            .iter()
            .find(|(id, _)| *id == suite)
            .map(|(_, info)| *info)
    }

    /// The PQ level of a suite, or `None` if this registry does not know it.
    /// Unknown is never treated as strong.
    pub fn pq_level(&self, suite: SuiteId) -> Option<u8> {
        self.get(suite).map(|info| info.pq_level)
    }

    /// Check an offer this host is about to send. A host MUST NOT offer
    /// a suite its own registry does not know (spec v0.2 §5); that rule
    /// is what makes both peers compute the same `expected`. Returns the
    /// first unknown suite on failure.
    pub fn check_own_offer(&self, suites: &[SuiteId]) -> Result<(), SuiteId> {
        match suites.iter().find(|s| self.get(**s).is_none()) {
            Some(s) => Err(*s),
            None => Ok(()),
        }
    }

    /// This table without the given suites, for a host that withdraws
    /// them. Take them out of the offer as well:
    /// [`SuiteRegistry::check_own_offer`] rejects them from then on. A
    /// suite that this registry does not have is an error, because a
    /// wrong id would leave the suite in use.
    pub fn without(&self, suites: &[SuiteId]) -> Result<Self, RegistryError> {
        self.check_own_offer(suites)
            .map_err(RegistryError::UnknownSuite)?;
        let mut rest = self.clone();
        rest.suites.retain(|(s, _)| !suites.contains(s));
        Ok(rest)
    }
}

/// Codepoints from the IANA TLS Supported Groups registry. PICR v0.2
/// reuses that registry instead of inventing one: it already exists, its
/// assignments are public and never reassigned, and every libp2p
/// security transport needs some name for its key exchange anyway. A
/// suite id therefore names the key exchange; symmetric primitives are
/// fixed by the transport's protocol id (spec v0.2 §3).
pub mod group {
    use super::SuiteId;

    /// NIST P-256.
    pub const SECP256R1: SuiteId = 0x0017;
    /// NIST P-384.
    pub const SECP384R1: SuiteId = 0x0018;
    /// NIST P-521.
    pub const SECP521R1: SuiteId = 0x0019;
    /// X25519.
    pub const X25519: SuiteId = 0x001d;
    /// X448.
    pub const X448: SuiteId = 0x001e;
    /// ML-KEM-512 without a classical component.
    pub const MLKEM512: SuiteId = 0x0200;
    /// ML-KEM-768 without a classical component.
    pub const MLKEM768: SuiteId = 0x0201;
    /// ML-KEM-1024 without a classical component.
    pub const MLKEM1024: SuiteId = 0x0202;
    /// NIST P-256 and ML-KEM-768.
    pub const SECP256R1_MLKEM768: SuiteId = 0x11eb;
    /// X25519 and ML-KEM-768.
    pub const X25519_MLKEM768: SuiteId = 0x11ec;
    /// NIST P-384 and ML-KEM-1024.
    pub const SECP384R1_MLKEM1024: SuiteId = 0x11ed;
    /// NIST P-256 and ML-KEM-512.
    pub const SECP256R1_MLKEM512: SuiteId = 0x11e9;
    /// ML-KEM-512 and X25519.
    pub const MLKEM512_X25519: SuiteId = 0x11ea;
    /// curveSM2 and ML-KEM-768.
    pub const CURVESM2_MLKEM768: SuiteId = 0x11ee;
    /// ML-KEM-1024 and X448.
    pub const MLKEM1024_X448: SuiteId = 0x11ef;
    /// Start of the range TLS reserves for private use (0xfe00 to
    /// 0xfeff). For experiments that have no assigned codepoint, such as
    /// a round 3 Kyber build. Never use these between organisations.
    pub const PRIVATE_USE_START: SuiteId = 0xfe00;
    /// End of that range. It is part of the range.
    pub const PRIVATE_USE_END: SuiteId = 0xfeff;
}

/// Version of [`SuiteRegistry::standard`]. Bumped whenever an entry is
/// added. Entries are never changed or removed. A host withdraws a suite
/// in its own configuration ([`SuiteRegistry::without`]), not here (spec
/// v0.2 §11 Q4).
pub const STANDARD_REGISTRY_VERSION: u16 = 2;

impl SuiteRegistry {
    /// The standard table: every assigned TLS group PICR knows, with the
    /// NIST category of its ML-KEM component (512 is 1, 768 is 3, 1024 is
    /// 5). Hosts should start from this and only add private use entries.
    pub fn standard() -> Self {
        use group::*;
        SuiteRegistry::new(vec![
            (SECP256R1, SuiteInfo::classical()),
            (SECP384R1, SuiteInfo::classical()),
            (SECP521R1, SuiteInfo::classical()),
            (X25519, SuiteInfo::classical()),
            (X448, SuiteInfo::classical()),
            (MLKEM512, SuiteInfo::pq_only(1)),
            (MLKEM768, SuiteInfo::pq_only(3)),
            (MLKEM1024, SuiteInfo::pq_only(5)),
            (SECP256R1_MLKEM768, SuiteInfo::hybrid(3)),
            (X25519_MLKEM768, SuiteInfo::hybrid(3)),
            (SECP384R1_MLKEM1024, SuiteInfo::hybrid(5)),
            (SECP256R1_MLKEM512, SuiteInfo::hybrid(1)),
            (MLKEM512_X25519, SuiteInfo::hybrid(1)),
            (CURVESM2_MLKEM768, SuiteInfo::hybrid(3)),
            (MLKEM1024_X448, SuiteInfo::hybrid(5)),
        ])
    }

    /// The standard table plus extra entries: private use codepoints for
    /// experiments, or assigned groups the standard table does not list
    /// yet. An extra entry may not redefine a standard one.
    pub fn standard_with(extra: Vec<(SuiteId, SuiteInfo)>) -> Result<Self, RegistryError> {
        let mut all = SuiteRegistry::standard().suites;
        all.extend(extra);
        SuiteRegistry::try_new(all)
    }
}

/// Why a suite table is not valid, or why a suite cannot be taken out of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// The table has this suite twice.
    DuplicateSuite(SuiteId),
    /// This suite has this `pq_level`, above [`MAX_PQ_LEVEL`].
    LevelAboveMax(SuiteId, u8),
    /// Returned by [`SuiteRegistry::without`] for the first suite that
    /// the registry does not have.
    UnknownSuite(SuiteId),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::DuplicateSuite(s) => write!(f, "duplicate suite id {s:#06x}"),
            RegistryError::LevelAboveMax(s, l) => {
                write!(f, "suite {s:#06x} has pq_level {l} > {MAX_PQ_LEVEL}")
            }
            RegistryError::UnknownSuite(s) => write!(f, "suite {s:#06x} is not in registry"),
        }
    }
}

impl std::error::Error for RegistryError {}
