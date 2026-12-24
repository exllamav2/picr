//! The per-peer learned floor (spec v0.2 §7).
//!
//! This is HSTS for key exchange. For each authenticated peer the store
//! keeps two facts: the highest PQ level that peer has actually run with
//! us, and whether it has ever completed a handshake with its offer bound
//! and verified. A later session below either is a finding. By default a
//! live pinned-peer weakening is refused, while unknown-suite and
//! binding-loss findings are logged; an operator can tune those actions or
//! use a static pin.
//!
//! What counts as evidence is deliberately narrow:
//!
//! * Only sessions whose peer identity the transport authenticated touch
//!   any state. Anything else could be an attacker writing to our store.
//! * Only what actually ran counts, read from the transport, mapped
//!   through the shared registry. A session is evidence if it ran at PQ
//!   level 1 or above, or if its offer binding was verified (even on a
//!   classical suite: a peer that once bound its offer and later shows up
//!   without it is exactly the stripped extension case).
//! * Evidence takes effect immediately. There is no confirmation delay;
//!   v0.2 drafts had one and review showed it let an attacker launder
//!   evidence during the delay (spec §7.2).
//! * A refused session changes nothing.
//!
//! Pin scope is whatever the host uses as `K`. Keying by peer identity
//! alone makes a hybrid proof on one transport a requirement on every
//! transport, which is the point (an attacker cannot escape to a weaker
//! transport) and also the risk (a peer whose transports differ in what
//! they support gets findings). A host that wants per transport pins
//! keys by `(peer, transport)`.
//!
//! Host obligations (spec v0.2 §7.6):
//!
//! * Serialize all calls on one store. A capacity purge can remove
//!   records for other peers, so per-peer locks are insufficient.
//! * Supply a clock that does not go backwards, including across
//!   restarts. Backwards time is treated as no time passing. A clock that
//!   jumps forward expires pins early, and a far future timestamp makes a
//!   pin last until the clock catches up; the store cannot detect either.
//! * Persist pins (see [`PinStore::iter`] and [`PinStore::restore`]) if
//!   protection should survive a restart.
//! * Count ordinary sessions yourself if you want migration statistics.
//!   The store only reports findings and changes to its own state.

use std::collections::HashMap;
use std::hash::Hash;

use crate::nego::VerifiedBinding;
use crate::suite::{MAX_PQ_LEVEL, SuiteId, SuiteRegistry};

/// Seconds on the host's clock.
pub type Time = u64;

/// One day.
pub const DAY: Time = 86_400;

/// What the store does about a finding: only log it, or refuse the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum Action {
    /// Only report the finding.
    Log,
    /// Report the finding and refuse the session.
    Refuse,
}

/// The decision about one session. On `Refuse` the host closes the connection
/// before it sends or accepts application data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum Verdict {
    /// The host may use the connection.
    Accept,
    /// The host must close the connection.
    Refuse,
}

/// The rules of a [`PinStore`]. The default is [`PinPolicy::enforce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinPolicy {
    /// Never accept a session below this PQ level, from anyone. 0 means
    /// no global floor. A violation always refuses.
    pub global_min_pq_level: u8,
    /// A live pin says the peer reached a higher level than this session.
    /// This applies to bound sessions too: a verified binding covers only
    /// the choices its offers list.
    pub on_weakened: Action,
    /// A live pin says the peer has bound its offer before, and this time
    /// it did not.
    pub on_binding_lost: Action,
    /// The transport ran a suite the registry does not know, or could not
    /// report which suite ran. It is treated as level 0 everywhere.
    pub on_unknown_suite: Action,
    /// A pin not refreshed for this long expires.
    pub max_age: Time,
    /// Maximum records held. When full, expired records are purged; live
    /// pins are never evicted, new peers are simply not pinned.
    pub capacity: usize,
}

impl Default for PinPolicy {
    fn default() -> Self {
        PinPolicy {
            global_min_pq_level: 0,
            on_weakened: Action::Refuse,
            on_binding_lost: Action::Log,
            on_unknown_suite: Action::Log,
            max_age: 180 * DAY,
            capacity: 100_000,
        }
    }
}

/// Why a [`PinStore`] cannot use a policy or a static pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `global_min_pq_level` is this level, above [`MAX_PQ_LEVEL`].
    GlobalMinAboveMax(u8),
    /// A static pin has this level, above [`MAX_PQ_LEVEL`].
    StaticPinAboveMax(u8),
    /// `max_age` is 0, so every pin would expire at once.
    ZeroMaxAge,
    /// `capacity` is 0, so the store could not hold a pin.
    ZeroCapacity,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::GlobalMinAboveMax(l) => {
                write!(f, "global_min_pq_level {l} above {MAX_PQ_LEVEL}")
            }
            ConfigError::StaticPinAboveMax(l) => {
                write!(f, "static pin level {l} above {MAX_PQ_LEVEL}")
            }
            ConfigError::ZeroMaxAge => write!(f, "max_age must be above zero"),
            ConfigError::ZeroCapacity => write!(f, "capacity must be above zero"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl PinPolicy {
    /// The enforcing policy. This is exactly the reference default: a live
    /// pinned-peer weakening refuses, while unknown-suite and binding-loss
    /// findings are logged.
    pub fn enforce() -> Self {
        Self::default()
    }

    /// The report-only policy: a live pinned-peer weakening is logged and
    /// accepted instead of refused. Every other field keeps the reference
    /// default, so global floors and static pins still refuse.
    pub fn report_only() -> Self {
        PinPolicy {
            on_weakened: Action::Log,
            ..Self::default()
        }
    }

    /// Check the fields. [`PinStore::new`] does this too.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.global_min_pq_level > MAX_PQ_LEVEL {
            return Err(ConfigError::GlobalMinAboveMax(self.global_min_pq_level));
        }
        if self.max_age == 0 {
            return Err(ConfigError::ZeroMaxAge);
        }
        if self.capacity == 0 {
            return Err(ConfigError::ZeroCapacity);
        }
        Ok(())
    }
}

/// Evidence that the transport authenticated a peer identity when this
/// token was produced.
///
/// The key is private, and construction is explicit about the check.
/// Transport adapter code produces this token with
/// [`AuthenticatedPeer::authenticate_with`] after checking the identity in
/// the transport. The check itself is outside this crate: an adapter that
/// returns true without checking is still a bad adapter. The token keeps
/// the rest of the host from mistaking a dialed peer name for an
/// authenticated identity.
///
/// The token does not carry a transcript or connection freshness marker.
/// It cannot prevent deliberate reuse across connections, so transport
/// adapters should produce it for each connection after authentication.
///
/// ```compile_fail
/// use picr_core::AuthenticatedPeer;
/// // This does not compile outside the crate: the key is private.
/// let peer = AuthenticatedPeer { key: "peer-a" };
/// ```
pub struct AuthenticatedPeer<K> {
    key: K,
}

impl<K> AuthenticatedPeer<K> {
    /// The authenticated peer identity key.
    pub fn key(&self) -> &K {
        &self.key
    }
}

impl<K: Clone> AuthenticatedPeer<K> {
    /// Construct the token when `check` authenticates `key`. The check
    /// should be the transport's own identity verification, such as the
    /// libp2p peer ID to key check. The key is cloned into the token only
    /// after the check passes, so the caller keeps it on both paths.
    pub fn authenticate_with(key: &K, check: impl FnOnce(&K) -> bool) -> Option<Self> {
        if check(key) {
            Some(Self { key: key.clone() })
        } else {
            None
        }
    }
}

/// What the transport and the binding check can prove about one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum SessionEvidence {
    /// The offers were not bound and verified.
    Unbound {
        /// The suite that the transport reported, or `None` if it reported
        /// none for this session. A transport that can never report one is
        /// [`SessionEvidence::Unobservable`].
        suite: Option<SuiteId>,
    },
    /// The recompute-and-compare check passed when the token was
    /// produced. The token carries the suite it confirmed, so this state
    /// cannot pair a binding claim with a missing or unrelated suite.
    Bound(VerifiedBinding),
    /// The transport cannot report what ran for this class of session
    /// (for example a QUIC stack that hides the negotiated group). This
    /// is a statement about the host's transport, not about the peer's
    /// offers: the store counts the session as level 0 for floors, but
    /// it never reads or writes the peer's learned record for it.
    Unobservable,
}

impl SessionEvidence {
    /// The suite this evidence reports, if any.
    pub fn suite(&self) -> Option<SuiteId> {
        match self {
            Self::Unbound { suite } => *suite,
            Self::Bound(binding) => Some(binding.suite()),
            Self::Unobservable => None,
        }
    }

    /// The verified binding, when this session has one.
    pub fn binding(&self) -> Option<&VerifiedBinding> {
        match self {
            Self::Bound(binding) => Some(binding),
            Self::Unbound { .. } | Self::Unobservable => None,
        }
    }
}

/// What the host observed about one completed handshake.
///
/// A session does not say whether the transport authenticated the peer. Use
/// [`PinStore::observe`] with an [`AuthenticatedPeer`] when it did, and
/// [`PinStore::observe_unauthenticated`] when it did not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// When the handshake was completed.
    pub time: Time,
    /// What is known about its key exchange.
    pub evidence: SessionEvidence,
}

impl Session {
    /// Construct a session whose offers were not bound and verified.
    pub fn unbound(time: Time, suite: Option<SuiteId>) -> Self {
        Session {
            time,
            evidence: SessionEvidence::Unbound { suite },
        }
    }

    /// Construct a session from a verified binding token.
    pub fn bound(time: Time, binding: VerifiedBinding) -> Self {
        Session {
            time,
            evidence: SessionEvidence::Bound(binding),
        }
    }

    /// Construct a session the transport cannot report evidence for.
    /// Use this when the transport class never exposes the suite, not
    /// when a session simply reported none.
    pub fn unobservable(time: Time) -> Self {
        Session {
            time,
            evidence: SessionEvidence::Unobservable,
        }
    }

    /// Whether this is a session from [`Session::unobservable`].
    pub fn is_unobservable(&self) -> bool {
        self.evidence == SessionEvidence::Unobservable
    }

    /// The suite this session reports, if any.
    pub fn suite(&self) -> Option<SuiteId> {
        self.evidence.suite()
    }

    /// The verified binding, when this session has one.
    pub fn binding(&self) -> Option<&VerifiedBinding> {
        self.evidence.binding()
    }

    /// Whether this session carries a verified binding.
    pub fn binding_verified(&self) -> bool {
        self.binding().is_some()
    }
}

/// What a session showed that the policy has an answer to. A new finding needs a
/// new version of the specification, so a `match` may list them all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum Finding {
    /// The session is below [`PinPolicy::global_min_pq_level`].
    BelowGlobalFloor {
        /// The level in the policy.
        floor: u8,
        /// The level of the session.
        actual: u8,
    },
    /// The session is below the static pin of the peer.
    BelowStaticPin {
        /// The level of the static pin.
        pinned: u8,
        /// The level of the session.
        actual: u8,
    },
    /// The session is below the level that the store has learned for the
    /// peer.
    SuiteWeakened {
        /// The learned level.
        pinned: u8,
        /// The level of the session.
        actual: u8,
    },
    /// The registry does not know the suite, or the transport did not report
    /// one.
    SuiteUnknown,
    /// The peer has bound its offer before, and this session is unbound.
    BindingLost,
    /// The pin had expired, and this session is below what it said.
    /// Informational: the peer may have genuinely downgraded, or the pin
    /// may have been starved on purpose. Always logged, never refused.
    /// Best effort: if a capacity purge removed the expired record first,
    /// only the purge's `Expired` event remains.
    PostExpiryBelowPrior {
        /// The level of the expired pin.
        prior: u8,
        /// The level of the session.
        actual: u8,
    },
    /// The expired pin said the peer bound its offer, and this session is
    /// unbound. Informational and best effort, like the one above.
    PostExpiryBindingLost,
}

/// What an [`AuditEvent`] reports. A new kind needs a new version of the
/// specification, so a `match` may list them all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums, reason = "a host has to handle every case")]
pub enum EventKind {
    /// The session showed something that the policy has an answer to.
    Finding {
        /// What the session showed.
        finding: Finding,
        /// The answer of the policy.
        action: Action,
    },
    /// The learned level of the peer went up. A new pin starts from 0.
    Raised {
        /// The level until now.
        from: u8,
        /// The level of the session.
        to: u8,
    },
    /// The peer bound its offer. The pin expects that from now on.
    BindingPinned,
    /// The suite that last vouched for the pin's level changed. Audit
    /// only: the session's own suite is the new value, `from` is the
    /// suite the pin had recorded. Never fired for a suite the registry
    /// does not know, and never on a refused session.
    SuiteChanged {
        /// The suite until now.
        from: SuiteId,
    },
    /// The pin was not refreshed for [`PinPolicy::max_age`] and does not
    /// count any more.
    Expired {
        /// The level of the pin.
        level: u8,
        /// Whether the peer had bound its offer.
        binding: bool,
    },
    /// [`PinStore::reset`] removed the pin.
    Reset {
        /// The level of the pin.
        level: u8,
        /// Whether the peer had bound its offer.
        binding: bool,
    },
    /// The store has as many live pins as [`PinPolicy::capacity`] allows, so
    /// this new peer got none.
    StoreFull,
    /// The session's identity was not authenticated, so no per-peer state
    /// was read or written.
    Unauthenticated,
    /// The transport authenticated the peer but cannot report what ran,
    /// so the peer's learned record was not read or written. This is an
    /// observation about the host's transport, not a finding about the
    /// peer.
    TransportUnobserved,
}

/// One audit record. `suite` and `binding_verified` describe the session
/// that triggered it; for store maintenance events (expiry during a
/// purge, reset) they are `None` and `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent<K> {
    /// The peer that the record is about.
    pub peer: K,
    /// When it happened.
    pub time: Time,
    /// The suite that the transport reported, if any.
    pub suite: Option<SuiteId>,
    /// Whether the session had a verified binding.
    pub binding_verified: bool,
    /// What happened.
    pub kind: EventKind,
}

/// The answer of a [`PinStore`] to one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome<K> {
    /// Whether the host may use the connection.
    pub verdict: Verdict,
    /// What the session showed and what it changed, for the audit log.
    pub events: Vec<AuditEvent<K>>,
}

/// A stored record. At least one of `level > 0` or `binding` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    /// Watermark: highest PQ level this peer has run with us.
    pub level: u8,
    /// The peer has completed a handshake with its offer bound and
    /// verified.
    pub binding: bool,
    /// Last session that met the pin's level. Only ever moves forward.
    pub last_refreshed: Time,
    /// The suite that last vouched for the current level: the suite of
    /// the most recent session that created or refreshed the pin. Audit
    /// data, not a security fact: a session at the pin's level can be
    /// attacker-influenced just like the level itself. `None` only on a
    /// record restored without one.
    pub last_suite: Option<SuiteId>,
}

/// What a host has learned about its peers, and its static pins.
///
/// `K` is the identity that the transport authenticates, such as a libp2p
/// peer ID.
#[derive(Clone)]
pub struct PinStore<K> {
    policy: PinPolicy,
    pins: HashMap<K, Pin>,
    static_pins: HashMap<K, u8>,
    /// No stored record can be stale before this time. Kept as a lower
    /// bound (refreshes only move `last_refreshed` forward and removals
    /// only drop records), so `purge` can skip its O(n) scan when the
    /// store is full of live pins. It changes cost, never behavior.
    no_stale_before: Time,
}

fn is_stale(policy: &PinPolicy, p: &Pin, now: Time) -> bool {
    now.saturating_sub(p.last_refreshed) >= policy.max_age
}

/// The earliest time `p` can be stale. Saturates: a record whose expiry
/// would overflow can never be stale, and `Time::MAX` only makes `purge`
/// scan when `now` is `Time::MAX`, which is conservative.
fn stale_at(policy: &PinPolicy, p: &Pin) -> Time {
    p.last_refreshed.saturating_add(policy.max_age)
}

fn event<K: Clone>(peer: &K, s: &Session, kind: EventKind) -> AuditEvent<K> {
    AuditEvent {
        peer: peer.clone(),
        time: s.time,
        suite: s.suite(),
        binding_verified: s.binding_verified(),
        kind,
    }
}

fn maintenance<K: Clone>(peer: &K, now: Time, kind: EventKind) -> AuditEvent<K> {
    AuditEvent {
        peer: peer.clone(),
        time: now,
        suite: None,
        binding_verified: false,
        kind,
    }
}

fn flag<K: Clone>(out: &mut Outcome<K>, peer: &K, s: &Session, finding: Finding, action: Action) {
    if action == Action::Refuse {
        out.verdict = Verdict::Refuse;
    }
    out.events
        .push(event(peer, s, EventKind::Finding { finding, action }));
}

impl<K: Eq + Hash + Clone> PinStore<K> {
    /// An empty store. Fails if the policy is not valid.
    pub fn new(policy: PinPolicy) -> Result<Self, ConfigError> {
        policy.validate()?;
        Ok(PinStore {
            policy,
            pins: HashMap::new(),
            static_pins: HashMap::new(),
            no_stale_before: Time::MAX,
        })
    }

    /// The policy of this store.
    pub fn policy(&self) -> &PinPolicy {
        &self.policy
    }

    /// Operator configuration: this peer must always run at least
    /// `level`. Static pins never expire, are not affected by
    /// [`PinStore::reset`], and a violation always refuses.
    pub fn set_static_pin(&mut self, peer: K, level: u8) -> Result<(), ConfigError> {
        if level > MAX_PQ_LEVEL {
            return Err(ConfigError::StaticPinAboveMax(level));
        }
        self.static_pins.insert(peer, level);
        Ok(())
    }

    /// Remove the static pin of this peer. Its learned pin stays.
    pub fn clear_static_pin(&mut self, peer: &K) {
        self.static_pins.remove(peer);
    }

    /// Process one completed handshake whose peer identity the transport
    /// authenticated. Call before any application data is sent or
    /// accepted, and close the connection on `Refuse`.
    pub fn observe(
        &mut self,
        peer: &AuthenticatedPeer<K>,
        session: &Session,
        registry: &SuiteRegistry,
    ) -> Outcome<K> {
        self.observe_inner(peer.key(), true, session, registry)
    }

    /// Process one completed handshake whose peer identity was not
    /// authenticated. `peer` is only a label for audit events, normally
    /// the identity the host tried to reach. This path applies global
    /// findings and neither reads nor writes per-peer state.
    ///
    /// [`Verdict::Accept`] says nothing about the pins of `peer`. Do not treat
    /// the connection as this peer: an attacker can claim any peer.
    pub fn observe_unauthenticated(
        &mut self,
        peer: &K,
        session: &Session,
        registry: &SuiteRegistry,
    ) -> Outcome<K> {
        self.observe_inner(peer, false, session, registry)
    }

    fn observe_inner(
        &mut self,
        peer: &K,
        authenticated: bool,
        s: &Session,
        reg: &SuiteRegistry,
    ) -> Outcome<K> {
        let now = s.time;
        let mut out = Outcome {
            verdict: Verdict::Accept,
            events: Vec::new(),
        };
        let known = s.suite().and_then(|id| reg.pq_level(id));
        let level = known.unwrap_or(0);
        // A token can only be minted for a suite known to the registry
        // that verified it. Keep the registry check here as well so
        // observing it under a different registry has the old behavior.
        let bound = s.binding_verified() && known.is_some();

        if known.is_none() {
            let action = self.policy.on_unknown_suite;
            flag(&mut out, peer, s, Finding::SuiteUnknown, action);
        }
        let floor = self.policy.global_min_pq_level;
        if level < floor {
            let f = Finding::BelowGlobalFloor {
                floor,
                actual: level,
            };
            flag(&mut out, peer, s, f, Action::Refuse);
        }
        if !authenticated {
            out.events.push(event(peer, s, EventKind::Unauthenticated));
            return out;
        }

        if let Some(&pinned) = self.static_pins.get(peer)
            && level < pinned
        {
            let f = Finding::BelowStaticPin {
                pinned,
                actual: level,
            };
            flag(&mut out, peer, s, f, Action::Refuse);
        }

        // A session the transport cannot observe carries no evidence
        // about this peer. Global findings above still apply (the suite
        // is unknown and floors still refuse), and a static pin is a
        // host-asserted floor the session cannot waive. But nothing was
        // measured, so the learned record is neither read nor written:
        // no weaken or binding-lost finding can be minted, no refresh
        // happens, and lazy expiry is not triggered.
        if s.is_unobservable() {
            out.events
                .push(event(peer, s, EventKind::TransportUnobserved));
            return out;
        }

        // Lazy expiry. A stale record is treated as absent for every check
        // below, and deleted only if this session is accepted, so a refused
        // session changes nothing (rule 4 takes precedence over rule 5).
        let record = self.pins.get(peer).copied();
        let stale = record.is_some_and(|p| is_stale(&self.policy, &p, now));
        if let Some(p) = record {
            if stale {
                let kind = EventKind::Expired {
                    level: p.level,
                    binding: p.binding,
                };
                out.events.push(event(peer, s, kind));
                if level < p.level {
                    let f = Finding::PostExpiryBelowPrior {
                        prior: p.level,
                        actual: level,
                    };
                    flag(&mut out, peer, s, f, Action::Log);
                }
                if p.binding && !bound {
                    flag(
                        &mut out,
                        peer,
                        s,
                        Finding::PostExpiryBindingLost,
                        Action::Log,
                    );
                }
            } else {
                // A bound session is compared against the level too. Its
                // offers may cover only some of the choices (BP-T covers
                // Noise, not the choice between Noise and TLS), so a
                // verified binding cannot show that a lower result was the
                // peers' own choice.
                if level < p.level {
                    let f = Finding::SuiteWeakened {
                        pinned: p.level,
                        actual: level,
                    };
                    flag(&mut out, peer, s, f, self.policy.on_weakened);
                }
                if p.binding && !bound {
                    let action = self.policy.on_binding_lost;
                    flag(&mut out, peer, s, Finding::BindingLost, action);
                }
            }
        }

        if out.verdict == Verdict::Accept {
            if stale {
                self.pins.remove(peer);
            }
            self.learn(peer, s, level, bound, &mut out);
        }
        out
    }

    fn learn(&mut self, peer: &K, s: &Session, level: u8, bound: bool, out: &mut Outcome<K>) {
        let now = s.time;
        if level == 0 && !bound {
            return;
        }
        if !self.pins.contains_key(peer) {
            if self.pins.len() >= self.policy.capacity {
                self.purge(now, &mut out.events);
            }
            if self.pins.len() >= self.policy.capacity {
                out.events.push(event(peer, s, EventKind::StoreFull));
                return;
            }
            let fresh = Pin {
                level: 0,
                binding: false,
                last_refreshed: now,
                last_suite: s.suite(),
            };
            self.no_stale_before = self.no_stale_before.min(stale_at(&self.policy, &fresh));
            self.pins.insert(peer.clone(), fresh);
        }
        let pin = self.pins.get_mut(peer).expect("present or inserted above");

        if level > pin.level {
            let from = pin.level;
            pin.level = level;
            out.events
                .push(event(peer, s, EventKind::Raised { from, to: level }));
        }
        if bound && !pin.binding {
            pin.binding = true;
            out.events.push(event(peer, s, EventKind::BindingPinned));
        }
        if level >= pin.level {
            if pin.last_suite != s.suite() {
                // A pin restored without a last_suite adopts one
                // silently; only a change between known suites is news.
                if let Some(from) = pin.last_suite {
                    out.events
                        .push(event(peer, s, EventKind::SuiteChanged { from }));
                }
                pin.last_suite = s.suite();
            }
            pin.last_refreshed = pin.last_refreshed.max(now);
        }
    }

    /// Remove every stale record.
    fn purge(&mut self, now: Time, events: &mut Vec<AuditEvent<K>>) {
        if now < self.no_stale_before {
            return;
        }
        let policy = &self.policy;
        let mut next = Time::MAX;
        self.pins.retain(|k, p| {
            let stale = is_stale(policy, p, now);
            if stale {
                let kind = EventKind::Expired {
                    level: p.level,
                    binding: p.binding,
                };
                events.push(maintenance(k, now, kind));
            } else {
                next = next.min(stale_at(policy, p));
            }
            !stale
        });
        self.no_stale_before = next;
    }

    /// Operator action: forget everything learned about this peer. Static
    /// pins are configuration and are left alone.
    pub fn reset(&mut self, peer: &K, now: Time) -> Option<AuditEvent<K>> {
        let p = self.pins.remove(peer)?;
        let kind = EventKind::Reset {
            level: p.level,
            binding: p.binding,
        };
        Some(maintenance(peer, now, kind))
    }

    /// The live pin for this peer, if any.
    pub fn pin(&self, peer: &K, now: Time) -> Option<Pin> {
        self.pins
            .get(peer)
            .filter(|p| !is_stale(&self.policy, p, now))
            .copied()
    }

    /// For the dialer, before connecting: the lowest PQ level this peer
    /// may run at without a level finding (`BelowGlobalFloor`,
    /// `BelowStaticPin` or `SuiteWeakened`). A dialer that wants prevention puts
    /// this in its offer's `min_pq_level`, so the handshake itself cannot
    /// settle lower.
    pub fn required_pq_level(&self, peer: &K, now: Time) -> u8 {
        let learned = self.pin(peer, now).map_or(0, |p| p.level);
        let stat = self.static_pins.get(peer).copied().unwrap_or(0);
        self.policy.global_min_pq_level.max(learned).max(stat)
    }

    /// For the dialer, before connecting: whether this peer is expected
    /// to bind its offer. A dialer that wants prevention can skip
    /// transports that cannot carry the binding.
    pub fn binding_expected(&self, peer: &K, now: Time) -> bool {
        self.pin(peer, now).is_some_and(|p| p.binding)
    }

    /// Number of learned pins. Expired ones count until they are removed.
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Whether there are no learned pins.
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// All records, for persistence.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &Pin)> {
        self.pins.iter()
    }

    /// Load a persisted record. Refuses a record `observe` could never
    /// have produced (level above the maximum, neither level nor binding)
    /// or one that would exceed capacity. Beyond that, restoring trusts the
    /// storage it reads from: anyone who can write it can lower pins.
    ///
    /// `last_refreshed` is kept as stored, also when it is ahead of the
    /// host's clock. A host can start before its clock is right, and it must
    /// not lose its pins then. Such a pin lasts until the clock has passed
    /// that time by `max_age`. `reset` removes it earlier.
    pub fn restore(&mut self, peer: K, pin: Pin) -> bool {
        let impossible = pin.level > MAX_PQ_LEVEL || (pin.level == 0 && !pin.binding);
        if impossible {
            return false;
        }
        if !self.pins.contains_key(&peer) && self.pins.len() >= self.policy.capacity {
            return false;
        }
        self.no_stale_before = self.no_stale_before.min(stale_at(&self.policy, &pin));
        self.pins.insert(peer, pin);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group;

    // Otherwise every new peer costs a look at every record.
    #[test]
    fn full_store_is_not_searched_before_a_pin_can_expire() {
        let registry = SuiteRegistry::standard();
        let policy = PinPolicy {
            max_age: 100,
            capacity: 2,
            ..PinPolicy::default()
        };
        let mut store = PinStore::new(policy).unwrap();
        let is_full = |store: &mut PinStore<&str>, peer, time| {
            let peer = AuthenticatedPeer { key: peer };
            let session = Session::unbound(time, Some(group::X25519_MLKEM768));
            let out = store.observe(&peer, &session, &registry);
            out.events.iter().any(|e| e.kind == EventKind::StoreFull)
        };
        assert!(!is_full(&mut store, "a", 0));
        assert!(!is_full(&mut store, "b", 10));
        assert!(!is_full(&mut store, "a", 50));
        // A search finds nothing at 105, and 110 as the next time.
        assert!(is_full(&mut store, "c", 105));
        assert_eq!(store.no_stale_before, 110);
        // With a later time, the store does not even see that b has expired.
        store.no_stale_before = 112;
        assert!(is_full(&mut store, "d", 111));
        assert!(!is_full(&mut store, "e", 112));
    }
}
