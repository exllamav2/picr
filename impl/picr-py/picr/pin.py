"""The per-peer learned floor (spec v0.2 section 7).

This is HSTS for key exchange. For each authenticated peer the store
keeps two facts: the highest PQ level that peer has actually run with
us, and whether it has ever completed a handshake with its offer bound
and verified. A later session below either is a finding. By default a
live pinned-peer weakening is refused, while unknown-suite and
binding-loss findings are logged; an operator can tune those actions or
use a static pin.

What counts as evidence is deliberately narrow:

* Only sessions whose peer identity the transport authenticated touch
  any state. Anything else could be an attacker writing to our store.
* Only what actually ran counts, read from the transport, mapped
  through the shared registry. A session is evidence if it ran at PQ
  level 1 or above, or if its offer binding was verified (even on a
  classical suite: a peer that once bound its offer and later shows up
  without it is exactly the stripped extension case).
* Evidence takes effect immediately. There is no confirmation delay;
  v0.2 drafts had one and review showed it let an attacker launder
  evidence during the delay (spec section 7.2).
* A refused session changes nothing.

Pin scope is whatever the host uses as the key. Keying by peer identity
alone makes a hybrid proof on one transport a requirement on every
transport, which is the point (an attacker cannot escape to a weaker
transport) and also the risk. A host that wants per transport pins
keys by (peer, transport).

Host obligations (spec v0.2 section 7.6):

* Serialize all calls on one store. A capacity purge can remove
  records for other peers, so per-peer locks are insufficient.
* Supply a clock that does not go backwards, including across restarts.
  Backwards time is treated as no time passing.
* Persist pins (see PinStore.iter and PinStore.restore) if protection
  should survive a restart.
* Count ordinary sessions yourself if you want migration statistics.
  The store only reports findings and changes to its own state.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, replace
from typing import (
    Dict,
    Generic,
    Iterator,
    List,
    NoReturn,
    Optional,
    Tuple,
    TypeVar,
)

from ._validation import (
    U8_MAX,
    U64_MAX,
    USIZE_MAX,
    is_int,
    require_bool,
    require_u8,
    require_u16,
    require_u64,
)
from .nego import VerifiedBinding
from .suite import MAX_PQ_LEVEL, SuiteId, SuiteRegistry

# Seconds on the host's clock (Rust u64).
Time = int

DAY: Time = 86_400

K = TypeVar("K")


class Action(enum.Enum):
    """What the store does about a finding: only log it, or refuse the
    session."""

    Log = "Log"
    Refuse = "Refuse"


class Verdict(enum.Enum):
    """The decision about one session. On Refuse the host closes the
    connection before it sends or accepts application data."""

    Accept = "Accept"
    Refuse = "Refuse"


class ConfigError(Exception):
    """Base class for pin configuration errors."""


class InvalidConfigIntegerTypeError(ConfigError, TypeError):
    """A configuration field that is an integer in Rust was not one."""

    def __init__(
        self, field: str, value: object, maximum: int, type_name: str
    ) -> None:
        super().__init__(
            f"{field} must be an integer in the {type_name} range "
            f"0 to {maximum}, got {type(value).__name__}"
        )
        self.field = field
        self.value = value
        self.maximum = maximum
        self.type_name = type_name


class ConfigIntegerOutOfRangeError(ConfigError, ValueError):
    """A configuration integer is outside its fixed width Rust domain."""

    def __init__(
        self, field: str, value: int, maximum: int, type_name: str
    ) -> None:
        # Decimal conversion of an unbounded integer can raise ValueError
        # before the caller receives the typed configuration error.
        bits = int.bit_length(value)
        detail = int.__repr__(value) if bits <= 128 else f"a {bits}-bit integer"
        super().__init__(
            f"{field} must be in the {type_name} range 0 to {maximum}, "
            f"got {detail}"
        )
        self.field = field
        self.value = value
        self.maximum = maximum
        self.type_name = type_name


class InvalidActionError(ConfigError, TypeError):
    """An action field was not a member of the Action enum."""

    def __init__(self, field: str, value: object) -> None:
        super().__init__(
            f"{field} must be an Action member, got {type(value).__name__}"
        )
        self.field = field
        self.value = value


def _require_config_uint(
    field: str, value: object, maximum: int, type_name: str
) -> None:
    if not is_int(value):
        raise InvalidConfigIntegerTypeError(field, value, maximum, type_name)
    if value < 0 or value > maximum:
        raise ConfigIntegerOutOfRangeError(field, value, maximum, type_name)


def _require_action(field: str, value: object) -> None:
    if not isinstance(value, Action):
        raise InvalidActionError(field, value)


class GlobalMinAboveMaxError(ConfigError):
    """global_min_pq_level is above MAX_PQ_LEVEL."""

    def __init__(self, level: int) -> None:
        super().__init__(f"global_min_pq_level {level} above {MAX_PQ_LEVEL}")
        self.level = level


class StaticPinAboveMaxError(ConfigError):
    """The level given to set_static_pin() is above MAX_PQ_LEVEL."""

    def __init__(self, level: int) -> None:
        super().__init__(f"static pin level {level} above {MAX_PQ_LEVEL}")
        self.level = level


class ZeroMaxAgeError(ConfigError):
    """max_age is 0, so no pin would ever protect."""

    def __init__(self) -> None:
        super().__init__("max_age must be above zero")


class ZeroCapacityError(ConfigError):
    """capacity is 0, so no peer could get a pin."""

    def __init__(self) -> None:
        super().__init__("capacity must be above zero")


@dataclass
class PinPolicy:
    """What a PinStore refuses, what it only logs, and how long and how
    many records it keeps. The defaults refuse a session below a live pin
    and log the findings about unknown suites and lost bindings. A store
    checks the policy and keeps its own copy."""

    # Never accept a session below this PQ level, from anyone. 0 means
    # no global floor. A violation always refuses.
    global_min_pq_level: int = 0
    # A live pin says the peer reached a higher level than this session.
    # This applies to bound sessions too: a verified binding covers only
    # the choices its offers list.
    on_weakened: Action = Action.Refuse
    # A live pin says the peer has bound its offer before, and this
    # time it did not.
    on_binding_lost: Action = Action.Log
    # The transport ran a suite the registry does not know, or could
    # not report which suite ran. It is treated as level 0 everywhere.
    on_unknown_suite: Action = Action.Log
    # A pin not refreshed for this long expires.
    max_age: Time = 180 * DAY
    # Maximum records held. When full, expired records are purged; live
    # pins are never evicted, new peers are simply not pinned.
    capacity: int = 100_000

    def __post_init__(self) -> None:
        _require_action("on_weakened", self.on_weakened)
        _require_action("on_binding_lost", self.on_binding_lost)
        _require_action("on_unknown_suite", self.on_unknown_suite)

    @classmethod
    def enforce(cls) -> "PinPolicy":
        """The enforcing policy, exactly the reference default: a live
        pinned-peer weakening refuses, while unknown-suite and
        binding-loss findings are logged."""
        return cls()

    @classmethod
    def report_only(cls) -> "PinPolicy":
        """The report-only policy: a live pinned-peer weakening is logged
        and accepted instead of refused. Every other field keeps the
        reference default, so global floors and static pins still refuse."""
        return cls(on_weakened=Action.Log)

    def validate(self) -> None:
        """Raise a ConfigError if a store cannot use this policy."""
        _require_config_uint(
            "global_min_pq_level", self.global_min_pq_level, U8_MAX, "u8"
        )
        _require_action("on_weakened", self.on_weakened)
        _require_action("on_binding_lost", self.on_binding_lost)
        _require_action("on_unknown_suite", self.on_unknown_suite)
        _require_config_uint("max_age", self.max_age, U64_MAX, "u64")
        _require_config_uint("capacity", self.capacity, USIZE_MAX, "usize")
        if self.global_min_pq_level > MAX_PQ_LEVEL:
            raise GlobalMinAboveMaxError(self.global_min_pq_level)
        if self.max_age == 0:
            raise ZeroMaxAgeError()
        if self.capacity == 0:
            raise ZeroCapacityError()


class Session:
    """What a host observed about one completed handshake. It is one of
    three kinds:

    - Session.bound(): the offers of both peers were verified.
    - Session.unbound(): the handshake ran without that proof.
    - Session.unobservable(): this transport can never say which suite ran.

    A session has no field for the peer. Pass it to PinStore.observe() when
    the transport authenticated the peer, and to
    PinStore.observe_unauthenticated() when it did not (spec v0.2 section
    7.6). It cannot be changed.
    """

    __slots__ = ("_time", "_suite", "_binding_verified", "_unobservable")
    _time: Time
    _suite: Optional[SuiteId]
    _binding_verified: bool
    _unobservable: bool

    def __init__(self, *arguments: object, **keywords: object) -> None:
        raise TypeError(
            "use Session.bound, Session.unbound or Session.unobservable"
        )

    @classmethod
    def bound(cls, time: Time, binding: VerifiedBinding) -> Session:
        """A session whose offers were verified on this connection. binding
        names the suite. It comes from verify_binding() or
        verify_binding_as()."""
        if type(binding) is not VerifiedBinding:
            raise TypeError(
                "binding must come from verify_binding or verify_binding_as"
            )
        return _session(time, binding.suite, True, False)

    @classmethod
    def unbound(cls, time: Time, suite: Optional[SuiteId]) -> Session:
        """A session without a verified binding. suite is the suite that
        ran, known to the registry or not. Use None when the transport can
        report a suite but did not do so this time. That counts as level
        0."""
        if suite is not None:
            require_u16("suite", suite)
        return _session(time, suite, False, False)

    @classmethod
    def unobservable(cls, time: Time) -> Session:
        """A session of a transport that can never say which suite ran, for
        example a TLS stack that hides the group of inbound sessions. It
        counts as level 0 for global floors and static pins. It neither
        reads nor writes the learned record of the peer."""
        return _session(time, None, False, True)

    @property
    def time(self) -> Time:
        """When the handshake completed, in seconds on the host's clock."""
        return self._time

    @property
    def suite(self) -> Optional[SuiteId]:
        """The suite that ran, or None when the transport did not report
        one."""
        return self._suite

    @property
    def binding_verified(self) -> bool:
        """Whether this is a session from Session.bound()."""
        return self._binding_verified

    @property
    def is_unobservable(self) -> bool:
        """Whether this is a session from Session.unobservable()."""
        return self._unobservable

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a Session cannot be changed")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a Session cannot be changed")

    def _fields(self) -> Tuple[Time, Optional[SuiteId], bool, bool]:
        return (
            self._time,
            self._suite,
            self._binding_verified,
            self._unobservable,
        )

    def __eq__(self, other: object) -> bool:
        if type(other) is not Session:
            return NotImplemented
        return self._fields() == other._fields()

    def __hash__(self) -> int:
        return hash((Session, self._fields()))

    def __repr__(self) -> str:
        if self._unobservable:
            return f"Session.unobservable(time={self._time})"
        kind = "bound" if self._binding_verified else "unbound"
        suite = "None" if self._suite is None else f"0x{self._suite:04x}"
        return f"Session.{kind}(time={self._time}, suite={suite})"

    def __copy__(self) -> Session:
        return self

    def __deepcopy__(self, memo: object) -> Session:
        return self

    def __reduce__(self) -> NoReturn:
        raise TypeError("cannot pickle a Session")


def _session(
    time: Time,
    suite: Optional[SuiteId],
    binding_verified: bool,
    unobservable: bool,
) -> Session:
    require_u64("time", time)
    session = object.__new__(Session)
    object.__setattr__(session, "_time", time)
    object.__setattr__(session, "_suite", suite)
    object.__setattr__(session, "_binding_verified", binding_verified)
    object.__setattr__(session, "_unobservable", unobservable)
    return session


class Finding:
    """Base class for findings (the Rust `Finding` enum)."""


@dataclass(frozen=True)
class BelowGlobalFloor(Finding):
    """The session is below global_min_pq_level. Always refused."""

    floor: int
    actual: int


@dataclass(frozen=True)
class BelowStaticPin(Finding):
    """The session is below the static pin of its peer. Always refused."""

    pinned: int
    actual: int


@dataclass(frozen=True)
class SuiteWeakened(Finding):
    """The session, bound or not, is below the level of a live pin.
    PinPolicy.on_weakened applies."""

    pinned: int
    actual: int


@dataclass(frozen=True)
class SuiteUnknown(Finding):
    """The registry does not know the suite, or the transport reported
    none. The session counts as level 0. PinPolicy.on_unknown_suite
    applies."""

    pass


@dataclass(frozen=True)
class BindingLost(Finding):
    """A live pin says that the peer bound its offer before, and this
    session is unbound. PinPolicy.on_binding_lost applies."""

    pass


@dataclass(frozen=True)
class PostExpiryBelowPrior(Finding):
    """The pin had expired, and this session is below what it said.
    Informational: always logged, never refused. Best effort: if a
    capacity purge removed the expired record first, only the purge's
    Expired event remains."""

    prior: int
    actual: int


@dataclass(frozen=True)
class PostExpiryBindingLost(Finding):
    """The expired pin said the peer bound its offer, and this session
    is unbound. Informational and best effort."""

    pass


class EventKind:
    """Base class for audit event kinds (the Rust `EventKind` enum)."""


@dataclass(frozen=True)
class FindingEvent(EventKind):
    """Rust `EventKind::Finding { finding, action }`. Named
    FindingEvent because `Finding` is the findings base class."""

    finding: Finding
    action: Action


@dataclass(frozen=True)
class Raised(EventKind):
    """The session created a pin or raised its level. `from_` is 0 for a
    new pin."""

    from_: int
    to: int


@dataclass(frozen=True)
class BindingPinned(EventKind):
    """The first session of this peer with a verified binding. A later
    unbound session is a finding."""

    pass


@dataclass(frozen=True)
class SuiteChanged(EventKind):
    """The suite that last vouched for the pin's level changed. Audit
    only: the session's own suite is the new value, `from_` is the
    suite the pin had recorded. Never fired for a suite the registry
    does not know, and never on a refused session."""

    from_: SuiteId


@dataclass(frozen=True)
class Expired(EventKind):
    """A pin was not refreshed for max_age, so it no longer protects. The
    event comes with the next session of the peer, or when a full store
    removes its expired records."""

    level: int
    binding: bool


@dataclass(frozen=True)
class Reset(EventKind):
    """PinStore.reset() removed a record."""

    level: int
    binding: bool


@dataclass(frozen=True)
class StoreFull(EventKind):
    """The session would have created a pin, but the store is at its
    capacity. The peer stays without one."""

    pass


@dataclass(frozen=True)
class Unauthenticated(EventKind):
    """The session's identity was not authenticated, so no per-peer
    state was read or written."""

    pass


@dataclass(frozen=True)
class TransportUnobserved(EventKind):
    """The session was unobservable (Rust `EventKind::TransportUnobserved`).
    The learned record was neither read nor written."""

    pass


@dataclass
class AuditEvent(Generic[K]):
    """One audit record. `suite` and `binding_verified` describe the
    session that triggered it; for store maintenance events (expiry
    during a purge, reset) they are None and False."""

    peer: K
    time: Time
    suite: Optional[SuiteId]
    binding_verified: bool
    kind: EventKind


@dataclass
class Outcome(Generic[K]):
    """The verdict about one session and its audit events. The findings
    are among the events."""

    verdict: Verdict
    events: List[AuditEvent[K]]


@dataclass(frozen=True)
class Pin:
    """A stored record. At least one of `level > 0` or `binding`
    holds."""

    # Watermark: highest PQ level this peer has run with us.
    level: int
    # The peer has completed a handshake with its offer bound and
    # verified.
    binding: bool
    # Last session that met the pin's level. Only ever moves forward.
    last_refreshed: Time
    # The suite that last vouched for the current level: the suite of
    # the most recent session that created or refreshed the pin. Audit
    # data, not a security fact: a session at the pin's level can be
    # attacker-influenced just like the level itself. None only on a
    # record restored without one.
    last_suite: Optional[SuiteId] = None


def _is_stale(policy: PinPolicy, p: Pin, now: Time) -> bool:
    # Rust: now.saturating_sub(p.last_refreshed) >= policy.max_age
    return max(0, now - p.last_refreshed) >= policy.max_age


def _stale_at(policy: PinPolicy, p: Pin) -> Time:
    return min(U64_MAX, p.last_refreshed + policy.max_age)


def _event(peer: K, s: Session, kind: EventKind) -> AuditEvent[K]:
    return AuditEvent(
        peer=peer,
        time=s.time,
        suite=s.suite,
        binding_verified=s.binding_verified,
        kind=kind,
    )


def _maintenance(peer: K, now: Time, kind: EventKind) -> AuditEvent[K]:
    return AuditEvent(
        peer=peer,
        time=now,
        suite=None,
        binding_verified=False,
        kind=kind,
    )


def _flag(
    out: Outcome[K], peer: K, s: Session, finding: Finding, action: Action
) -> None:
    if action == Action.Refuse:
        out.verdict = Verdict.Refuse
    out.events.append(
        _event(peer, s, FindingEvent(finding=finding, action=action))
    )


class _PinRecords(Dict[K, Pin]):
    """Keep the purge bound with the records shared by shallow copies."""

    no_stale_before: Time = U64_MAX


class PinStore(Generic[K]):
    """Per-peer learned-floor store. K is whatever identity the
    transport authenticates (in libp2p, the peer ID). Shallow copies
    share state and must use the same lock."""

    def __init__(self, policy: PinPolicy) -> None:
        if not isinstance(policy, PinPolicy):
            raise TypeError(
                f"policy must be a PinPolicy, got {type(policy).__name__}"
            )
        copied = replace(policy)
        copied.validate()
        self._policy = copied
        self._pins = _PinRecords[K]()
        self._static_pins: Dict[K, int] = {}

    def policy(self) -> PinPolicy:
        """A copy of the policy of this store."""
        return replace(self._policy)

    def set_static_pin(self, peer: K, level: int) -> None:
        """Operator configuration: this peer must always run at least
        `level`. Static pins never expire, are not affected by reset,
        and a violation always refuses."""
        _require_config_uint("static pin level", level, U8_MAX, "u8")
        if level > MAX_PQ_LEVEL:
            raise StaticPinAboveMaxError(level)
        self._static_pins[peer] = level

    def clear_static_pin(self, peer: K) -> None:
        """Remove the static pin of this peer, if there is one. Its learned
        pin stays."""
        self._static_pins.pop(peer, None)

    def observe(
        self, peer: K, session: Session, registry: SuiteRegistry
    ) -> Outcome[K]:
        """Process one completed handshake. The transport must have
        authenticated peer, from its own verification result and never from
        which peer was dialed. Call before any application data is sent or
        accepted, and close the connection on Verdict.Refuse."""
        return self._observe(peer, session, registry, True)

    def observe_unauthenticated(
        self, peer: K, session: Session, registry: SuiteRegistry
    ) -> Outcome[K]:
        """Process one completed handshake whose peer was not
        authenticated. peer is only a label for the events. The global floor
        and on_unknown_suite apply, and no state of any peer is read or
        written.

        Verdict.Accept says nothing about the pins of peer. Do not treat the
        connection as this peer: an attacker can claim any peer."""
        return self._observe(peer, session, registry, False)

    def _observe(
        self, peer: K, s: Session, reg: SuiteRegistry, authenticated: bool
    ) -> Outcome[K]:
        # A plain object with the same attributes, or a subclass that
        # answers them differently, is no session.
        if type(s) is not Session:
            raise TypeError(
                "session must come from Session.bound, Session.unbound or "
                "Session.unobservable"
            )
        if s.is_unobservable and (s.suite is not None or s.binding_verified):
            raise ValueError(
                "unobservable sessions carry no suite and no binding claim"
            )
        now = s.time
        out: Outcome[K] = Outcome(verdict=Verdict.Accept, events=[])
        known = reg.pq_level(s.suite) if s.suite is not None else None
        level = known if known is not None else 0
        # The proof can come from a registry that knows more suites than
        # this one.
        bound = s.binding_verified and known is not None

        if known is None:
            _flag(out, peer, s, SuiteUnknown(), self._policy.on_unknown_suite)
        floor = self._policy.global_min_pq_level
        if level < floor:
            _flag(
                out,
                peer,
                s,
                BelowGlobalFloor(floor=floor, actual=level),
                Action.Refuse,
            )
        if not authenticated:
            out.events.append(_event(peer, s, Unauthenticated()))
            return out

        pinned_static = self._static_pins.get(peer)
        if pinned_static is not None and level < pinned_static:
            _flag(
                out,
                peer,
                s,
                BelowStaticPin(pinned=pinned_static, actual=level),
                Action.Refuse,
            )

        # A session the transport cannot observe carries no evidence
        # about this peer. Global findings above still apply (the suite
        # is unknown and floors still refuse), and a static pin is a
        # host-asserted floor the session cannot waive. But nothing was
        # measured, so the learned record is neither read nor written:
        # no weaken or binding-lost finding can be minted, no refresh
        # happens, and lazy expiry is not triggered.
        if s.is_unobservable:
            out.events.append(_event(peer, s, TransportUnobserved()))
            return out

        # Lazy expiry. A stale record is treated as absent for every
        # check below, and deleted only if this session is accepted, so
        # a refused session changes nothing (rule 4 takes precedence
        # over rule 5).
        record = self._pins.get(peer)
        stale = record is not None and _is_stale(self._policy, record, now)
        if record is not None:
            if stale:
                out.events.append(
                    _event(
                        peer,
                        s,
                        Expired(level=record.level, binding=record.binding),
                    )
                )
                if level < record.level:
                    _flag(
                        out,
                        peer,
                        s,
                        PostExpiryBelowPrior(
                            prior=record.level, actual=level
                        ),
                        Action.Log,
                    )
                if record.binding and not bound:
                    _flag(out, peer, s, PostExpiryBindingLost(), Action.Log)
            else:
                # A bound session is compared against the level too.
                # Its offers may cover only some of the choices (BP-T
                # covers Noise, not the choice between Noise and TLS),
                # so a verified binding cannot show that a lower result
                # was the peers' own choice.
                if level < record.level:
                    _flag(
                        out,
                        peer,
                        s,
                        SuiteWeakened(pinned=record.level, actual=level),
                        self._policy.on_weakened,
                    )
                if record.binding and not bound:
                    _flag(
                        out,
                        peer,
                        s,
                        BindingLost(),
                        self._policy.on_binding_lost,
                    )

        if out.verdict == Verdict.Accept:
            if stale:
                del self._pins[peer]
            self._learn(peer, s, level, bound, out)
        return out

    def _learn(
        self,
        peer: K,
        s: Session,
        level: int,
        bound: bool,
        out: Outcome[K],
    ) -> None:
        now = s.time
        if level == 0 and not bound:
            return
        if peer not in self._pins:
            if len(self._pins) >= self._policy.capacity:
                self._purge(now, out.events)
            if len(self._pins) >= self._policy.capacity:
                out.events.append(_event(peer, s, StoreFull()))
                return
            fresh = Pin(
                level=0,
                binding=False,
                last_refreshed=now,
                last_suite=s.suite,
            )
            self._pins.no_stale_before = min(
                self._pins.no_stale_before, _stale_at(self._policy, fresh)
            )
            self._pins[peer] = fresh

        pin = self._pins[peer]
        if level > pin.level:
            out.events.append(
                _event(peer, s, Raised(from_=pin.level, to=level))
            )
            pin = replace(pin, level=level)
        if bound and not pin.binding:
            pin = replace(pin, binding=True)
            out.events.append(_event(peer, s, BindingPinned()))
        if level >= pin.level:
            if pin.last_suite != s.suite:
                # A pin restored without a last_suite adopts one
                # silently; only a change between known suites is news.
                if pin.last_suite is not None:
                    out.events.append(
                        _event(
                            peer, s, SuiteChanged(from_=pin.last_suite)
                        )
                    )
                pin = replace(pin, last_suite=s.suite)
            pin = replace(pin, last_refreshed=max(pin.last_refreshed, now))
        self._pins[peer] = pin

    def _purge(self, now: Time, events: List[AuditEvent[K]]) -> None:
        """Remove every stale record.

        no_stale_before is a lower bound on the earliest time any
        record can be stale, so the scan is skipped while now is below
        it. The bound is conservative: inserts and restores only lower
        it, and refreshes and removals (resets, purges, records replaced
        on refresh) never raise it until the next full scan recomputes
        it. It may therefore cause a scan that finds nothing, but must
        never skip a scan that would find a stale record.
        """
        if now < self._pins.no_stale_before:
            return
        stale: List[Tuple[K, Pin]] = []
        next_stale = U64_MAX
        for peer, pin in self._pins.items():
            if _is_stale(self._policy, pin, now):
                stale.append((peer, pin))
            else:
                next_stale = min(next_stale, _stale_at(self._policy, pin))
        for peer, pin in stale:
            events.append(
                _maintenance(
                    peer, now, Expired(level=pin.level, binding=pin.binding)
                )
            )
            del self._pins[peer]
        self._pins.no_stale_before = next_stale

    def reset(self, peer: K, now: Time) -> Optional[AuditEvent[K]]:
        """Operator action: forget everything learned about this peer.
        Static pins are configuration and are left alone."""
        require_u64("now", now)
        p = self._pins.pop(peer, None)
        if p is None:
            return None
        return _maintenance(
            peer, now, Reset(level=p.level, binding=p.binding)
        )

    def pin(self, peer: K, now: Time) -> Optional[Pin]:
        """The live pin for this peer, if any."""
        require_u64("now", now)
        p = self._pins.get(peer)
        if p is None or _is_stale(self._policy, p, now):
            return None
        return replace(p)

    def required_pq_level(self, peer: K, now: Time) -> int:
        """For the dialer, before connecting: the lowest PQ level this
        peer may run at without a level finding. A dialer that wants
        prevention puts this in its offer's min_pq_level, so the
        handshake itself cannot settle lower."""
        p = self.pin(peer, now)
        learned = p.level if p is not None else 0
        stat = self._static_pins.get(peer, 0)
        return max(self._policy.global_min_pq_level, learned, stat)

    def binding_expected(self, peer: K, now: Time) -> bool:
        """For the dialer, before connecting: whether this peer is
        expected to bind its offer."""
        p = self.pin(peer, now)
        return p is not None and p.binding

    def len(self) -> int:
        """The number of records, expired ones included."""
        return len(self._pins)

    def is_empty(self) -> bool:
        """Whether the store has no records."""
        return not self._pins

    def __len__(self) -> int:
        return len(self._pins)

    def iter(self) -> Iterator[Tuple[K, Pin]]:
        """All records, for persistence."""
        return ((peer, replace(pin)) for peer, pin in self._pins.items())

    def pins(self) -> Dict[K, Pin]:
        """All records as a new dict, for a host that holds a lock only
        while it copies them. It is much faster than iter() because the Pin
        values are shared with the store, so treat them as immutable."""
        return self._pins.copy()

    def restore(self, peer: K, pin: Pin) -> bool:
        """Load a persisted record. Refuses a record observe() could
        never have produced (level above the maximum, neither level nor
        binding) or one that would exceed capacity. Beyond that, restoring
        trusts the storage it reads from: anyone who can write it can lower
        pins.

        `last_refreshed` is kept as stored, also when it is ahead of the
        host's clock. A host can start before its clock is right, and it
        must not lose its pins then. Such a pin lasts until the clock has
        passed that time by `max_age`. reset() removes it earlier."""
        if not isinstance(pin, Pin):
            raise TypeError(f"pin must be a Pin, got {type(pin).__name__}")
        # Frozen dataclasses can still share a mutable __dict__.
        pin = Pin(pin.level, pin.binding, pin.last_refreshed, pin.last_suite)
        require_u8("pin.level", pin.level)
        require_bool("pin.binding", pin.binding)
        require_u64("pin.last_refreshed", pin.last_refreshed)
        if pin.last_suite is not None:
            require_u16("pin.last_suite", pin.last_suite)
        impossible = pin.level > MAX_PQ_LEVEL or (
            pin.level == 0 and not pin.binding
        )
        if impossible:
            return False
        if (
            peer not in self._pins
            and len(self._pins) >= self._policy.capacity
        ):
            return False
        self._pins.no_stale_before = min(
            self._pins.no_stale_before, _stale_at(self._policy, pin)
        )
        self._pins[peer] = pin
        return True
