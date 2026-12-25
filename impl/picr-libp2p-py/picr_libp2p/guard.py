"""Downgrade guard for py-libp2p, built on the picr package.

libp2p picks its security transport with multistream-select in
plaintext, before the handshake runs. An on-path attacker can strip the
hybrid entry from the announced protocol list and both peers silently
fall back to classical key exchange. This guard applies the
cross-session half of PICR (spec draft v0.2 section 7): for each
authenticated peer ID it remembers the highest post-quantum level the
peer has actually run with us, and whether the peer has ever bound its
offer into the handshake. A later session below the learned level is
refused by default, bound or not; binding-loss and unknown-suite findings are logged
unless their separate policy actions are tightened.

The guard is pure picr plus a protocol-id mapping. It does not import
libp2p, so it can run and be tested without py-libp2p installed; the
py-libp2p specific wrapper lives in picr_libp2p.adapter.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import (
    Callable,
    Dict,
    List,
    Literal,
    Mapping,
    Optional,
    Tuple,
    Union,
)

import picr
from picr._validation import require_bool, require_u64
from picr import (
    AuditEvent,
    Offer,
    Outcome,
    Pin,
    PinPolicy,
    PinStore,
    Role,
    Session,
    SuiteId,
    SuiteRegistry,
    VerifiedBinding,
    group,
    verify_binding_as,
)

from .negotiation import NegotiationError
from picr.peer_id import canonical_peer_id
from .pinfile import PinFile, PinFileStatus
from .refusal import (
    ADVICE_ACCEPTED,
    CAPTURE_REASON,
    REFUSED_NEGOTIATION,
    WEAKER_SESSION,
    SessionLog,
    StoreFullLog,
    UnseenLog,
    describe_refusal,
    describe_weaker,
    negotiation_advice,
    protocol_name,
)

# libp2p security protocol ids to PICR suite ids. The Noise and TLS
# entries are the normative libp2p mapping in spec draft v0.2 section 3.
# The QUIC and WebTransport entries are prototype-local transport keys:
# draft v0.2 does not define rows for them yet, but both use TLS 1.3 for
# key exchange, so they reuse the same per-session negotiated-group rule.
# A value of None means the suite is reported per session as tls_group. A
# protocol id absent from the map is an unknown suite, level 0, which the
# store reports as SuiteUnknown.
DEFAULT_PROTOCOL_SUITES: Mapping[str, Optional[SuiteId]] = MappingProxyType(
    {
        # X25519 only.
        "/noise": group.X25519,
        # X25519 plus ML-KEM-768 (Noise XXhfs). 0.1.0 is the only id the spec
        # draft names. The 0.2.0 and identity-bound 0.3.0 implementation draft
        # ids are deliberately absent: they still authenticate identity where
        # the transport does so, but receive no suite credit until they settle.
        "/noise-mlkem768-hfs/0.1.0": group.X25519_MLKEM768,
        # The suite is the negotiated TLS group, supplied per session.
        "/tls/1.0.0": None,
        # QUIC runs TLS 1.3 inside the transport, and WebTransport runs over
        # QUIC. The suite is likewise the negotiated TLS group, supplied per
        # session.
        "/quic-v1": None,
        "/quic": None,
        "/webtransport": None,
    }
)


def _session_peer_id(peer_id: object, authenticated: bool) -> str:
    """The store key for one session.

    A session that proved no identity changes no record, so its peer may
    be any text, such as the "unknown" of a connection without one.
    """
    if not isinstance(peer_id, str):
        raise TypeError(f"peer_id must be a str, got {type(peer_id).__name__}")
    try:
        return canonical_peer_id(peer_id)
    except ValueError:
        if authenticated:
            raise
        return peer_id


@dataclass(frozen=True)
class DialAdvice:
    """What the dialer should do before connecting to a peer.

    required_pq_level is the lowest PQ level this peer may run at
    without a level finding (the maximum of the global floor, the live learned
    pin, and any static pin). A dialer that wants prevention puts it in
    its own offer's min_pq_level, so the handshake itself cannot settle
    lower.

    binding_expected is whether this peer is expected to bind its offer.
    A dialer can use it to skip transports that cannot carry the
    binding.
    """

    required_pq_level: int
    binding_expected: bool


@dataclass(frozen=True)
class GuardStats:
    """Session and finding counters observed by this guard.

    accepted and refused count sessions. Each finding field counts finding
    events, so one session can increase several fields. transport_unobserved
    counts authenticated sessions whose transport could not report a suite,
    whether they were accepted or refused; such a session never touches the
    learned record. store_full counts sessions whose new peer got no pin
    because the store was full. Stats are not audit events and are never
    dropped; counting never changes a verdict.

    The negotiation fields count the results of the experimental
    negotiation check of spec/bp-c-libp2p.md. A refused connection never
    reaches the pin store, so it is not in refused.
    """

    accepted: int = 0
    refused: int = 0
    below_global_floor: int = 0
    below_static_pin: int = 0
    suite_weakened: int = 0
    suite_unknown: int = 0
    binding_lost: int = 0
    post_expiry_below_prior: int = 0
    post_expiry_binding_lost: int = 0
    transport_unobserved: int = 0
    store_full: int = 0
    negotiation_verified: int = 0
    negotiation_absent: int = 0
    negotiation_refused: int = 0


def _monotonic_wall_clock() -> Callable[[], int]:
    """Whole seconds of wall time that never go backwards within this
    process: a backwards step of the system clock returns the largest
    value already returned."""
    lock = threading.Lock()
    latest = 0

    def now() -> int:
        nonlocal latest
        current = max(0, int(time.time()))
        with lock:
            if current > latest:
                latest = current
            return latest

    return now


class Guard:
    """Per-peer downgrade detection for libp2p security sessions.

    Owns a picr PinStore keyed by peer ID string. Report one completed
    handshake per call to after_handshake(), before any application
    data, and close the connection when the returned outcome's verdict
    is picr.Verdict.Refuse.

    Every method that takes a peer ID accepts the forms that
    canonical_peer_id() accepts and keys the store by the base58 form.
    Other text raises ValueError.

    A refused session writes a warning to the picr_libp2p.refusal logger,
    at most one per peer in 10 minutes. So does an accepted session below
    the learned pin, when the policy only logs weaker sessions. A full pin
    store that gives a new peer no pin writes one too, at most once in an
    hour. So does an accepted session whose key exchange the guard cannot
    see, once for each protocol.

    open() makes a guard that keeps its learned pins in a file, so that
    they survive a restart. A guard made with the constructor keeps them in
    memory only.

    The methods of this class can be called from several threads. The
    store attribute is the unsynchronized picr PinStore: do not use it
    directly while other threads use the guard. A change made on it is not
    saved to a pin file by itself.
    """

    def __init__(
        self,
        *,
        policy: Optional[PinPolicy] = None,
        registry: Optional[SuiteRegistry] = None,
        protocol_suites: Optional[Mapping[str, Optional[SuiteId]]] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        if registry is not None and not isinstance(registry, SuiteRegistry):
            raise TypeError(
                f"registry must be a SuiteRegistry, got {type(registry).__name__}"
            )
        if clock is not None and not callable(clock):
            raise TypeError(f"clock must be callable, got {type(clock).__name__}")
        self.registry: SuiteRegistry = (
            SuiteRegistry.standard() if registry is None else registry
        )
        self.store: PinStore[str] = PinStore(
            PinPolicy() if policy is None else policy
        )
        self.protocol_suites: Dict[str, Optional[SuiteId]] = dict(
            DEFAULT_PROTOCOL_SUITES if protocol_suites is None else protocol_suites
        )
        # Seconds. The default clamps backwards steps of the system
        # clock within this process, like the Rust, Go and JS guards.
        # It cannot keep time monotonic across restarts; a host that
        # persists pins must supply a clock that does (spec section 7.6).
        self._clock: Callable[[], int] = (
            _monotonic_wall_clock() if clock is None else clock
        )
        # Guards the pin store, the counters and the last time applied to
        # the store. PinStore itself is not synchronized, so every store
        # call made by this class holds it.
        self._lock = threading.Lock()
        self._stats = GuardStats()
        self._last_applied_time = 0
        # Lines about accepted weaker sessions have limits of their own, so
        # they never use up the line of a refusal.
        self._refusals = SessionLog()
        self._weaker = SessionLog()
        self._store_full = StoreFullLog()
        self._unseen = UnseenLog()
        # Set by open().
        self._file: Optional[PinFile] = None

    @classmethod
    def open(
        cls,
        path: Union[str, os.PathLike[str]],
        *,
        policy: Optional[PinPolicy] = None,
        registry: Optional[SuiteRegistry] = None,
        protocol_suites: Optional[Mapping[str, Optional[SuiteId]]] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> Guard:
        """A guard with the learned pins of the pin file at path. It saves
        every change of its pins to the same file: a new or stronger pin and
        a reset after about a second (up to ten seconds after a slow save),
        a pin that only got newer within an hour. Call this before the node
        listens or dials, and close() after it has stopped. The other
        arguments are those of the constructor.

        A missing file raises FileNotFoundError. Create the file once with
        create_pin_file(), in the step that creates the identity key of the
        node. A damaged file raises a picr.PinSnapshotError. Do not go on
        with a guard from the constructor after an error: every peer would
        then be a first contact.

        Only one guard may use a file at a time, see flush().
        """
        guard = cls(
            policy=policy,
            registry=registry,
            protocol_suites=protocol_suites,
            clock=clock,
        )
        guard._file = PinFile.load(guard, path)
        return guard

    def flush(self) -> None:
        """Save every change to the pin file now. Without a pin file this
        does nothing.

        It raises when the write fails, and the guard then tries again by
        itself. picr.PinSnapshotChangedError means that something else has
        changed the file. The guard leaves the file alone and ends its
        automatic saves, because one of the two states would be lost, and
        flush() and close() keep raising. Restart the node to go on with the
        changed file.
        """
        if self._file is not None:
            self._file.save(automatic=False)

    def close(self) -> None:
        """Save every change and end the automatic saves. It raises like
        flush(). The guard still judges sessions after this, but keeps what
        it learns in memory. Without a pin file this does nothing."""
        if self._file is not None:
            self._file.close()

    def pin_file_status(self) -> PinFileStatus:
        """The pins in memory and the state of the pin file. It works
        without a pin file too. It looks at every pin, so do not call it for
        every session."""
        sampled = self._clock()
        with self._lock:
            now = self._apply_time("now", sampled)
            policy = self.store.policy()
            pins = self.store.pins()
            status = PinFileStatus(
                path="",
                pins=len(pins),
                capacity=policy.capacity,
                expired=0,
                future=0,
                unsaved=False,
                last_saved=None,
                failed_saves=0,
                last_error=None,
            )
            if self._file is not None:
                status = self._file.status_locked(status)
        expired = future = 0
        for pin in pins.values():
            if pin.last_refreshed > now:
                future += 1
            elif now - pin.last_refreshed >= policy.max_age:
                expired += 1
        return replace(status, expired=expired, future=future)

    def suite_for(
        self, protocol_id: str, tls_group: Optional[int] = None
    ) -> Optional[SuiteId]:
        """Map a negotiated libp2p security protocol id to a PICR suite.

        Returns None when the protocol is unknown to this guard, or when
        the protocol reports its suite per session and no negotiated
        group was reported. Both are level 0 and produce a SuiteUnknown
        finding.
        """
        if protocol_id not in self.protocol_suites:
            return None
        suite = self.protocol_suites[protocol_id]
        if suite is None:
            return tls_group
        return suite

    def before_dial(
        self, peer_id: str, now: Optional[int] = None
    ) -> DialAdvice:
        """Query the store before dialling (spec section 7.4)."""
        peer_id = canonical_peer_id(peer_id)
        sampled = self._clock() if now is None else now
        with self._lock:
            t = self._apply_time("now", sampled)
            return DialAdvice(
                required_pq_level=self.store.required_pq_level(peer_id, t),
                binding_expected=self.store.binding_expected(peer_id, t),
            )

    def _apply_time(self, field: str, sampled: int) -> int:
        require_u64(field, sampled)
        if sampled > self._last_applied_time:
            self._last_applied_time = sampled
        return self._last_applied_time

    def has_binding_profile(self, protocol_id: Optional[str]) -> bool:
        """Whether a PICR binding profile exists for this transport.

        True only for protocols whose suite the mapping fixes up front:
        their selection follows initiator preference order, which is
        the only selection rule the generic expected() predicate models
        (spec section 5). /tls/1.0.0 and QUIC report their suites per
        session, and TLS 1.3 group selection may follow server
        preference and key share availability, so no BP-T style check is
        defined for them; a TLS profile would have to define its own
        expected and none exists yet (spec sections 5 and 6). Protocols
        the mapping does not know have no suite and so nothing to
        verify.
        """
        if protocol_id is None:
            return False
        return self.protocol_suites.get(protocol_id) is not None

    def check_offers(
        self,
        role: Role,
        local_offer: Offer,
        remote_offer: Offer,
        protocol_id: str,
        tls_group: Optional[int] = None,
    ) -> VerifiedBinding:
        """Run picr.verify_binding_as over the two authenticated offers.

        The per-handshake half of PICR (spec section 5): both peers
        recompute what the negotiation should have produced and compare
        it against the suite that actually ran. Raises picr.NegoError on
        a mismatch, a malformed offer, when no mutual suite exists, when
        the role is not a real picr.Role, or when no binding profile is
        defined for the transport (today: /tls/1.0.0 and QUIC, where
        group selection is not initiator-ordered). A caller whose
        transport lacks a profile must record the session unbound rather
        than run this predicate; a caller facing a mismatch or malformed
        offer must abort before application data. Returns the proof to
        pass to after_handshake(); its suite is the verified one.
        """
        if not isinstance(role, Role):
            raise picr.NegoError(
                f"bad role {role!r}: expected picr.Role, cannot order "
                "the offers"
            )
        if not self.has_binding_profile(protocol_id):
            raise picr.NegoError(
                f"no binding profile defines expected() for "
                f"{protocol_id!r}: the generic initiator-order predicate "
                "does not apply to this transport"
            )
        actual = self.suite_for(protocol_id, tls_group)
        if actual is None:
            raise picr.NegoError(
                f"no suite for protocol {protocol_id!r}, verify cannot run"
            )
        return verify_binding_as(
            role, local_offer, remote_offer, actual, self.registry
        )

    def after_handshake(
        self,
        peer_id: str,
        protocol_id: Optional[str],
        *,
        authenticated: bool,
        binding: Optional[VerifiedBinding],
        now: Optional[int] = None,
        tls_group: Optional[int] = None,
        group_capture: bool = False,
        group_reported: bool = False,
    ) -> Outcome[str]:
        """Report one completed handshake, before application data.

        Every argument is a host security assertion, not a transport
        claim (spec section 7.6): authenticated comes from the
        transport's verification of the peer identity. A session without
        it changes no pin, and counts as level 0 for the pins of peer_id,
        whatever ran. binding is what
        check_offers() or picr.verify_binding_as() returned for this
        handshake, and None when no check passed; the mere presence of an
        offer proves nothing. The True or False of version 0.2 raises
        TypeError. A proof for another suite than the transport reports
        raises ValueError, because one of the two statements is wrong. On
        py-libp2p main there is no offer carriage, so binding is always
        None there.

        group_capture is True when the host asserts a working per-session
        group capture and wants a missing group to fail closed (the QUIC
        hook sets it only under require_group_capture). group_reported is
        True when the transport did report a group but the caller cannot
        map it to a u16 codepoint. In either case a per-session protocol
        with no usable group is a reporting gap: it is a reported but
        unknown suite (level 0), not unobservable. When both are False
        (the default, as for TCP /tls/1.0.0), a missing group is treated
        as the transport not reporting one, so the session is unobservable.

        Returns the picr Outcome: a verdict plus the audit events. The
        caller must process the events and close the connection on
        Verdict.Refuse.
        """
        return self._observe_handshake_common(
            peer_id,
            protocol_id,
            authenticated,
            binding,
            now=now,
            tls_group=tls_group,
            group_capture=group_capture,
            group_reported=group_reported,
        )

    def _observe_handshake_common(
        self,
        peer_id: str,
        protocol_id: Optional[str],
        authenticated: bool,
        binding: Optional[VerifiedBinding],
        now: Optional[int] = None,
        tls_group: Optional[int] = None,
        group_capture: bool = False,
        group_reported: bool = False,
        *,
        superseded: Optional[Outcome[str]] = None,
    ) -> Outcome[str]:
        require_bool("authenticated", authenticated)
        peer_id = _session_peer_id(peer_id, authenticated)
        if binding is not None and type(binding) is not VerifiedBinding:
            raise TypeError(
                "binding must be a picr.VerifiedBinding or None, got "
                f"{type(binding).__name__}"
            )
        require_bool("group_capture", group_capture)
        require_bool("group_reported", group_reported)
        sampled = self._clock() if now is None else now
        # A per-session protocol (/tls/1.0.0, QUIC) whose negotiated group
        # cannot be reported at all is unobservable: the transport cannot
        # say what ran, so the session is not evidence about the peer and
        # must not be refused for the lack of a suite. When the host can
        # report, a missing group is unexpected and stays an unknown suite,
        # which fails closed. An unknown protocol id stays an unknown suite.
        unobservable = (
            protocol_id is not None
            and protocol_id in self.protocol_suites
            and self.protocol_suites[protocol_id] is None
            and tls_group is None
            and not group_capture
            and not group_reported
        )
        suite = (
            self.suite_for(protocol_id, tls_group)
            if protocol_id is not None and not unobservable
            else None
        )
        if binding is not None and suite is not None and suite != binding.suite:
            reported = f"0x{suite:04x}" if isinstance(suite, int) else repr(suite)
            raise ValueError(
                f"binding was verified for suite 0x{binding.suite:04x}, "
                f"the transport reports {reported}"
            )
        file = self._file
        timer = None
        with self._lock:
            t = self._apply_time("time", sampled)
            if unobservable:
                session = Session.unobservable(t)
            elif binding is not None and suite is not None:
                session = Session.bound(t, binding)
            else:
                # A proof says nothing about a session whose transport
                # names no suite, so that one is unbound too.
                session = Session.unbound(t, suite)
            before = None if file is None else self.store.pin(peer_id, t)
            outcome = self._observe_session(peer_id, session, authenticated)
            if file is not None:
                timer = file.note_session_locked(peer_id, before, outcome, t)
            if superseded is not None:
                self._subtract_stats(superseded)
            self._record_stats(outcome)
        if file is not None:
            file.start(timer)
        self._log_session(peer_id, protocol_id, outcome, superseded)
        return outcome

    def _observe_session(
        self, peer_id: str, session: Session, authenticated: bool
    ) -> Outcome[str]:
        """Judge one session in the store. The caller holds the lock."""
        if authenticated:
            return self.store.observe(peer_id, session, self.registry)
        outcome = self.store.observe_unauthenticated(
            peer_id, session, self.registry
        )
        # The store keeps such a session away from all pins. But py-libp2p
        # hands the connection on as this peer, so the pins of the peer have
        # to hold (spec section 7.6). Whatever ran, it proves nothing about
        # the peer: it counts as level 0 without a binding. This only reads.
        policy = self.store.policy()
        pin = self.store.pin(peer_id, session.time)
        static_level = self.store._static_pins.get(peer_id, 0)
        findings: List[Tuple[picr.Finding, picr.Action]] = []
        if static_level > 0:
            below = picr.BelowStaticPin(pinned=static_level, actual=0)
            findings.append((below, picr.Action.Refuse))
        if pin is not None and pin.level > 0:
            weakened = picr.SuiteWeakened(pinned=pin.level, actual=0)
            findings.append((weakened, policy.on_weakened))
        if pin is not None and pin.binding:
            findings.append((picr.BindingLost(), policy.on_binding_lost))
        for finding, action in findings:
            outcome.events.append(
                AuditEvent(
                    peer=peer_id,
                    time=session.time,
                    suite=session.suite,
                    binding_verified=session.binding_verified,
                    kind=picr.FindingEvent(finding, action),
                )
            )
            if action is picr.Action.Refuse:
                outcome.verdict = picr.Verdict.Refuse
        return outcome

    def after_unobservable_handshake(
        self,
        peer_id: str,
        *,
        authenticated: bool,
        now: Optional[int] = None,
        transport: Optional[str] = None,
    ) -> Outcome[str]:
        """Report one handshake of a transport that cannot name its suite.

        Use it for a transport that never reports which key exchange ran,
        such as WebRTC on py-libp2p. The session is unobservable (spec
        section 7.2 rule 8): the global floor, the static pin of the peer
        and on_unknown_suite apply to it, while the learned record is
        neither read nor written. A transport that reports a suite for some
        sessions belongs to after_handshake(). transport is its name in the
        log.

        The caller must process the events and close the connection on
        Verdict.Refuse.
        """
        return self._observe_unobservable(
            peer_id, authenticated, now, protocol_id=transport
        )

    def _unobservable_refusal(
        self,
        peer_id: str,
        authenticated: bool,
        now: Optional[int] = None,
        *,
        superseded: Optional[Outcome[str]] = None,
        protocol_id: Optional[str] = None,
    ) -> Outcome[str]:
        """Count one unobservable session as a host-enforced refusal.

        The store still produces the ordinary unobservable-session audit
        events. The refusal is the host's strict capture policy, not a
        learned-pin finding.
        """
        return self._observe_unobservable(
            peer_id,
            authenticated,
            now,
            refused_because=CAPTURE_REASON,
            superseded=superseded,
            protocol_id=protocol_id,
        )

    def _observe_unobservable(
        self,
        peer_id: str,
        authenticated: bool,
        now: Optional[int],
        *,
        refused_because: Optional[str] = None,
        superseded: Optional[Outcome[str]] = None,
        protocol_id: Optional[str] = None,
    ) -> Outcome[str]:
        require_bool("authenticated", authenticated)
        peer_id = _session_peer_id(peer_id, authenticated)
        sampled = self._clock() if now is None else now
        with self._lock:
            t = self._apply_time("time", sampled)
            session = Session.unobservable(t)
            outcome = self._observe_session(peer_id, session, authenticated)
            if refused_because is not None:
                outcome.verdict = picr.Verdict.Refuse
            if superseded is not None:
                self._subtract_stats(superseded)
            self._record_stats(outcome)
        self._log_session(
            peer_id, protocol_id, outcome, superseded, refused_because
        )
        return outcome

    def _log_session(
        self,
        peer_id: str,
        protocol_id: Optional[str],
        outcome: Outcome[str],
        superseded: Optional[Outcome[str]],
        host_reason: Optional[str] = None,
    ) -> None:
        """Write the line for a session that this observation newly refused,
        or that it accepted below the learned pin or without seeing its key
        exchange.

        Call it without the lock, so that a slow log holds up no handshake.
        """
        # Without this line a full store shows only in the counters.
        if any(
            isinstance(event.kind, picr.StoreFull) for event in outcome.events
        ):
            with self._lock:
                pins = len(self.store)
            self._store_full.write(pins)
        if outcome.verdict is not picr.Verdict.Refuse:
            # Such a session makes no learned pin and is held against none.
            if any(
                isinstance(event.kind, picr.TransportUnobserved)
                for event in outcome.events
            ):
                self._unseen.write(protocol_name(protocol_id))
            weaker = describe_weaker(outcome)
            if weaker is not None:
                self._weaker.write(
                    peer_id,
                    protocol_name(protocol_id),
                    weaker,
                    ADVICE_ACCEPTED,
                    WEAKER_SESSION,
                )
            return
        if superseded is not None and superseded.verdict is picr.Verdict.Refuse:
            return
        reason, advice = describe_refusal(outcome, host_reason)
        self._refusals.write(
            peer_id, protocol_name(protocol_id), reason, advice
        )

    def stats(self) -> GuardStats:
        """Return an immutable snapshot of the session and finding counters."""
        with self._lock:
            return replace(self._stats)

    @staticmethod
    def _stats_increments(outcome: Outcome[str]) -> Dict[str, int]:
        session_field = (
            "accepted" if outcome.verdict is picr.Verdict.Accept else "refused"
        )
        increments = {session_field: 1}
        finding_fields = {
            picr.BelowGlobalFloor: "below_global_floor",
            picr.BelowStaticPin: "below_static_pin",
            picr.SuiteWeakened: "suite_weakened",
            picr.SuiteUnknown: "suite_unknown",
            picr.BindingLost: "binding_lost",
            picr.PostExpiryBelowPrior: "post_expiry_below_prior",
            picr.PostExpiryBindingLost: "post_expiry_binding_lost",
        }
        for event in outcome.events:
            if isinstance(event.kind, picr.FindingEvent):
                field = finding_fields.get(type(event.kind.finding))
                if field is not None:
                    increments[field] = increments.get(field, 0) + 1
            elif isinstance(event.kind, picr.TransportUnobserved):
                increments["transport_unobserved"] = (
                    increments.get("transport_unobserved", 0) + 1
                )
            elif isinstance(event.kind, picr.StoreFull):
                increments["store_full"] = increments.get("store_full", 0) + 1
        return increments

    def _apply_stats_increments(
        self, increments: Dict[str, int], direction: int
    ) -> None:
        self._stats = replace(
            self._stats,
            **{
                field: getattr(self._stats, field) + direction * count
                for field, count in increments.items()
            },
        )

    def _count_negotiation(
        self, result: Literal["verified", "absent", "refused"]
    ) -> None:
        """Count one result of the negotiation check."""
        with self._lock:
            self._apply_stats_increments({f"negotiation_{result}": 1}, 1)

    def _record_stats(self, outcome: Outcome[str]) -> None:
        self._apply_stats_increments(self._stats_increments(outcome), 1)

    def _subtract_stats(self, outcome: Outcome[str]) -> None:
        self._apply_stats_increments(self._stats_increments(outcome), -1)

    def _refused_negotiation(self, error: NegotiationError) -> None:
        """Count and log one refusal of the negotiation check."""
        self._count_negotiation("refused")
        self._refusals.write(
            error.peer_id,
            error.ran,
            error.reason,
            negotiation_advice(error.kind),
            REFUSED_NEGOTIATION,
        )

    def pin(self, peer_id: str, now: Optional[int] = None) -> Optional[Pin]:
        """The live pin for this peer, if any."""
        peer_id = canonical_peer_id(peer_id)
        sampled = self._clock() if now is None else now
        with self._lock:
            t = self._apply_time("now", sampled)
            return self.store.pin(peer_id, t)

    def set_static_pin(self, peer_id: str, level: int) -> None:
        """Operator configuration: this peer must always run at least
        `level`. A session below it is always refused. A static pin does not
        expire, and reset leaves it alone. It is not in the pin file, so set
        it at every start. Level 0 takes it back."""
        peer_id = canonical_peer_id(peer_id)
        with self._lock:
            self.store.set_static_pin(peer_id, level)

    def reset(
        self, peer_id: str, now: Optional[int] = None
    ) -> Optional[AuditEvent[str]]:
        """Operator action: forget everything learned about this peer.
        Static pins are configuration and are left alone. Returns the
        Reset audit event, or None when there was no record; the host
        should persist it like the events in an observe outcome. The next
        refusal of this peer is logged again."""
        peer_id = canonical_peer_id(peer_id)
        self._refusals.forget(peer_id)
        self._weaker.forget(peer_id)
        sampled = self._clock() if now is None else now
        file = self._file
        timer = None
        with self._lock:
            t = self._apply_time("now", sampled)
            event = self.store.reset(peer_id, t)
            if file is not None and event is not None:
                timer = file.note_locked(urgent=True)
        if file is not None:
            file.start(timer)
        return event

    def export_pins(self) -> Tuple[Tuple[str, Pin], ...]:
        """All pin records, for persistence across restarts."""
        with self._lock:
            return tuple(self.store.iter())

    def restore_pin(self, peer_id: str, pin: Pin) -> bool:
        """Load a persisted pin (spec section 7.5)."""
        peer_id = canonical_peer_id(peer_id)
        file = self._file
        timer = None
        with self._lock:
            restored = self.store.restore(peer_id, pin)
            if file is not None and restored:
                timer = file.note_locked(urgent=True)
        if file is not None:
            file.start(timer)
        return restored
