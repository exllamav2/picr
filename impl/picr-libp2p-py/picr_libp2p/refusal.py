"""The warning for a refused session or a refused negotiation check, and
for an accepted session below the learned pin.

It shows up in the log without any setup: one line with the peer, the
protocol, the reason and the advice. At most one line per peer in 10
minutes, and lines for at most 100 peers in that time, so a peer that
keeps trying cannot fill the log. A peer below its static pin gets its
line even after 100 others. Each line says how many were left out since
the last one. Refusals and accepted sessions are counted apart. A full pin
store has a line of its own, at most once in an hour, and a key exchange
that the guard cannot see has one, once for each protocol. The guards in all
four languages use the same messages, fields and texts.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Callable, Dict, Optional, Set, Tuple

import picr

from .negotiation import NegotiationErrorKind

logger: logging.Logger = logging.getLogger(__name__)

PERIOD_SECONDS = 600
MAX_PEERS = 100
STORE_FULL_PERIOD_SECONDS = 3600
MAX_UNSEEN_PROTOCOLS = 16

REFUSED_SESSION = "picr: refused session"
REFUSED_NEGOTIATION = "picr: refused negotiation check"
WEAKER_SESSION = "picr: weaker session accepted"
STORE_FULL = "picr: pin store is full"
UNSEEN = "picr: cannot see the key exchange"

# Peer IDs and protocol ids are written as they are. Anything else is quoted,
# so that no value can start a new line in the log.
_PLAIN = re.compile(r"[A-Za-z0-9/._+-]+")

# A refusal names these transports, which secure themselves, without the slash.
_TRANSPORT_KEYS = frozenset({"/quic-v1", "/quic", "/webtransport"})

# The one reason that is no finding of the pin store. The host asked for it.
CAPTURE_REASON = (
    "require_group_capture is set and the connection cannot report its TLS "
    "group"
)

# A level in a reason can have a note that explains it.
_NOTE_UNOBSERVED = " (the transport cannot report its key exchange)"
_NOTE_UNKNOWN_SUITE = " (the suite is unknown)"
_NOTE_UNPROVEN = " (the connection does not prove who the peer is)"

_ADVICE_STATIC_PIN = "a reset does not help against a static pin"
_ADVICE_GLOBAL_FLOOR = "a reset does not help against the global floor"
_ADVICE_UNKNOWN_SUITE = (
    "a reset does not help: the policy refuses unknown suites"
)
_ADVICE_CAPTURE = (
    "install the guard before the listeners start, or do not set "
    "require_group_capture"
)
_ADVICE_UNPROVEN = (
    "leave out security protocols that do not prove who the peer is, such as "
    "plaintext"
)
_ADVICE_REGISTRY = "add the suite to the registry if it is strong enough"
_ADVICE_RESET = "if the peer changed on purpose, call reset(peer)"
ADVICE_ACCEPTED = "the default policy would refuse this session"
_ADVICE_STORE_FULL = (
    "new peers get no pin: raise the capacity of the pin policy"
)
_ADVICE_UNSEEN = (
    "no learned pin is made or checked for such sessions, see 'What the "
    "guard sees' in the README"
)
# Several findings can refuse one session. The first of their texts in this
# order is the advice, because it holds even if the others are solved.
_ADVICE_ORDER = (
    _ADVICE_STATIC_PIN,
    _ADVICE_GLOBAL_FLOOR,
    _ADVICE_UNKNOWN_SUITE,
    _ADVICE_CAPTURE,
    _ADVICE_UNPROVEN,
    _ADVICE_REGISTRY,
    _ADVICE_RESET,
)


def describe_refusal(
    outcome: picr.Outcome[str], host_reason: Optional[str] = None
) -> Tuple[str, str]:
    """The reason and the advice for a refused session.

    A finding that the policy only logs is no reason, but it can explain
    one: a session with an unknown suite has level 0, whatever the suite
    is. host_reason is set when the adapter refused the session and not a
    finding of the pin store.
    """
    note = ""
    unproven = False
    refusing = []
    for event in outcome.events:
        kind = event.kind
        if isinstance(kind, picr.TransportUnobserved):
            note = _NOTE_UNOBSERVED
        elif isinstance(kind, picr.Unauthenticated):
            unproven = True
        elif isinstance(kind, picr.FindingEvent):
            if kind.action is picr.Action.Refuse:
                refusing.append(kind.finding)
            elif isinstance(kind.finding, picr.SuiteUnknown):
                note = note or _NOTE_UNKNOWN_SUITE
    # The guard holds a session that does not prove its peer against the pins
    # of the peer that it claims. A reset would let an attacker in.
    pin_note = _NOTE_UNPROVEN if unproven else note
    changed = _ADVICE_UNPROVEN if unproven else _ADVICE_RESET
    reasons = []
    advices = set()
    for finding in refusing:
        if isinstance(finding, picr.SuiteUnknown):
            reasons.append("the suite is unknown" + note)
            advices.add(_ADVICE_UNKNOWN_SUITE)
        elif isinstance(finding, picr.BelowGlobalFloor):
            reasons.append(
                f"level {finding.actual} is below the global floor "
                f"{finding.floor}{note}"
            )
            advices.add(_ADVICE_GLOBAL_FLOOR)
        elif isinstance(finding, picr.BelowStaticPin):
            reasons.append(
                f"level {finding.actual} is below the static pin "
                f"{finding.pinned}{pin_note}"
            )
            advices.add(_ADVICE_STATIC_PIN)
        elif isinstance(finding, picr.SuiteWeakened):
            reasons.append(_below_learned_pin(finding, pin_note))
            # A reset would give up the pin of a peer that has moved to a
            # suite which this registry does not have.
            advices.add(
                _ADVICE_REGISTRY
                if pin_note == _NOTE_UNKNOWN_SUITE
                else changed
            )
        elif isinstance(finding, picr.BindingLost):
            reasons.append(
                "the session has no binding, but earlier sessions had one"
            )
            advices.add(changed)
    if host_reason is not None:
        reasons.append(host_reason)
        advices.add(_ADVICE_CAPTURE)
    advice = next(
        (text for text in _ADVICE_ORDER if text in advices), _ADVICE_RESET
    )
    return "; ".join(reasons), advice


def describe_weaker(outcome: picr.Outcome[str]) -> Optional[str]:
    """The reason for the line about a session that the pin store accepted
    although it is below the learned pin, or None for any other session.

    The counters and the audit events have the findings of other kinds.
    """
    note = ""
    for event in outcome.events:
        if isinstance(event.kind, picr.Unauthenticated):
            note = _NOTE_UNPROVEN
        if not isinstance(event.kind, picr.FindingEvent):
            continue
        finding = event.kind.finding
        if isinstance(finding, picr.SuiteUnknown):
            note = _NOTE_UNKNOWN_SUITE
        elif isinstance(finding, picr.SuiteWeakened):
            return _below_learned_pin(finding, note)
    return None


def _below_learned_pin(finding: picr.SuiteWeakened, note: str) -> str:
    return (
        f"level {finding.actual} is below the learned pin "
        f"{finding.pinned}{note}"
    )


def refusal_text(outcome: picr.Outcome[str]) -> str:
    """The reason and the findings for the text of an error."""
    names = [
        type(event.kind.finding).__name__
        for event in outcome.events
        if isinstance(event.kind, picr.FindingEvent)
        and event.kind.action is picr.Action.Refuse
    ]
    if not names:
        return CAPTURE_REASON
    reason, _ = describe_refusal(outcome)
    return f"{reason} [{', '.join(names)}]"


def protocol_name(protocol_id: Optional[str]) -> str:
    """The protocol of a session for the log: its security protocol, or the
    name of a transport that secures itself."""
    if protocol_id in _TRANSPORT_KEYS:
        return protocol_id[1:]
    return protocol_id or "native"


def negotiation_advice(kind: NegotiationErrorKind) -> str:
    """What to do about a refused negotiation check."""
    if kind is NegotiationErrorKind.Absent:
        return "update the peer or do not require the check"
    return "a reset does not help against a refused negotiation check"


class StoreFullLog:
    """Writes that the pin store is full, at most once in an hour."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        self._written: Optional[float] = None

    def write(self, pins: int) -> None:
        """Write the line, unless the last one is less than an hour old."""
        with self._lock:
            now = self.clock()
            if (
                self._written is not None
                and now - self._written < STORE_FULL_PERIOD_SECONDS
            ):
                return
            self._written = now
        try:
            logger.warning(
                STORE_FULL + " pins=%d advice=%s",
                pins,
                json.dumps(_ADVICE_STORE_FULL),
            )
        except Exception:
            # A broken logging setup must not change what happens to the
            # connection.
            pass


class UnseenLog:
    """Writes that the guard cannot see the key exchange, once for each
    protocol."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # The protocols that have had their line. The host chooses the names,
        # so their number has a limit.
        self._written: Set[str] = set()

    def write(self, protocol: str) -> None:
        """Write the line, unless this protocol has had it."""
        with self._lock:
            if (
                protocol in self._written
                or len(self._written) >= MAX_UNSEEN_PROTOCOLS
            ):
                return
            self._written.add(protocol)
        try:
            logger.warning(
                UNSEEN + " protocol=%s advice=%s",
                log_field(protocol),
                json.dumps(_ADVICE_UNSEEN),
            )
        except Exception:
            # A broken logging setup must not change what happens to the
            # connection.
            pass


class SessionLog:
    """Writes the lines of one kind and counts the ones that are left out."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        # Peer to the time of its line, oldest first.
        self._written: Dict[str, float] = {}
        self._left_out = 0

    def forget(self, peer_id: str) -> None:
        """Let this peer have its next line at once."""
        with self._lock:
            self._written.pop(peer_id, None)

    def write(
        self,
        peer_id: str,
        protocol: str,
        reason: str,
        advice: str,
        message: str = REFUSED_SESSION,
    ) -> None:
        """Write the line, unless the limit says to leave it out."""
        # The operator has named the peers with a static pin. They get their
        # line even if other peers, whose identities cost nothing, have used
        # up the lines.
        named = advice == _ADVICE_STATIC_PIN
        with self._lock:
            now = self.clock()
            while self._written:
                oldest = next(iter(self._written))
                if now - self._written[oldest] < PERIOD_SECONDS:
                    break
                del self._written[oldest]
            if peer_id in self._written or (
                len(self._written) >= MAX_PEERS and not named
            ):
                self._left_out += 1
                return
            self._written[peer_id] = now
            left_out, self._left_out = self._left_out, 0
        try:
            logger.warning(
                message + " peer=%s protocol=%s reason=%s advice=%s "
                "left_out=%d",
                log_field(peer_id),
                log_field(protocol),
                json.dumps(reason),
                json.dumps(advice),
                left_out,
            )
        except Exception:
            # A broken logging setup must not change what happens to the
            # connection.
            pass


def log_field(value: str) -> str:
    """A value of a log line, quoted unless it is plain."""
    return value if _PLAIN.fullmatch(value) else json.dumps(value)
