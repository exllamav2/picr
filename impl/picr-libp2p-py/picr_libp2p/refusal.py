"""The warning for a refused session or a refused negotiation check.

A refusal shows up in the log without any setup: one line with the peer,
the protocol, the reason and the fix. At most one line per peer in 10
minutes, and lines for at most 100 peers in that time, so a peer that
keeps trying cannot fill the log. Each line says how many were left out
since the last one. The guards in the other languages follow the same
rules.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Callable, Dict, Optional, Tuple

import picr

from .negotiation import NegotiationErrorKind

logger = logging.getLogger(__name__)

PERIOD_SECONDS = 600
MAX_PEERS = 100

# Peer IDs and protocol ids are written as they are. Anything else is quoted,
# so that no value can start a new line in the log.
_PLAIN = re.compile(r"[A-Za-z0-9/._+-]+")

_FIX_LEARNED = (
    "if the peer has a good reason to be weaker now, forget its pin with "
    "DowngradeGuard.reset"
)
_FIX_CHANGED = (
    "something between the peers may have changed the negotiation, a reset "
    "does not help"
)
_NEGOTIATION_FIXES = {
    NegotiationErrorKind.Mismatch: _FIX_CHANGED,
    NegotiationErrorKind.NoCommonProtocol: _FIX_CHANGED,
    NegotiationErrorKind.Absent: "update the peer or do not require the check",
}


def describe_refusal(
    outcome: picr.Outcome[str], host_reason: Optional[str] = None
) -> Tuple[str, str]:
    """The reason and the fix for a refused session.

    host_reason is set when the adapter refused the session and not a
    finding of the pin store.
    """
    reasons = []
    fixes = []
    for event in outcome.events:
        if not isinstance(event.kind, picr.FindingEvent):
            continue
        finding = event.kind.finding
        # A finding that the policy only logs is no reason, but an unknown
        # key exchange is why the level is 0.
        if event.kind.action is not picr.Action.Refuse and not isinstance(
            finding, picr.SuiteUnknown
        ):
            continue
        if isinstance(finding, picr.SuiteUnknown):
            reason = "the key exchange is not known"
            fix = "add the suite to the registry or the mapper"
        elif isinstance(finding, picr.BelowStaticPin):
            reason = (
                f"level {finding.actual} is below the static pin "
                f"{finding.pinned}"
            )
            fix = "update the peer or change its static pin"
        elif isinstance(finding, picr.BelowGlobalFloor):
            reason = (
                f"level {finding.actual} is below the global floor "
                f"{finding.floor}"
            )
            fix = "update the peer or lower the global floor"
        elif isinstance(finding, picr.SuiteWeakened):
            reason = (
                f"level {finding.actual} is below the learned level "
                f"{finding.pinned}"
            )
            fix = _FIX_LEARNED
        elif isinstance(finding, picr.BindingLost):
            reason = "the session has no binding, an earlier one had"
            fix = _FIX_LEARNED
        else:
            continue
        reasons.append(reason)
        if fix not in fixes:
            fixes.append(fix)
    if host_reason is not None:
        reasons.append(host_reason)
        fixes.append(
            "install the guard before the listeners start, or do not set "
            "require_group_capture"
        )
    return "; ".join(reasons), "; ".join(fixes)


def negotiation_fix(kind: NegotiationErrorKind) -> str:
    """What to do about a refused negotiation check."""
    return _NEGOTIATION_FIXES.get(
        kind, "look at the software of the peer, a reset does not help"
    )


class RefusalLog:
    """Writes the refusal lines and counts the ones that are left out."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        # Peer to the time of its line, oldest first.
        self._written: Dict[str, float] = {}
        self._left_out = 0

    def forget(self, peer_id: str) -> None:
        """Let the next refusal of this peer write a line again."""
        with self._lock:
            self._written.pop(peer_id, None)

    def write(
        self, peer_id: str, protocol: str, reason: str, fix: str
    ) -> None:
        """Write the line, unless the limit says to leave it out."""
        with self._lock:
            now = self.clock()
            while self._written:
                oldest = next(iter(self._written))
                if now - self._written[oldest] < PERIOD_SECONDS:
                    break
                del self._written[oldest]
            if peer_id in self._written or len(self._written) >= MAX_PEERS:
                self._left_out += 1
                return
            self._written[peer_id] = now
            left_out, self._left_out = self._left_out, 0
        try:
            logger.warning(
                "picr refused a session peer=%s protocol=%s reason=%s fix=%s "
                "left_out=%d",
                _field(peer_id),
                _field(protocol),
                json.dumps(reason),
                json.dumps(fix),
                left_out,
            )
        except Exception:
            # A broken logging setup must not change what happens to the
            # connection.
            pass


def _field(value: str) -> str:
    return value if _PLAIN.fullmatch(value) else json.dumps(value)
