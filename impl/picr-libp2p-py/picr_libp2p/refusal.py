"""The warning for a refused session or a refused negotiation check.

A refusal shows up in the log without any setup: one line with the peer,
the protocol, the reason and what to do. At most one line per peer in 10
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

logger = logging.getLogger(__name__)

PERIOD_SECONDS = 600
MAX_PEERS = 100

# Peer IDs and protocol ids are written as they are. Anything else is quoted,
# so that no value can start a new line in the log.
_PLAIN = re.compile(r"[A-Za-z0-9/._+-]+")


def describe_refusal(
    outcome: picr.Outcome[str], host_reason: Optional[str] = None
) -> Tuple[str, str]:
    """The reason and the advice for a refused session.

    host_reason is set when the adapter refused the session and not a
    finding of the pin store.
    """
    unobserved = any(
        isinstance(event.kind, picr.TransportUnobserved)
        for event in outcome.events
    )
    note = " (the transport cannot report its key exchange)" if unobserved else ""
    findings = [
        event.kind.finding
        for event in outcome.events
        if isinstance(event.kind, picr.FindingEvent)
        and event.kind.action is picr.Action.Refuse
    ]
    reasons = []
    for finding in findings:
        if isinstance(finding, picr.BelowStaticPin):
            reasons.append(
                f"level {finding.actual} is below the static pin "
                f"{finding.pinned}{note}"
            )
        elif isinstance(finding, picr.BelowGlobalFloor):
            reasons.append(
                f"level {finding.actual} is below the global floor "
                f"{finding.floor}{note}"
            )
        elif isinstance(finding, picr.SuiteWeakened):
            reasons.append(
                f"level {finding.actual} is below the learned pin "
                f"{finding.pinned}{note}"
            )
        elif isinstance(finding, picr.BindingLost):
            reasons.append(
                "the session has no binding, but earlier sessions had one"
            )
        elif isinstance(finding, picr.SuiteUnknown):
            reasons.append(f"the suite is unknown{note}")
    if host_reason is not None:
        reasons.append(host_reason)

    kinds = {type(finding) for finding in findings}
    if picr.BelowStaticPin in kinds:
        advice = "a reset does not help against a static pin"
    elif picr.BelowGlobalFloor in kinds:
        advice = "a reset does not help against the global floor"
    elif picr.SuiteUnknown in kinds:
        advice = "a reset does not help: the policy refuses unknown suites"
    elif host_reason is not None:
        advice = "a reset does not help against require_group_capture"
    else:
        advice = "if the peer changed on purpose, call reset(peer)"
    return "; ".join(reasons) or "the policy refused it", advice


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
        self, what: str, peer_id: str, protocol: str, reason: str, advice: str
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
        logger.warning(
            "picr: refused %s peer=%s protocol=%s reason=%s advice=%s "
            "left_out=%d",
            what,
            _field(peer_id),
            _field(protocol),
            json.dumps(reason),
            json.dumps(advice),
            left_out,
        )


def _field(value: str) -> str:
    return value if _PLAIN.fullmatch(value) else json.dumps(value)
