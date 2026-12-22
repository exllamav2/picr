"""The recompute-and-compare check (spec v0.2 section 5).

Both peers hold both authenticated offers, compute `expected`, and
abort before sending anything they would regret if the suite the
transport actually negotiated differs. Nothing here is transmitted.

`expected` depends only on the two offers and the shared suite
registry, so both peers compute the same answer. Unknown suites are
skipped. That is safe only because a host never offers a suite its own
registry does not know (check with SuiteRegistry.check_own_offer): then
any suite in both offers is known to both registries, with the same
attributes since the table is shared.
"""

from __future__ import annotations

import enum

from ._validation import require_u16
from .offer import Offer, OfferError
from .suite import SuiteId, SuiteRegistry


class NegoError(Exception):
    """Base class for negotiation check errors."""


class InitiatorMalformed(NegoError):
    def __init__(self, error: OfferError) -> None:
        super().__init__(f"initiator offer malformed: {error}")
        self.error = error


class ResponderMalformed(NegoError):
    def __init__(self, error: OfferError) -> None:
        super().__init__(f"responder offer malformed: {error}")
        self.error = error


class NoMutualSuite(NegoError):
    """No suite is in both offers and at or above both minimum PQ
    levels."""

    def __init__(self) -> None:
        super().__init__("no mutual suite meets both floors")


class Mismatch(NegoError):
    """The transport negotiated something other than `expected`."""

    def __init__(self, expected: SuiteId, actual: SuiteId) -> None:
        super().__init__(
            f"negotiated 0x{actual:04x} but the offers imply 0x{expected:04x}"
        )
        self.expected = expected
        self.actual = actual


class Role(enum.Enum):
    """Which side of the handshake this host played."""

    Initiator = "Initiator"
    Responder = "Responder"


def expected(i: Offer, r: Offer, reg: SuiteRegistry) -> SuiteId:
    """The suite negotiation must produce absent an attacker: the first
    suite in the initiator's order that the responder also offered and
    whose PQ level meets both peers' minimum."""
    try:
        i = i._validated_copy()
    except OfferError as e:
        raise InitiatorMalformed(e) from e
    try:
        r = r._validated_copy()
    except OfferError as e:
        raise ResponderMalformed(e) from e
    floor = max(i.min_pq_level, r.min_pq_level)
    for s in i.suites:
        if s in r.suites:
            level = reg.pq_level(s)
            if level is not None and level >= floor:
                return s
    raise NoMutualSuite()


def verify(i: Offer, r: Offer, actual: SuiteId, reg: SuiteRegistry) -> SuiteId:
    """Check the transport's actual choice against `expected`. Returns
    the verified suite on success.

    Arguments are always (initiator's offer, responder's offer),
    whichever side calls it. Hosts should normally call verify_as,
    which takes the local role and orders them correctly.
    """
    require_u16("actual", actual)
    e = expected(i, r, reg)
    if e == actual:
        return e
    raise Mismatch(expected=e, actual=actual)


def verify_as(
    role: Role,
    local: Offer,
    remote: Offer,
    actual: SuiteId,
    reg: SuiteRegistry,
) -> SuiteId:
    """verify() from one side's point of view.

    Takes this host's own offer and the peer's, and puts them in
    initiator, responder order. Prefer this to calling verify directly:
    passing (mine, theirs) to verify on both sides makes the two peers
    check different things.
    """
    if not isinstance(role, Role):
        raise TypeError(f"role must be a Role, got {type(role).__name__}")
    if role is Role.Initiator:
        return verify(local, remote, actual, reg)
    return verify(remote, local, actual, reg)
