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
from typing import NoReturn

from ._validation import require_u16
from .offer import PICR_VERSION, Offer, OfferError
from .suite import SuiteId, SuiteRegistry


class NegoError(Exception):
    """Base class for negotiation check errors."""


class InitiatorMalformedError(NegoError):
    """The initiator's offer is not valid. `error` says why."""

    def __init__(self, error: OfferError) -> None:
        super().__init__(f"initiator offer malformed: {error}")
        self.error = error


class ResponderMalformedError(NegoError):
    """The responder's offer is not valid. `error` says why."""

    def __init__(self, error: OfferError) -> None:
        super().__init__(f"responder offer malformed: {error}")
        self.error = error


class NoMutualSuiteError(NegoError):
    """No suite is in both offers and at or above both minimum PQ
    levels."""

    def __init__(self) -> None:
        super().__init__("no mutual suite meets both floors")


class MismatchError(NegoError):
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


class VerifiedBinding:
    """Proof that verify_binding() or verify_binding_as() succeeded, with
    the suite that it confirmed. Nothing else creates one, and it cannot be
    changed.

    It does not say for which connection the check ran. Use the proof only
    for the session of that connection, see Session.bound().
    """

    __slots__ = ("_suite",)
    _suite: SuiteId

    def __init__(self, *arguments: object, **keywords: object) -> None:
        raise TypeError(
            "a VerifiedBinding comes from verify_binding() or "
            "verify_binding_as()"
        )

    @property
    def suite(self) -> SuiteId:
        """The suite that the check confirmed."""
        return self._suite

    @property
    def picr_version(self) -> int:
        """The PICR version of the verified offers."""
        return PICR_VERSION

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a VerifiedBinding cannot be changed")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a VerifiedBinding cannot be changed")

    def __eq__(self, other: object) -> bool:
        if type(other) is not VerifiedBinding:
            return NotImplemented
        return self._suite == other._suite

    def __hash__(self) -> int:
        return hash((VerifiedBinding, self._suite))

    def __repr__(self) -> str:
        return f"VerifiedBinding(suite=0x{self._suite:04x})"

    def __copy__(self) -> VerifiedBinding:
        return self

    def __deepcopy__(self, memo: object) -> VerifiedBinding:
        return self

    def __reduce__(self) -> NoReturn:
        raise TypeError("cannot pickle a VerifiedBinding")


def _proof(suite: SuiteId) -> VerifiedBinding:
    binding = object.__new__(VerifiedBinding)
    object.__setattr__(binding, "_suite", suite)
    return binding


def expected(
    initiator: Offer, responder: Offer, registry: SuiteRegistry
) -> SuiteId:
    """The suite negotiation must produce absent an attacker: the first
    suite in the initiator's order that the responder also offered and
    whose PQ level meets both peers' minimum."""
    try:
        initiator = initiator._validated_copy()
    except OfferError as e:
        raise InitiatorMalformedError(e) from e
    try:
        responder = responder._validated_copy()
    except OfferError as e:
        raise ResponderMalformedError(e) from e
    floor = max(initiator.min_pq_level, responder.min_pq_level)
    for suite in initiator.suites:
        if suite in responder.suites:
            level = registry.pq_level(suite)
            if level is not None and level >= floor:
                return suite
    raise NoMutualSuiteError()


def verify_binding(
    initiator: Offer,
    responder: Offer,
    actual: SuiteId,
    registry: SuiteRegistry,
) -> VerifiedBinding:
    """Check the transport's actual choice against `expected`, and return
    the proof for Session.bound().

    Arguments are always (initiator's offer, responder's offer),
    whichever side calls it. Hosts should normally call
    verify_binding_as(), which takes the local role and orders them
    correctly.
    """
    require_u16("actual", actual)
    suite = expected(initiator, responder, registry)
    if suite == actual:
        return _proof(suite)
    raise MismatchError(expected=suite, actual=actual)


def verify_binding_as(
    role: Role,
    local: Offer,
    remote: Offer,
    actual: SuiteId,
    registry: SuiteRegistry,
) -> VerifiedBinding:
    """verify_binding() from one side's point of view.

    Takes this host's own offer and the peer's, and puts them in
    initiator, responder order. Passing (mine, theirs) to verify_binding()
    on both sides would make the two peers check different things.
    """
    if not isinstance(role, Role):
        raise TypeError(f"role must be a Role, got {type(role).__name__}")
    if role is Role.Initiator:
        return verify_binding(local, remote, actual, registry)
    return verify_binding(remote, local, actual, registry)


def verify(
    initiator: Offer,
    responder: Offer,
    actual: SuiteId,
    registry: SuiteRegistry,
) -> SuiteId:
    """verify_binding() for a caller that needs only the suite."""
    return verify_binding(initiator, responder, actual, registry).suite


def verify_as(
    role: Role,
    local: Offer,
    remote: Offer,
    actual: SuiteId,
    registry: SuiteRegistry,
) -> SuiteId:
    """verify_binding_as() for a caller that needs only the suite."""
    return verify_binding_as(role, local, remote, actual, registry).suite
