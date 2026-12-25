"""Suite identifiers and the suite registry (spec v0.2 section 3).

A suite id is a codepoint in one shared table, like a TLS named group.
Its security attributes are properties of the suite, not of anyone's
preference order, so two peers can never disagree about how strong a
suite is. Preference is expressed only by the order of a peer's offer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from ._validation import require_bool, require_u8, require_u16

# Opaque suite identifier (Rust u16). Per threat T5 a suite id commits
# to its parameter sizes, so two strengths never share an id.
SuiteId = int

# Highest meaningful PQ level (NIST security categories 1 to 5).
MAX_PQ_LEVEL = 5


@dataclass(frozen=True)
class SuiteInfo:
    """Security attributes of a suite.

    pq_level is the NIST security category of the suite's post-quantum
    key exchange component, 1 to 5, or 0 if the suite has none
    (classical only). It is the attribute floors and pins are expressed
    in: it decides whether recorded traffic survives a future quantum
    attacker.

    is_hybrid records whether the suite also has a classical key
    exchange component. It is recorded for audit; floors do not depend
    on it (spec v0.2 section 3 explains why).
    """

    pq_level: int
    is_hybrid: bool

    @classmethod
    def classical(cls) -> "SuiteInfo":
        """A suite without a post-quantum component: level 0."""
        return cls(pq_level=0, is_hybrid=False)

    @classmethod
    def hybrid(cls, pq_level: int) -> "SuiteInfo":
        """A suite with a post-quantum and a classical component."""
        return cls(pq_level=pq_level, is_hybrid=True)

    @classmethod
    def pq_only(cls, pq_level: int) -> "SuiteInfo":
        """A suite with only a post-quantum component."""
        return cls(pq_level=pq_level, is_hybrid=False)


class RegistryError(Exception):
    """Base class for registry errors."""


class RegistryDuplicateSuiteError(RegistryError):
    """The table has two entries for one suite id."""

    def __init__(self, suite: SuiteId) -> None:
        super().__init__(f"duplicate suite id 0x{suite:04x}")
        self.suite = suite


class RegistryLevelAboveMaxError(RegistryError):
    """The table has an entry with a PQ level above MAX_PQ_LEVEL."""

    def __init__(self, suite: SuiteId, level: int) -> None:
        super().__init__(
            f"suite 0x{suite:04x} has pq_level {level} > {MAX_PQ_LEVEL}"
        )
        self.suite = suite
        self.level = level


class UnknownSuiteError(RegistryError):
    """This registry does not have the suite. check_own_offer() and
    without() raise it."""

    def __init__(self, suite: SuiteId) -> None:
        super().__init__(f"suite 0x{suite:04x} is not in registry")
        self.suite = suite


class SuiteRegistry:
    """The shared codepoint table.

    Every deployment that talks to another must agree on it; it is
    append-only and an id is never reassigned. The constructor validates
    the table like Rust `SuiteRegistry::new` (which panics on the same
    errors this raises); use `try_new` for the fallible spelling.
    """

    def __init__(
        self, suites: Iterable[Tuple[SuiteId, SuiteInfo]] = ()
    ) -> None:
        entries = []
        seen = set()
        for s, info in suites:
            require_u16("suite id", s)
            if not isinstance(info, SuiteInfo):
                raise TypeError(
                    f"suite info must be a SuiteInfo, got {type(info).__name__}"
                )
            info = SuiteInfo(info.pq_level, info.is_hybrid)
            require_u8("pq_level", info.pq_level)
            require_bool("is_hybrid", info.is_hybrid)
            if s in seen:
                raise RegistryDuplicateSuiteError(s)
            if info.pq_level > MAX_PQ_LEVEL:
                raise RegistryLevelAboveMaxError(s, info.pq_level)
            entries.append((s, info))
            seen.add(s)
        self._suites = entries

    @classmethod
    def try_new(
        cls, suites: Iterable[Tuple[SuiteId, SuiteInfo]]
    ) -> "SuiteRegistry":
        """Reject a duplicate id or a pq_level above MAX_PQ_LEVEL."""
        return cls(suites)

    @classmethod
    def new(
        cls, suites: Iterable[Tuple[SuiteId, SuiteInfo]]
    ) -> "SuiteRegistry":
        """Like try_new, for tables written in code."""
        return cls(suites)

    def _lookup(self, s: SuiteId) -> Optional[SuiteInfo]:
        require_u16("suite id", s)
        for t, info in self._suites:
            if t == s:
                return info
        return None

    def get(self, suite: SuiteId) -> Optional[SuiteInfo]:
        """The attributes of the suite, or None if this registry does not
        know it."""
        info = self._lookup(suite)
        return SuiteInfo(info.pq_level, info.is_hybrid) if info is not None else None

    def pq_level(self, suite: SuiteId) -> Optional[int]:
        """The PQ level of the suite, or None if this registry does not
        know it."""
        info = self._lookup(suite)
        return info.pq_level if info is not None else None

    def check_own_offer(self, suites: Sequence[SuiteId]) -> None:
        """Check an offer this host is about to send.

        A host MUST NOT offer a suite its own registry does not know
        (spec v0.2 section 5); that rule is what makes both peers
        compute the same `expected`. Raises UnknownSuiteError for the
        first suite that this registry does not know.
        """
        for suite in suites:
            if self._lookup(suite) is None:
                raise UnknownSuiteError(suite)

    def without(self, suites: Iterable[SuiteId]) -> "SuiteRegistry":
        """This table without the given suites, for a host that
        withdraws them.

        Take them out of the offer as well: `check_own_offer` rejects
        them from then on. Raises UnknownSuiteError for a suite that this
        registry does not have, because a wrong id would leave the
        suite in use.
        """
        withdrawn = tuple(suites)
        self.check_own_offer(withdrawn)
        return SuiteRegistry(
            (s, info) for s, info in self._suites if s not in withdrawn
        )

    @classmethod
    def standard(cls) -> "SuiteRegistry":
        """The standard table at STANDARD_REGISTRY_VERSION.

        Every assigned TLS group PICR knows, with the NIST category of
        its ML-KEM component (512 is 1, 768 is 3, 1024 is 5). Hosts
        should start from this and only add private use entries.
        """
        return cls(
            [
                (group.SECP256R1, SuiteInfo.classical()),
                (group.SECP384R1, SuiteInfo.classical()),
                (group.SECP521R1, SuiteInfo.classical()),
                (group.X25519, SuiteInfo.classical()),
                (group.X448, SuiteInfo.classical()),
                (group.MLKEM512, SuiteInfo.pq_only(1)),
                (group.MLKEM768, SuiteInfo.pq_only(3)),
                (group.MLKEM1024, SuiteInfo.pq_only(5)),
                (group.SECP256R1_MLKEM768, SuiteInfo.hybrid(3)),
                (group.X25519_MLKEM768, SuiteInfo.hybrid(3)),
                (group.SECP384R1_MLKEM1024, SuiteInfo.hybrid(5)),
                (group.SECP256R1_MLKEM512, SuiteInfo.hybrid(1)),
                (group.MLKEM512_X25519, SuiteInfo.hybrid(1)),
                (group.CURVESM2_MLKEM768, SuiteInfo.hybrid(3)),
                (group.MLKEM1024_X448, SuiteInfo.hybrid(5)),
            ]
        )

    @classmethod
    def standard_with(
        cls, extra: Iterable[Tuple[SuiteId, SuiteInfo]]
    ) -> "SuiteRegistry":
        """The standard table plus extra entries.

        For private use codepoints or assigned groups the standard table
        does not list yet. An extra entry may not redefine a standard
        one; raises RegistryError on invalid input.
        """
        all_entries: List[Tuple[SuiteId, SuiteInfo]] = list(
            cls.standard()._suites
        )
        all_entries.extend(extra)
        return cls(all_entries)


class group:
    """Codepoints from the IANA TLS Supported Groups registry.

    PICR v0.2 reuses that registry instead of inventing one: it already
    exists, its assignments are public and never reassigned, and every
    libp2p security transport needs some name for its key exchange
    anyway. A suite id therefore names the key exchange; symmetric
    primitives are fixed by the transport's protocol id.
    """

    SECP256R1: SuiteId = 0x0017
    SECP384R1: SuiteId = 0x0018
    SECP521R1: SuiteId = 0x0019
    X25519: SuiteId = 0x001D
    X448: SuiteId = 0x001E
    MLKEM512: SuiteId = 0x0200
    MLKEM768: SuiteId = 0x0201
    MLKEM1024: SuiteId = 0x0202
    SECP256R1_MLKEM768: SuiteId = 0x11EB
    X25519_MLKEM768: SuiteId = 0x11EC
    SECP384R1_MLKEM1024: SuiteId = 0x11ED
    SECP256R1_MLKEM512: SuiteId = 0x11E9
    MLKEM512_X25519: SuiteId = 0x11EA
    CURVESM2_MLKEM768: SuiteId = 0x11EE
    MLKEM1024_X448: SuiteId = 0x11EF
    # The range TLS reserves for private use. For experiments that have
    # no assigned codepoint, such as a round 3 Kyber build. Never use
    # these between organisations.
    PRIVATE_USE_START: SuiteId = 0xFE00
    PRIVATE_USE_END: SuiteId = 0xFEFF


# Version of SuiteRegistry.standard(). Bumped whenever an entry is
# added. Entries are never changed or removed. A host withdraws a suite
# in its own configuration (SuiteRegistry.without), not here (spec v0.2
# section 11 Q4).
STANDARD_REGISTRY_VERSION = 2
