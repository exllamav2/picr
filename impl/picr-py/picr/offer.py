"""The PicrOffer record and its canonical encoding (spec v0.2 section 4).

v0.2 offer: a version, a minimum PQ level, and the suites in preference
order. Encoding, all integers big-endian:

    u16 picr_version
    u8  min_pq_level
    u8  n_suites            (1 to MAX_SUITES)
    n_suites x u16 suite id (preference order, never sorted)

Every field is fixed width or length prefixed, lengths are checked
before they are written, and decoding rejects trailing bytes, so the
encoding is injective (vector V11).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ._validation import require_u8, require_u16
from .suite import MAX_PQ_LEVEL, SuiteId

PICR_VERSION = 2

# Upper bound on suites in one offer. Real deployments offer a handful;
# the bound keeps decoding cheap and the length prefix unambiguous.
MAX_SUITES = 64
_MAX_OFFER_BYTES = 4 + 2 * MAX_SUITES


class OfferError(Exception):
    """Base class for offer encoding and validation errors."""


class OfferTruncatedError(OfferError):
    """The bytes end before the offer is complete."""

    def __init__(self) -> None:
        super().__init__("offer truncated")


class OfferTrailingBytesError(OfferError):
    """There are more bytes after a complete offer."""

    def __init__(self) -> None:
        super().__init__("trailing bytes after offer")


class OfferUnsupportedVersionError(OfferError):
    """The version of the offer is not PICR_VERSION."""

    def __init__(self, version: int) -> None:
        super().__init__(f"unsupported PICR version {version}")
        self.version = version


class OfferNoSuitesError(OfferError):
    """The offer lists no suite."""

    def __init__(self) -> None:
        super().__init__("offer lists no suites")


class OfferTooManySuitesError(OfferError):
    """The offer lists more than MAX_SUITES suites."""

    def __init__(self, count: int) -> None:
        super().__init__(f"offer lists {count} suites, more than {MAX_SUITES}")
        self.count = count


class OfferDuplicateSuiteError(OfferError):
    """The offer lists one suite twice."""

    def __init__(self, suite: SuiteId) -> None:
        super().__init__(f"suite 0x{suite:04x} listed twice")
        self.suite = suite


class OfferMinPqLevelOutOfRangeError(OfferError):
    """The minimum PQ level of the offer is above MAX_PQ_LEVEL."""

    def __init__(self, level: int) -> None:
        super().__init__(f"min_pq_level {level} above {MAX_PQ_LEVEL}")
        self.level = level


@dataclass
class Offer:
    """A v0.2 offer: version, minimum PQ level, suites in preference
    order, most preferred first."""

    picr_version: int
    # This peer will not accept a suite below this PQ level (0 to 5).
    min_pq_level: int
    suites: List[SuiteId]

    @classmethod
    def new(cls, min_pq_level: int, suites: List[SuiteId]) -> "Offer":
        """Each element is one suite ID. Pass a list of integers here.
        A bytes iterable yields separate byte values. Use decode for an
        encoded offer.
        """
        return cls(
            picr_version=PICR_VERSION,
            min_pq_level=min_pq_level,
            suites=list(suites),
        )

    def encode(self) -> bytes:
        """Encode. Fails instead of truncating when the offer is outside
        the valid domain."""
        checked = self._validated_copy()
        out = bytearray()
        out += checked.picr_version.to_bytes(2, "big")
        out.append(checked.min_pq_level)
        out.append(len(checked.suites))
        for s in checked.suites:
            out += s.to_bytes(2, "big")
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes | bytearray | memoryview) -> "Offer":
        """Strict decode followed by validate. A failure here is a
        present-but-malformed binding and aborts in every policy mode
        (R4)."""
        if not isinstance(buf, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"offer bytes must be bytes-like, got {type(buf).__name__}"
            )
        if type(buf) is not bytes:
            # Keep one extra byte so the ordinary reader still distinguishes
            # excess count from trailing data without copying a huge buffer.
            with memoryview(buf) as view:
                if view.nbytes <= _MAX_OFFER_BYTES:
                    buf = view.tobytes()
                elif view.c_contiguous:
                    buf = view.cast("B")[: _MAX_OFFER_BYTES + 1].tobytes()
                elif view.ndim == 1 and view.itemsize <= _MAX_OFFER_BYTES:
                    limit = _MAX_OFFER_BYTES // view.itemsize + 1
                    buf = view[:limit].tobytes()
                else:
                    # Noncontiguous multidimensional views cannot be cast
                    # to bytes without materializing the entire buffer.
                    raise OfferTrailingBytesError()
        r = _Reader(buf)
        picr_version = r.u16()
        min_pq_level = r.u8()
        n = r.u8()
        if n > MAX_SUITES:
            raise OfferTooManySuitesError(n)
        suites = [r.u16() for _ in range(n)]
        if r.pos != len(buf):
            raise OfferTrailingBytesError()
        offer = cls(
            picr_version=picr_version,
            min_pq_level=min_pq_level,
            suites=suites,
        )
        offer.validate()
        return offer

    def validate(self) -> None:
        """Structural checks. Unknown suite ids are allowed: a newer
        peer may offer suites an older one has never heard of, and those
        simply never match (spec v0.2 section 5). Values outside the
        fixed width integer domains Rust uses are type errors or value
        errors before the structural checks."""
        self._validated_copy()

    def _validated_copy(self) -> "Offer":
        """Keep the exact fields checked, including preference order."""
        version, floor, suites = self.picr_version, self.min_pq_level, self.suites
        require_u16("picr_version", version)
        require_u8("min_pq_level", floor)
        if version != PICR_VERSION:
            raise OfferUnsupportedVersionError(version)
        if floor > MAX_PQ_LEVEL:
            raise OfferMinPqLevelOutOfRangeError(floor)
        count = len(suites)
        if count == 0:
            raise OfferNoSuitesError()
        if count > MAX_SUITES:
            raise OfferTooManySuitesError(count)
        seen = set()
        checked = []
        for index in range(count):
            suite = suites[index]
            require_u16(f"suites[{index}]", suite)
            if suite in seen:
                raise OfferDuplicateSuiteError(suite)
            seen.add(suite)
            checked.append(suite)
        return Offer(version, floor, checked)


class _Reader:
    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def read(self, n: int) -> bytes:
        end = self.pos + n
        s = self.buf[self.pos : end]
        if len(s) != n:
            raise OfferTruncatedError()
        self.pos = end
        return s

    def u8(self) -> int:
        return self.read(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.read(2), "big")
