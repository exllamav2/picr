"""Prototype PICR downgrade guard for py-libp2p.

picr_libp2p.guard is the libp2p-free core; picr_libp2p.adapter wraps a
py-libp2p TransportUpgrader and installs the QUIC swarm hook in
picr_libp2p.quic. picr_libp2p.negotiation is an experimental check of the
choice between TLS and Noise. picr_libp2p.pinfile keeps the pins of a guard
in a file. The implementation is built on the picr package (impl/picr-py).
"""

from .adapter import (
    AUTHENTICATING_PROTOCOLS,
    DowngradeRefused,
    GuardedUpgrader,
    OfferVerificationFailed,
    install,
)
from .guard import (
    DEFAULT_PROTOCOL_SUITES,
    DialAdvice,
    DowngradeGuard,
    GuardStats,
)
from .negotiation import NegotiationError, NegotiationErrorKind
from picr.peer_id import canonical_peer_id
from .pinfile import PinFileStatus, create_pin_file

__all__ = [
    "AUTHENTICATING_PROTOCOLS",
    "DEFAULT_PROTOCOL_SUITES",
    "DialAdvice",
    "DowngradeGuard",
    "DowngradeRefused",
    "GuardStats",
    "GuardedUpgrader",
    "NegotiationError",
    "NegotiationErrorKind",
    "OfferVerificationFailed",
    "PinFileStatus",
    "canonical_peer_id",
    "create_pin_file",
    "install",
]
