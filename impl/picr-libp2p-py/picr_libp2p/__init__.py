"""Prototype PICR downgrade guard for py-libp2p.

picr_libp2p.guard is the libp2p-free core; picr_libp2p.adapter wraps a
py-libp2p TransportUpgrader and installs the QUIC swarm hook in
picr_libp2p.quic. picr_libp2p.negotiation is an experimental check of the
choice between TLS and Noise. The implementation is built on the picr
package (impl/picr-py).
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
    "install",
]
