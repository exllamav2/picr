"""py-libp2p adapter for DowngradeGuard.

libp2p specifics live here so picr_libp2p.guard stays free of any
libp2p import. The adapter wraps a TransportUpgrader: after the
security upgrade completes and before the muxer upgrade (and so before
any application data) it feeds the negotiated protocol and the
authenticated remote peer into the guard, and closes the connection
with DowngradeRefused when the pin store verdicts Refuse.

What the secure connection reports, and where it comes from:

- ``negotiated_security_protocol``: str, set by
  SecurityMultistream.secure_inbound/secure_outbound on py-libp2p main.
- ``get_remote_peer()``: the peer ID the security transport
  authenticated. Noise XX derives it from the verified handshake
  payload; TLS derives it from the libp2p certificate extension.
- ``picr_offers`` (optional attribute): a tuple
  ``(role, local_offer, remote_offer)`` carrying both PICR offers as
  authenticated by the transport's binding profile, with role a
  picr.Role or the string "initiator"/"responder". When present, the
  adapter runs verify_as() itself and derives binding_verified from
  the result; a failed verify aborts with OfferVerificationFailed.
- ``picr_binding_verified`` (optional attribute): a transport that ran
  verify() itself reports the boolean directly.
- ``picr_tls_group`` (optional attribute): the negotiated TLS group as
  an IANA codepoint, for /tls/1.0.0. Python's ssl module cannot report
  it today.
- ``picr_identity_authenticated`` (optional attribute): explicit
  override for the identity assertion. Without it the adapter assumes
  the transports in AUTHENTICATING_PROTOCOLS authenticate the peer
  identity and everything else does not.

None of the picr_* attributes exist on py-libp2p main; they name the
hooks the upstream change would provide. The module only duck-types
them, so no libp2p import is needed for the wrapper itself. The one
place a real libp2p symbol is wanted, install() checking for a Swarm,
imports it lazily.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Tuple

import picr
from picr import Offer, Outcome, Role, Verdict

from .guard import DowngradeGuard

logger = logging.getLogger(__name__)

# Security transports that prove the remote peer identity inside the
# handshake. Noise XX verifies the handshake payload signature and
# derives the peer ID from it; secio verifies the proposal signature;
# TLS verifies the libp2p certificate extension. /plaintext/2.0.0 is
# absent: it checks only that the announced key matches the announced
# peer ID, which is a self-description, not authentication.
AUTHENTICATING_PROTOCOLS = frozenset(
    {
        "/noise",
        "/noise-mlkem768-hfs/0.1.0",
        "/noise-mlkem768-hfs/0.2.0",
        "/noise-mlkem768-hfs/0.3.0",
        "/tls/1.0.0",
        "/secio/1.0.0",
    }
)


class DowngradeRefused(Exception):
    """The pin store refused this session; the connection was closed.

    Raised where py-libp2p would otherwise hand a downgraded secure
    connection to the muxer upgrade and on to the application.
    """

    def __init__(self, peer_id: str, outcome: Outcome[str]) -> None:
        findings = [
            e.kind.finding
            for e in outcome.events
            if isinstance(e.kind, picr.FindingEvent)
        ]
        super().__init__(
            f"downgrade guard refused session with {peer_id}: "
            f"{[type(f).__name__ for f in findings]}"
        )
        self.peer_id = peer_id
        self.outcome = outcome


class OfferVerificationFailed(Exception):
    """picr.verify_as() rejected the carried offers.

    The transport negotiated something other than what the two
    authenticated offers imply, or an offer was malformed or no mutual
    suite exists. This aborts before application data in every policy
    mode (spec sections 5 R4 and 7.2), so the exception is raised
    regardless of the pin policy.
    """

    def __init__(self, peer_id: str, error: picr.NegoError) -> None:
        super().__init__(f"offer verification failed for {peer_id}: {error}")
        self.peer_id = peer_id
        self.error = error


class GuardedUpgrader:
    """Drop-in wrapper around a py-libp2p TransportUpgrader.

    Assign it over swarm.upgrader (host.get_network().upgrader); Swarm
    only calls upgrade_security() and upgrade_connection() on it.
    """

    def __init__(
        self,
        upgrader: Any,
        guard: DowngradeGuard,
        *,
        authenticating: Optional[frozenset] = None,
    ) -> None:
        self._upgrader = upgrader
        self.guard = guard
        self._authenticating = (
            AUTHENTICATING_PROTOCOLS
            if authenticating is None
            else frozenset(authenticating)
        )

    def __getattr__(self, name: str) -> Any:
        # Swarm and callers may reach for other TransportUpgrader
        # attributes (security_multistream, muxer_multistream); forward
        # everything this wrapper does not define.
        return getattr(self._upgrader, name)

    async def upgrade_security(
        self, raw_conn: Any, is_initiator: bool, peer_id: Any = None
    ) -> Any:
        """upgrade_security plus one pin-store observation, before the
        muxer upgrade."""
        if is_initiator:
            secure_conn = await self._upgrader.upgrade_security(
                raw_conn, True, peer_id
            )
        else:
            secure_conn = await self._upgrader.upgrade_security(raw_conn, False)
        try:
            self._observe(secure_conn)
        except BaseException:
            await secure_conn.close()
            raise
        return secure_conn

    async def upgrade_connection(self, conn: Any, peer_id: Any) -> Any:
        return await self._upgrader.upgrade_connection(conn, peer_id)

    def _observe(self, secure_conn: Any) -> Outcome[str]:
        protocol_id = getattr(secure_conn, "negotiated_security_protocol", None)
        remote_peer = secure_conn.get_remote_peer()
        peer_str = str(remote_peer)

        authenticated = getattr(
            secure_conn,
            "picr_identity_authenticated",
            protocol_id in self._authenticating,
        )

        binding_verified = getattr(secure_conn, "picr_binding_verified", False)
        offers = getattr(secure_conn, "picr_offers", None)
        if offers is not None:
            binding_verified = self._verify_offers(
                peer_str, secure_conn, protocol_id, offers
            )

        tls_group = getattr(secure_conn, "picr_tls_group", None)

        outcome = self.guard.after_handshake(
            peer_str,
            protocol_id,
            authenticated,
            binding_verified,
            tls_group=tls_group,
        )
        for event in outcome.events:
            logger.info("picr audit %s", event)
        if outcome.verdict is Verdict.Refuse:
            raise DowngradeRefused(peer_str, outcome)
        return outcome

    def _verify_offers(
        self,
        peer_str: str,
        secure_conn: Any,
        protocol_id: Optional[str],
        offers: Tuple[Any, Offer, Offer],
    ) -> bool:
        role, local_offer, remote_offer = offers
        if isinstance(role, str):
            if role == "initiator":
                role = Role.Initiator
            elif role == "responder":
                role = Role.Responder
            else:
                raise OfferVerificationFailed(
                    peer_str, picr.NegoError(f"bad role {role!r} in picr_offers")
                )
        tls_group = getattr(secure_conn, "picr_tls_group", None)
        try:
            self.guard.check_offers(
                role, local_offer, remote_offer, protocol_id or "", tls_group
            )
        except picr.NegoError as error:
            raise OfferVerificationFailed(peer_str, error) from error
        return True


def install(network: Any, guard: DowngradeGuard) -> GuardedUpgrader:
    """Wrap the upgrader on a libp2p Swarm (host.get_network()).

    Returns the GuardedUpgrader now in place so callers can reach the
    guard through it. The libp2p import is lazy: this is the one place
    the adapter touches a libp2p symbol, and only to refuse an object
    that is not a Swarm.
    """
    from libp2p.network.swarm import Swarm

    if not isinstance(network, Swarm):
        raise TypeError(f"expected a Swarm, got {type(network)!r}")
    wrapped = GuardedUpgrader(network.upgrader, guard)
    network.upgrader = wrapped
    return wrapped
