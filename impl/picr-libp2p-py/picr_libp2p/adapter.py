"""py-libp2p adapter for Guard.

libp2p specifics live here so picr_libp2p.guard stays free of any
libp2p import. The adapter wraps a TransportUpgrader: after the
security upgrade completes and before the muxer upgrade (and so before
any application data) it feeds the negotiated protocol and the
authenticated remote peer into the guard, and closes the connection
with RefusedError when the pin store verdicts Refuse.

The EXPERIMENTAL negotiation check of spec/bp-c-libp2p.md is off by
default. When it is on, it runs between the security upgrade and the
pin store: both peers compare their security protocol lists inside the
secured channel (picr_libp2p.negotiation), and a connection whose
negotiation was changed is closed with NegotiationError.

What the secure connection reports, and where it comes from:

- ``negotiated_security_protocol``: str, set by
  SecurityMultistream.secure_inbound/secure_outbound on py-libp2p main.
- ``get_remote_peer()``: the peer ID the security transport
  authenticated. Noise XX derives it from the verified handshake
  payload; TLS derives it from the libp2p certificate extension when
  that extension is present, but py-libp2p AutoTLS also returns
  /tls/1.0.0 sessions keyed by the unauthenticated pre-TLS primitive
  key exchange or by a placeholder identity for broker registration.
  The adapter checks which path actually ran instead of trusting the
  protocol id.
- ``picr_offers`` (optional attribute): exactly a tuple
  ``(role, local_offer, remote_offer)`` carrying both PICR offers as
  authenticated by the transport's binding profile, with role a
  picr.Role or the string "initiator"/"responder" and both offers
  picr.Offer instances. Anything else is malformed carriage metadata
  and aborts with OfferVerificationError (spec section 5 R4): a
  malformed record is never coerced into a verified binding. On a
  transport with no defined binding profile (today: /tls/1.0.0) the
  offers cannot be verified and the session is recorded unbound.
- ``picr_binding`` (optional attribute): the picr.VerifiedBinding that a
  transport got when it ran picr.verify_binding_as() itself. Anything
  else is ignored with a warning, and so is a proof on a transport with
  no defined binding profile: nothing there can have run a spec verify.
  The boolean picr_binding_verified of version 0.2 is ignored too.
- ``picr_tls_group`` (optional attribute): the negotiated TLS group as
  an IANA codepoint, for /tls/1.0.0. Without it the adapter asks Python's
  ssl module, which can report the group from Python 3.15 on
  (picr_libp2p.tls_group).
- ``picr_identity_authenticated`` (optional attribute): explicit
  boolean override for the identity assertion. Without it the adapter
  assumes the transports in AUTHENTICATING_PROTOCOLS authenticate the
  peer identity and everything else does not. /tls/1.0.0 is kept out of
  the default set; a TLS session counts as authenticated only when the
  peer certificate carries a libp2p extension whose SignedKey verifies
  and whose derived peer ID equals get_remote_peer(), and an operator
  can still force the old blanket assumption by passing a custom
  ``authenticating`` set containing it.

None of the picr_* attributes exist on py-libp2p main; they name the
hooks the upstream change would provide. The module only duck-types
them, so no libp2p import is needed for the wrapper itself. The one
place a real libp2p symbol is wanted, install() checking for a Swarm,
imports it lazily.

QUIC, WebTransport and WebRTC bypass this upgrader path entirely.
install() delegates them to picr_libp2p.quic, which wraps Swarm.add_conn
after peer verification and before swarm registration.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Tuple

import picr
from picr import Offer, Outcome, Role, Verdict
from picr._validation import require_bool

from ._cleanup import close_best_effort
from ._errors import FindableError
from .guard import Guard
from .negotiation import (
    NegotiationError,
    NegotiationErrorKind,
    NegotiationRole,
    NegotiationSession,
    encode_message,
    run_negotiation,
)
from .quic import check_repeat_install as check_quic_repeat_install
from .quic import install_add_conn_hook as install_quic_add_conn_hook
from .quic import is_reported, mark_reported
from .refusal import protocol_name, refusal_text
from .tls_group import negotiated_tls_group

logger: logging.Logger = logging.getLogger(__name__)

# Security transports that always prove the remote peer identity inside
# the handshake. Noise XX verifies the handshake payload signature and
# derives the peer ID from it; secio verifies the proposal signature.
# /plaintext/2.0.0 is absent: it checks only that the announced key
# matches the announced peer ID, which is a self-description, not
# authentication. /tls/1.0.0 is absent too: on py-libp2p the same
# protocol id covers both certificate-extension sessions that do prove
# the peer ID and AutoTLS sessions that do not, so TLS gets a
# per-session check in _tls_peer_authenticated instead.
AUTHENTICATING_PROTOCOLS = frozenset(
    {
        "/noise",
        "/noise-mlkem768-hfs/0.1.0",
        "/noise-mlkem768-hfs/0.2.0",
        "/noise-mlkem768-hfs/0.3.0",
        "/secio/1.0.0",
    }
)

# Dotted string form of the libp2p TLS certificate extension OID
# (libp2p/security/tls/certificate.py LIBP2P_EXTENSION_OID). The
# extension carries a SignedKey: the peer's serialized host public key
# and that key's signature over b"libp2p-tls-handshake:" plus the
# certificate's SubjectPublicKeyInfo DER. Its presence is necessary but
# not sufficient for an authenticated session; the adapter re-parses
# and re-verifies it and cross checks the derived peer ID against
# get_remote_peer() before crediting authentication.
LIBP2P_TLS_EXTENSION_OID = "1.3.6.1.4.1.53594.1.1"


class RefusedError(FindableError):
    """The pin store refused this session; the connection was closed.

    Raised where py-libp2p would otherwise hand a downgraded secure
    connection to the muxer upgrade and on to the application. protocol is
    the security protocol of the session. A transport that secures itself
    has its own name there, such as quic-v1.
    """

    def __init__(
        self, peer_id: str, protocol: str, outcome: Outcome[str]
    ) -> None:
        # The guards of all four languages use this text.
        super().__init__(
            f"picr pin store refused session with {peer_id} negotiated as "
            f"{protocol}: {refusal_text(outcome)}"
        )
        self.peer_id = peer_id
        self.protocol = protocol
        self.outcome = outcome


class OfferVerificationError(FindableError):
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
    Wrapping a GuardedUpgrader again for the same guard and the same
    authenticating-protocol set returns the existing wrapper, so one
    handshake is observed once. Re-wrapping for a different guard or a
    different authenticating set raises ValueError.

    negotiation_check (default False) switches on the EXPERIMENTAL
    negotiation check of spec/bp-c-libp2p.md. Two peers that run it
    refuse a connection when someone on the path changed their choice
    between TLS and Noise, also on first contact. The refusal is a
    NegotiationError. Peers that do not run the check are accepted as
    before and counted in GuardStats.negotiation_absent;
    require_negotiation_check switches the check on and refuses them.
    Wrapping again keeps the strictest setting.

    Every security protocol of the host must be /tls/1.0.0 without
    AutoTLS or in the authenticating set. An attacker could steer both
    peers to any other one and then forge the lists. ValueError reports
    a list that the check cannot use. The default list of new_host() is
    one, because it contains /plaintext/2.0.0.
    """

    # Set by install(): registered transports that looked like QUIC then.
    quic_transports: int = 0

    def __new__(
        cls,
        upgrader: Any,
        guard: Guard,
        *,
        authenticating: Optional[frozenset[str]] = None,
        negotiation_check: bool = False,
        require_negotiation_check: bool = False,
    ) -> "GuardedUpgrader":
        if isinstance(upgrader, GuardedUpgrader):
            if upgrader.guard is not guard:
                raise ValueError(
                    "upgrader is already wrapped for a different Guard"
                )
            requested = (
                AUTHENTICATING_PROTOCOLS
                if authenticating is None
                else frozenset(authenticating)
            )
            if requested != upgrader._authenticating:
                raise ValueError(
                    "upgrader is already wrapped with different authenticating "
                    "protocols"
                )
            return upgrader
        return super().__new__(cls)

    def __init__(
        self,
        upgrader: Any,
        guard: Guard,
        *,
        authenticating: Optional[frozenset[str]] = None,
        negotiation_check: bool = False,
        require_negotiation_check: bool = False,
    ) -> None:
        if not self.__dict__.get("_picr_initialized", False):
            self._upgrader = upgrader
            self.guard = guard
            self._authenticating = (
                AUTHENTICATING_PROTOCOLS
                if authenticating is None
                else frozenset(authenticating)
            )
            self._negotiation_check = False
            self._require_negotiation_check = False
            self._picr_initialized = True
        self._tighten_negotiation_check(
            negotiation_check, require_negotiation_check
        )

    def __getattr__(self, name: str) -> Any:
        # Swarm and callers may reach for other TransportUpgrader
        # attributes (security_multistream, muxer_multistream); forward
        # everything this wrapper does not define.
        return getattr(self._upgrader, name)

    async def upgrade_security(
        self, raw_conn: Any, is_initiator: bool, peer_id: Any = None
    ) -> Any:
        """upgrade_security plus the negotiation check, if it is on, and
        one pin-store observation, before the muxer upgrade."""
        own = self._checked_protocols() if self._negotiation_check else None
        if is_initiator:
            secure_conn = await self._upgrader.upgrade_security(
                raw_conn, True, peer_id
            )
        else:
            secure_conn = await self._upgrader.upgrade_security(raw_conn, False)
        try:
            if own is not None:
                await self._negotiate(
                    secure_conn, "dialer" if is_initiator else "listener", own
                )
            self._observe(secure_conn)
        except BaseException:
            await close_best_effort(secure_conn)
            raise
        mark_reported(secure_conn, self.guard)
        return secure_conn

    async def upgrade_connection(self, conn: Any, peer_id: Any) -> Any:
        """The muxer upgrade of the wrapped upgrader. The session was judged
        in upgrade_security."""
        muxed_conn = await self._upgrader.upgrade_connection(conn, peer_id)
        if is_reported(conn, self.guard):
            # The add_conn hook judges every connection without this mark.
            mark_reported(muxed_conn, self.guard)
        return muxed_conn

    def _tighten_negotiation_check(self, check: bool, required: bool) -> None:
        """Apply the settings of one more call. The strictest one stays."""
        require_bool("negotiation_check", check)
        require_bool("require_negotiation_check", required)
        if check or required:
            self._checked_protocols()
            self._negotiation_check = True
        if required:
            self._require_negotiation_check = True

    def _checked_protocols(self) -> Tuple[str, ...]:
        """The security protocols of this host, in the order that
        multistream-select uses. Raises ValueError when the negotiation
        check cannot use them (spec sections 2 and 6)."""
        transports = self._upgrader.security_multistream.transports
        own = tuple(transports)
        try:
            # The message of a listener is the longer one.
            encode_message("listener", own)
            for protocol, transport in transports.items():
                unproven = self._why_unproven(protocol, transport)
                if unproven is not None:
                    raise ValueError(unproven)
                muxers = getattr(transport, "get_preferred_muxers", None)
                if muxers is not None and muxers():
                    raise ValueError(
                        f"{protocol} offers muxers inside the handshake"
                    )
        except ValueError as error:
            raise ValueError(f"picr negotiation check: {error}") from error
        return own

    def _why_unproven(self, protocol: str, transport: Any) -> Optional[str]:
        """Why a session of this security protocol may not prove who the peer
        is. None when it always does."""
        if protocol != "/tls/1.0.0" and protocol not in self._authenticating:
            return f"{protocol} is not known to authenticate the peer"
        # The certificate proves the peer ID, but AutoTLS also accepts
        # sessions without it (_tls_peer_authenticated).
        if getattr(transport, "enable_autotls", False):
            return (
                f"{protocol} with AutoTLS does not always authenticate the peer"
            )
        return None

    def _warn_about_unproven_peers(self) -> None:
        """Write one line for each security protocol of the host that lets an
        attacker connect as a peer that has no pin."""
        multistream = getattr(self._upgrader, "security_multistream", None)
        transports = getattr(multistream, "transports", {})
        for protocol, transport in transports.items():
            unproven = self._why_unproven(protocol, transport)
            if unproven is not None:
                logger.warning(
                    "picr: %s, so a peer without a pin could be anybody. "
                    "Give new_host() a security list (sec_opt) in which every "
                    "protocol authenticates the peer.",
                    unproven,
                )

    async def _negotiate(
        self, secure_conn: Any, role: NegotiationRole, own: Tuple[str, ...]
    ) -> None:
        """Run the negotiation check on a session that was just secured."""
        # Imported here, because this module must load without py-libp2p.
        import trio

        session = NegotiationSession(
            peer_id=str(secure_conn.get_remote_peer()),
            role=role,
            own=own,
            ran=secure_conn.negotiated_security_protocol,
        )
        try:
            with trio.fail_after(
                self._upgrader.muxer_multistream.negotiate_timeout
            ):
                verified = await run_negotiation(secure_conn, session)
            if not verified and self._require_negotiation_check:
                raise NegotiationError(NegotiationErrorKind.Absent, session)
        except NegotiationError as error:
            self.guard._refused_negotiation(error)
            raise
        except Exception as error:
            # Not a refusal: the connection was lost or the peer stalled.
            raise ConnectionError(
                f"picr negotiation check with {session.peer_id}: "
                f"{str(error) or type(error).__name__}"
            ) from error
        self.guard._count_negotiation("verified" if verified else "absent")

    def _observe(self, secure_conn: Any) -> Outcome[str]:
        protocol_id = getattr(secure_conn, "negotiated_security_protocol", None)
        remote_peer = secure_conn.get_remote_peer()
        if remote_peer is None:
            raise ValueError(
                "security transport returned no remote peer identity"
            )
        peer_str = str(remote_peer)

        authenticated = self._identity_authenticated(
            secure_conn, protocol_id, remote_peer
        )

        binding = getattr(secure_conn, "picr_binding", None)
        if binding is not None and type(binding) is not picr.VerifiedBinding:
            logger.warning(
                "ignoring picr_binding %r from %s: it is not the result of "
                "picr.verify_binding_as()",
                binding,
                peer_str,
            )
            binding = None
        if getattr(secure_conn, "picr_binding_verified", False):
            logger.warning(
                "ignoring picr_binding_verified from %s: a claim is no proof; "
                "set picr_binding to the result of picr.verify_binding_as()",
                peer_str,
            )

        tls_group = getattr(secure_conn, "picr_tls_group", None)
        group_reported = tls_group is not None
        if not group_reported and protocol_id == "/tls/1.0.0":
            group_reported, tls_group = negotiated_tls_group(secure_conn)
        if tls_group is not None and not (
            isinstance(tls_group, int)
            and not isinstance(tls_group, bool)
            and 0 <= tls_group <= 0xFFFF
        ):
            logger.warning(
                "malformed picr_tls_group %r from %s is a reported unknown suite",
                tls_group,
                peer_str,
            )
            tls_group = None

        offers = getattr(secure_conn, "picr_offers", None)
        if offers is not None:
            binding = self._verify_offers(
                peer_str, protocol_id, offers, tls_group
            )
        if binding is not None and not self.guard.has_binding_profile(
            protocol_id
        ):
            # No binding profile is defined for this transport, so no
            # spec verify can have produced the proof (spec section 6).
            logger.warning(
                "ignoring picr_binding on %s: no binding profile is defined "
                "for %r",
                peer_str,
                protocol_id,
            )
            binding = None

        outcome = self.guard.after_handshake(
            peer_str,
            protocol_id,
            authenticated=authenticated,
            binding=binding,
            tls_group=tls_group,
            group_reported=group_reported,
        )
        for event in outcome.events:
            logger.info("picr audit %s", event)
        if outcome.verdict is Verdict.Refuse:
            raise RefusedError(peer_str, protocol_name(protocol_id), outcome)
        return outcome

    def _identity_authenticated(
        self, secure_conn: Any, protocol_id: Optional[str], remote_peer: Any
    ) -> bool:
        """Derive the identity assertion from the transport's own
        verification result (spec section 7.6).

        An explicit boolean picr_identity_authenticated wins; any other
        value there is ignored and the default inference runs. Protocol
        ids in self._authenticating count as identity-proving. For
        /tls/1.0.0 the protocol id alone is not proof (see
        _tls_peer_authenticated), so TLS sessions go through the deeper
        check unless the operator put /tls/1.0.0 into a custom
        authenticating set on purpose.
        """
        override = getattr(secure_conn, "picr_identity_authenticated", None)
        if isinstance(override, bool):
            return override
        if (
            protocol_id == "/tls/1.0.0"
            and protocol_id not in self._authenticating
        ):
            return self._tls_peer_authenticated(secure_conn, remote_peer)
        return protocol_id in self._authenticating

    def _tls_peer_authenticated(
        self, secure_conn: Any, remote_peer: Any
    ) -> bool:
        """Whether a /tls/1.0.0 session authenticated get_remote_peer().

        py-libp2p proves the peer ID only through a peer certificate
        carrying the libp2p extension (OID 1.3.6.1.4.1.53594.1.1), whose
        signature it verifies inside the handshake
        (security/tls/transport.py secure_inbound and secure_outbound).
        With enable_autotls the same protocol id also covers sessions
        whose identity came from the primitive key exchange, which
        swaps raw public keys on the unauthenticated raw connection
        before TLS starts, or from a placeholder identity minted for
        broker registration (security/tls/io.py and transport.py). A
        peer certificate without the extension reaches the same
        primitive path on outbound.

        Presence of the extension alone is also not proof: the
        certificate could carry a SignedKey whose embedded host key
        derives a different peer ID than the one get_remote_peer()
        reports (an AutoTLS session keyed by a pre-TLS primitive, or a
        buggy transport), and the pin would be recorded under the wrong
        peer. So the session counts as authenticated only when a peer
        certificate is reachable through get_peer_certificate() on the
        secure conn itself or on its .conn (matching SecureSession
        wrapping TLSReadWriter), its libp2p extension parses as a
        SignedKey, the embedded host key's signature verifies over
        b"libp2p-tls-handshake:" plus the certificate's
        SubjectPublicKeyInfo DER, and the peer ID derived from that key
        equals get_remote_peer(). This re-runs the same checks
        py-libp2p's verify_certificate_chain applies to the extension
        (security/tls/certificate.py); the helpers are imported lazily,
        and anything the adapter cannot check, including a missing
        libp2p install, a malformed certificate, or a conn shape it
        does not recognize, is reported unauthenticated.
        Unauthenticated sessions write no per-peer state (spec section
        7.2 rule 1), so failing closed is safe.
        """
        get_cert = getattr(secure_conn, "get_peer_certificate", None)
        if not callable(get_cert):
            get_cert = getattr(
                getattr(secure_conn, "conn", None), "get_peer_certificate", None
            )
        if not callable(get_cert):
            return False
        try:
            cert = get_cert()
        except Exception:
            return False
        if cert is None:
            return False
        try:
            ext_value = None
            for ext in cert.extensions:
                oid = getattr(ext, "oid", None)
                if (
                    getattr(oid, "dotted_string", None)
                    == LIBP2P_TLS_EXTENSION_OID
                ):
                    ext_value = getattr(
                        getattr(ext, "value", None), "value", None
                    )
                    break
            if not isinstance(ext_value, bytes):
                return False
            # Lazy imports: the module must stay importable without
            # py-libp2p, and a missing library fails closed.
            from cryptography.hazmat.primitives import serialization
            from libp2p.crypto.serialization import deserialize_public_key
            from libp2p.peer.id import ID
            from libp2p.security.tls.certificate import (
                LIBP2P_CERT_PREFIX,
                decode_signed_key,
            )

            signed = decode_signed_key(ext_value)
            host_pub = deserialize_public_key(signed.public_key_bytes)
            spki_der = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if not host_pub.verify(
                LIBP2P_CERT_PREFIX + spki_der, signed.signature
            ):
                return False
            derived_peer = ID.from_pubkey(host_pub)
            # get_remote_peer() returns a libp2p ID in real sessions;
            # comparing string forms also matches any other peer-id
            # shaped object with the same rendering.
            return str(derived_peer) == str(remote_peer)
        except Exception:
            return False

    def _verify_offers(
        self,
        peer_str: str,
        protocol_id: Optional[str],
        offers: Tuple[Any, Offer, Offer],
        tls_group: Optional[int],
    ) -> Optional[picr.VerifiedBinding]:
        # picr_offers must be exactly (role, local_offer, remote_offer)
        # with role a picr.Role or the strings "initiator"/"responder"
        # and both offers picr.Offer instances. Anything else is
        # malformed carriage metadata: it raises
        # OfferVerificationError and aborts the connection, because
        # spec section 5 R4 says a present-but-malformed binding aborts
        # in every policy mode. In particular a role that is not a real
        # Role is never coerced into the responder branch: without a
        # valid role the adapter cannot know which offer is the
        # initiator's, so no correct verification is possible.
        if not (isinstance(offers, tuple) and len(offers) == 3):
            raise OfferVerificationError(
                peer_str,
                picr.NegoError(
                    f"malformed picr_offers {offers!r}: expected "
                    "(role, local_offer, remote_offer)"
                ),
            )
        role, local_offer, remote_offer = offers
        if isinstance(role, str):
            if role == "initiator":
                role = Role.Initiator
            elif role == "responder":
                role = Role.Responder
        if not isinstance(role, Role):
            raise OfferVerificationError(
                peer_str, picr.NegoError(f"bad role {role!r} in picr_offers")
            )
        if not isinstance(local_offer, Offer) or not isinstance(
            remote_offer, Offer
        ):
            raise OfferVerificationError(
                peer_str,
                picr.NegoError("picr_offers entries are not picr.Offer"),
            )
        for label, offer in (("local", local_offer), ("remote", remote_offer)):
            try:
                offer.validate()
            except (picr.OfferError, TypeError, ValueError) as error:
                raise OfferVerificationError(
                    peer_str,
                    picr.NegoError(f"malformed {label} offer in picr_offers: {error}"),
                ) from error
        if not self.guard.has_binding_profile(protocol_id):
            # Well formed, but no binding profile defines verify() for
            # this transport (today: /tls/1.0.0, where group selection
            # is not initiator-ordered). Not a malformed-offer abort:
            # the session is recorded unbound instead.
            logger.warning(
                "picr_offers on %s cannot be verified: no binding "
                "profile is defined for %r; session recorded unbound",
                peer_str,
                protocol_id,
            )
            return None
        try:
            return self.guard.check_offers(
                role, local_offer, remote_offer, protocol_id or "", tls_group
            )
        except picr.NegoError as error:
            raise OfferVerificationError(peer_str, error) from error


def install(
    network: Any,
    guard: Guard,
    *,
    require_group_capture: bool = False,
    negotiation_check: bool = False,
    require_negotiation_check: bool = False,
) -> GuardedUpgrader:
    """Wrap the upgrader on a libp2p Swarm (host.get_network()).

    Returns the GuardedUpgrader now in place so callers can reach the
    guard through it. The libp2p import is lazy: this is the one place
    the adapter touches a libp2p symbol, and only to refuse an object
    that is not a Swarm.

    require_group_capture (default False) is opt-in fail-closed handling.
    When True, a QUIC connection whose handshake ran without the aioquic
    group capture is closed with RefusedError, whatever the pin state,
    and a connection that ran with the capture but recorded no group is a
    reported unknown suite (level 0), refused under a live pin by the
    default policy. The default accepts both as unobservable, as spec
    rule 8 allows; the capture-installed-but-no-group case is logged as a
    warning.

    negotiation_check and require_negotiation_check (default False) switch
    on the EXPERIMENTAL negotiation check, see GuardedUpgrader. A security
    list that it cannot use raises ValueError before the network is
    changed. QUIC connections do not make this choice, so the check does
    not run there.

    A repeat install() on the same network with the same guard keeps the
    strictest setting: each option is the OR of all calls. A repeat
    install() with a different guard raises ValueError before the network
    is changed, since the QUIC hook can only enforce one guard.
    """
    require_bool("require_group_capture", require_group_capture)
    from libp2p.network.swarm import Swarm

    if not isinstance(network, Swarm):
        raise TypeError(f"expected a Swarm, got {type(network)!r}")
    # Checked before the upgrader is swapped, so a refused repeat install
    # leaves the network exactly as the first install() left it.
    check_quic_repeat_install(network, guard)
    existing_upgrader = getattr(network, "upgrader", None)
    if isinstance(existing_upgrader, GuardedUpgrader):
        if existing_upgrader.guard is not guard:
            raise ValueError(
                "network already has a PICR upgrader bound to a different "
                "Guard; a repeat install() must pass the same guard"
            )
        wrapped = existing_upgrader
        wrapped._tighten_negotiation_check(
            negotiation_check, require_negotiation_check
        )
    else:
        wrapped = GuardedUpgrader(
            network.upgrader,
            guard,
            negotiation_check=negotiation_check,
            require_negotiation_check=require_negotiation_check,
        )
        # It forwards everything that a TransportUpgrader has.
        setattr(network, "upgrader", wrapped)
        wrapped._warn_about_unproven_peers()
    wrapped.quic_transports = install_quic_add_conn_hook(
        network,
        guard,
        RefusedError,
        require_group_capture=require_group_capture,
    )
    return wrapped
