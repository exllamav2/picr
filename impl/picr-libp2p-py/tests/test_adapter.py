"""Adapter tests using fake connections: picr_libp2p.adapter never
imports libp2p at module level, so these run without py-libp2p
installed. The TLS certificate cases that need a real verifiable
certificate are skipped when libp2p cannot be imported."""

import asyncio
import sys
import time
import typing
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import (
    Guard,
    RefusedError,
    GuardedUpgrader,
    OfferVerificationError,
)
from picr_libp2p.adapter import LIBP2P_TLS_EXTENSION_OID
from peer_ids import pid
from proofs import HYBRID_PROOF, NOISE_PROOF

try:
    import libp2p  # noqa: F401

    HAS_LIBP2P = True
except ImportError:
    HAS_LIBP2P = False

HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
TLS = "/tls/1.0.0"
X25519 = 0x001D
X25519_MLKEM768 = 0x11EC
T0 = 1_000_000


class FakeSecureConn:
    """Duck-typed stand-in for py-libp2p's ISecureConn."""

    def __init__(self, protocol, peer, **attrs):
        self.negotiated_security_protocol = protocol
        self._peer = peer
        self.closed = False
        for k, v in attrs.items():
            setattr(self, k, v)

    def get_remote_peer(self):
        return self._peer

    async def close(self):
        self.closed = True


class FakeOid:
    def __init__(self, dotted):
        self.dotted_string = dotted


class FakeUnrecognizedExtension:
    """Shape of x509.UnrecognizedExtension: .value is the DER bytes."""

    def __init__(self, value):
        self.value = value


class FakeExtension:
    def __init__(self, dotted, value=None):
        self.oid = FakeOid(dotted)
        if value is not None:
            self.value = FakeUnrecognizedExtension(value)


class FakeCertificate:
    """Just enough x509.Certificate shape for the adapter's TLS check."""

    def __init__(self, exts):
        self.extensions = [
            e if isinstance(e, FakeExtension) else FakeExtension(e)
            for e in exts
        ]


def make_tls_cert(host_key_pair, signing_private_key=None):
    """Build a real libp2p TLS peer certificate for a host key pair.

    Mirrors libp2p.security.tls.certificate.generate_certificate, but
    returns the x509.Certificate object directly and lets the caller
    sign the SignedKey with a different key to forge a bad extension
    signature. Only called when py-libp2p is importable.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from libp2p.security.tls.certificate import (
        LIBP2P_CERT_PREFIX,
        add_libp2p_extension,
        create_cert_template,
    )

    tls_private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = tls_private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signer = (
        host_key_pair.private_key
        if signing_private_key is None
        else signing_private_key
    )
    signature = signer.sign(LIBP2P_CERT_PREFIX + spki_der)
    builder = create_cert_template().public_key(tls_private_key.public_key())
    builder = add_libp2p_extension(
        builder, host_key_pair.public_key, signature
    )
    return builder.sign(
        private_key=tls_private_key, algorithm=hashes.SHA256()
    )


def make_tls_peer(signing_key_pair=None):
    """A real libp2p TLS certificate plus the peer ID string it proves."""
    from libp2p.crypto.ed25519 import create_new_key_pair
    from libp2p.peer.id import ID

    key_pair = create_new_key_pair()
    cert = make_tls_cert(
        key_pair,
        signing_private_key=(
            None if signing_key_pair is None
            else signing_key_pair.private_key
        ),
    )
    return str(ID.from_pubkey(key_pair.public_key)), cert


class FakeTlsIo:
    """Duck-typed stand-in for py-libp2p's TLSReadWriter, reachable as
    secure_conn.conn like on a real SecureSession."""

    def __init__(self, cert=None):
        self._cert = cert

    def get_peer_certificate(self):
        return self._cert


class RecordingGuard(Guard):
    """Guard that records every pin-store observation call."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.observations = []

    def after_handshake(self, *args, **kwargs):
        self.observations.append((args, dict(kwargs)))
        return super().after_handshake(*args, **kwargs)


class FakeUpgrader:
    """Duck-typed stand-in for TransportUpgrader."""

    def __init__(self, conn):
        self.conn = conn
        self.calls = []

    async def upgrade_security(self, raw_conn, is_initiator, peer_id=None):
        self.calls.append((is_initiator, peer_id))
        return self.conn

    async def upgrade_connection(self, conn, peer_id):
        return "muxed"


def run(coro):
    return asyncio.run(coro)


class AdapterTest(unittest.TestCase):
    def wrap(self, conn, guard):
        upgrader = FakeUpgrader(conn)
        return GuardedUpgrader(upgrader, guard), upgrader

    def test_nested_same_guard_returns_existing_wrapper(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-nested"))
        guard = Guard(clock=lambda: T0)
        inner = GuardedUpgrader(FakeUpgrader(conn), guard)

        outer = GuardedUpgrader(inner, guard)

        self.assertIs(outer, inner)
        run(outer.upgrade_security(object(), True, pid("peer-nested")))
        self.assertEqual(guard.stats().accepted, 1)

    def test_nested_different_guard_rejected(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-nested"))
        inner = GuardedUpgrader(FakeUpgrader(conn), Guard())

        with self.assertRaises(ValueError):
            GuardedUpgrader(inner, Guard())

    def test_nested_different_authenticating_set_rejected(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-nested"))
        guard = Guard()
        inner = GuardedUpgrader(FakeUpgrader(conn), guard)

        with self.assertRaises(ValueError):
            GuardedUpgrader(
                inner, guard, authenticating=frozenset({"/noise"})
            )

    def test_accept_returns_conn(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-ok"))
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        out = run(wrapped.upgrade_security(object(), True, pid("peer-ok")))
        self.assertIs(out, conn)
        self.assertFalse(conn.closed)

    def test_refuse_closes_and_raises(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-ref"))
        guard = Guard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Refuse),
            clock=lambda: T0,
        )
        guard.store.restore(
            pid("peer-ref"),
            picr.Pin(level=3, binding=True, last_refreshed=T0 - 10),
        )
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(RefusedError) as ctx:
            run(wrapped.upgrade_security(object(), True, pid("peer-ref")))
        self.assertTrue(conn.closed)
        self.assertEqual(ctx.exception.peer_id, pid("peer-ref"))
        self.assertEqual(ctx.exception.protocol, NOISE)

    def test_missing_remote_peer_rejected_and_closed(self) -> None:
        conn = FakeSecureConn(HYBRID, None)
        guard = Guard(clock=lambda: T0)
        wrapped = GuardedUpgrader(FakeUpgrader(conn), guard)

        with self.assertRaises(ValueError):
            run(wrapped.upgrade_security(object(), True, pid("peer")))

        self.assertTrue(conn.closed)
        self.assertEqual(guard.export_pins(), ())

    def test_close_failure_does_not_mask_refusal(self) -> None:
        class BrokenClose(FakeSecureConn):
            async def close(self):
                raise OSError("already disconnected")

        conn = BrokenClose(NOISE, pid("peer"))
        guard = Guard(
            policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
        )
        wrapped = GuardedUpgrader(FakeUpgrader(conn), guard)

        with self.assertLogs("picr_libp2p._cleanup", "WARNING") as logs:
            with self.assertRaises(RefusedError):
                run(wrapped.upgrade_security(object(), True, pid("peer")))
        self.assertEqual(len(logs.output), 1)
        self.assertIn("failed with OSError", logs.output[0])

    def test_close_cleanup_is_bounded(self) -> None:
        class HangingClose(FakeSecureConn):
            cancelled = False

            async def close(self):
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise

        conn = HangingClose(NOISE, pid("peer"))
        guard = Guard(
            policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
        )
        wrapped = GuardedUpgrader(FakeUpgrader(conn), guard)

        with patch("picr_libp2p._cleanup._CLOSE_TIMEOUT_SECONDS", 0.01):
            started = time.monotonic()
            with self.assertLogs("picr_libp2p._cleanup", "WARNING") as logs:
                with self.assertRaises(RefusedError):
                    run(wrapped.upgrade_security(object(), True, pid("peer")))
            elapsed = time.monotonic() - started
        # Far below the 60 s sleep, with room for a loaded machine.
        self.assertLess(elapsed, 10)
        self.assertTrue(conn.cancelled)
        self.assertIn("close timed out", logs.output[0])

    def test_cancelled_close_cleanup_still_finishes(self) -> None:
        async def scenario():
            conn = FakeSecureConn(NOISE, pid("peer"))
            guard = Guard(
                policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
            )
            entered = asyncio.Event()

            async def close():
                entered.set()
                await asyncio.sleep(0)
                conn.closed = True

            conn.close = close
            wrapped = GuardedUpgrader(FakeUpgrader(conn), guard)
            task = asyncio.create_task(
                wrapped.upgrade_security(object(), True, pid("peer"))
            )
            await entered.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await asyncio.sleep(0)
            self.assertTrue(conn.closed)

        run(scenario())

    def test_unauthenticated_protocol_writes_nothing(self) -> None:
        """/plaintext/2.0.0 does not prove the peer identity, so the
        session touches no per-peer state."""
        conn = FakeSecureConn("/plaintext/2.0.0", pid("peer-plain"))
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-plain"), now=T0))

    def test_an_unproven_session_cannot_pass_for_a_pinned_peer(self) -> None:
        """Whoever answers can claim any peer over plaintext, or over TLS
        without a certificate, also with a strong key exchange."""
        peer = pid("peer-pinned")
        pin = picr.Pin(3, False, T0, X25519_MLKEM768)
        for conn in (
            FakeSecureConn("/plaintext/2.0.0", peer),
            FakeSecureConn("/new-protocol/1.0.0", peer),
            FakeSecureConn(
                TLS,
                peer,
                conn=FakeTlsIo(None),
                picr_tls_group=X25519_MLKEM768,
            ),
        ):
            protocol = conn.negotiated_security_protocol
            for is_initiator in (True, False):
                with self.subTest(protocol, is_initiator=is_initiator):
                    conn.closed = False
                    guard = Guard(clock=lambda: T0)
                    guard.restore_pin(peer, pin)
                    wrapped, _ = self.wrap(conn, guard)
                    with self.assertRaises(RefusedError) as refused:
                        run(
                            wrapped.upgrade_security(
                                object(), is_initiator, peer
                            )
                        )
                    self.assertEqual(
                        str(refused.exception),
                        f"picr pin store refused session with {peer} "
                        f"negotiated as {protocol}: level 0 is below the "
                        "learned pin 3 (the connection does not prove who the "
                        "peer is) [SuiteWeakened]",
                    )
                    self.assertTrue(conn.closed)
                    self.assertEqual(guard.pin(peer), pin)

    def test_picr_offers_verified(self) -> None:
        """A conn carrying picr_offers has them verified by the guard;
        a passing verify produces a bound session."""
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            NOISE,
            pid("peer-offers"),
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), True, pid("peer-offers")))
        self.assertFalse(conn.closed)
        pin = guard.pin(pid("peer-offers"), now=T0)
        self.assertIsNotNone(pin)
        self.assertTrue(pin.binding)
        self.assertEqual(pin.level, 0)

    def test_picr_offers_mismatch_aborts(self) -> None:
        """The transport ran /noise but the offers imply the hybrid
        suite: OfferVerificationError, conn closed."""
        initiator = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            NOISE,
            pid("peer-mismatch"),
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(OfferVerificationError):
            run(wrapped.upgrade_security(object(), True, pid("peer-mismatch")))
        self.assertTrue(conn.closed)

    def test_picr_offers_mismatch_aborts_before_pin_store(self) -> None:
        """A well-formed offer pair whose implied suite differs from the
        transport is an active-strip failure. verify() is acted on before
        the pin-store question, so the victim's existing pin is not even
        read as part of this session."""
        peer = pid("peer-mismatch-strict")
        initiator = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            NOISE,
            peer,
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = RecordingGuard(
            policy=picr.PinPolicy(
                on_weakened=picr.Action.Refuse,
                on_binding_lost=picr.Action.Refuse,
            ),
            clock=lambda: T0,
        )
        victim_pin = picr.Pin(
            level=3,
            binding=True,
            last_refreshed=T0 - 1,
            last_suite=X25519_MLKEM768,
        )
        self.assertTrue(guard.restore_pin(peer, victim_pin))
        wrapped, _ = self.wrap(conn, guard)

        with self.assertRaises(OfferVerificationError):
            run(wrapped.upgrade_security(object(), True, peer))

        self.assertTrue(conn.closed)
        self.assertEqual(guard.observations, [])
        self.assertEqual(guard.pin(peer, now=T0), victim_pin)

    def test_binding_attribute(self) -> None:
        """A transport that ran verify itself hands over the proof."""
        conn = FakeSecureConn(NOISE, pid("peer-bv"), picr_binding=NOISE_PROOF)
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin(pid("peer-bv"), now=T0)
        self.assertIsNotNone(pin)
        self.assertTrue(pin.binding)

    def test_a_claim_without_a_proof_is_ignored(self) -> None:
        for name, value in (
            ("picr_binding_verified", True),
            ("picr_binding", True),
            ("picr_binding", SimpleNamespace(suite=X25519, picr_version=2)),
        ):
            with self.subTest(name=name, value=value):
                conn = FakeSecureConn(HYBRID, pid("peer-claim"), **{name: value})
                guard = Guard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertLogs("picr_libp2p.adapter", "WARNING") as logs:
                    run(wrapped.upgrade_security(object(), False))
                self.assertIn(f"ignoring {name} ", logs.output[0])
                pin = guard.pin(pid("peer-claim"), now=T0)
                self.assertEqual((pin.level, pin.binding), (3, False))

    def test_a_proof_for_another_suite_closes_the_connection(self) -> None:
        conn = FakeSecureConn(
            NOISE, pid("peer-other"), picr_binding=HYBRID_PROOF
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(ValueError):
            run(wrapped.upgrade_security(object(), False))
        self.assertTrue(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-other"), now=T0))

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_group_attribute(self) -> None:
        """A TLS session authenticated through a libp2p-extension peer
        certificate pins the negotiated group."""
        peer, cert = make_tls_peer()
        conn = FakeSecureConn(
            TLS,
            peer,
            conn=FakeTlsIo(cert),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_tls_no_certificate_is_unauthenticated(self) -> None:
        """An AutoTLS-style session with no peer certificate: the peer
        ID came from the unauthenticated primitive key exchange or a
        placeholder, so nothing is pinned."""
        conn = FakeSecureConn(
            TLS,
            pid("peer-autotls"),
            conn=FakeTlsIo(None),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-autotls"), now=T0))

    def test_tls_cert_without_extension_is_unauthenticated(self) -> None:
        """An AutoTLS certificate without the libp2p extension means
        certificate peer verification was skipped."""
        conn = FakeSecureConn(
            TLS,
            pid("peer-autotls2"),
            conn=FakeTlsIo(FakeCertificate(["2.5.29.17"])),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-autotls2"), now=T0))

    def test_tls_extension_unparseable_is_unauthenticated(self) -> None:
        """A certificate carrying the libp2p OID but a value that is
        not a parseable SignedKey fails closed: presence of the OID
        alone is not proof."""
        conn = FakeSecureConn(
            TLS,
            pid("peer-tls-badext"),
            conn=FakeTlsIo(
                FakeCertificate(
                    [FakeExtension(LIBP2P_TLS_EXTENSION_OID, b"not der")]
                )
            ),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-tls-badext"), now=T0))

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_peer_id_mismatch_is_unauthenticated(self) -> None:
        """A valid certificate for peer A on a session reporting peer
        B is not authenticated: the pin would be recorded under B."""
        peer_a, cert_a = make_tls_peer()
        peer_b, _ = make_tls_peer()
        self.assertNotEqual(peer_a, peer_b)
        conn = FakeSecureConn(
            TLS,
            peer_b,
            conn=FakeTlsIo(cert_a),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(peer_b, now=T0))
        self.assertIsNone(guard.pin(peer_a, now=T0))

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_identity_check_uses_the_captured_remote_peer(self) -> None:
        """A changing get_remote_peer() cannot authenticate the first
        identity by returning the certificate's identity on a later call."""
        certified_peer, cert = make_tls_peer()
        reported_peer, _ = make_tls_peer()
        self.assertNotEqual(certified_peer, reported_peer)

        class ChangingPeerConn(FakeSecureConn):
            def __init__(self):
                super().__init__(
                    TLS,
                    reported_peer,
                    conn=FakeTlsIo(cert),
                    picr_tls_group=X25519_MLKEM768,
                )
                self.calls = 0

            def get_remote_peer(self):
                self.calls += 1
                if self.calls == 1:
                    return reported_peer
                return certified_peer

        conn = ChangingPeerConn()
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(reported_peer, now=T0))
        self.assertIsNone(guard.pin(certified_peer, now=T0))

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_bad_signature_is_unauthenticated(self) -> None:
        """A certificate whose SignedKey signature does not verify
        against the embedded host key is not authenticated."""
        from libp2p.crypto.ed25519 import create_new_key_pair

        other_key_pair = create_new_key_pair()
        peer, cert = make_tls_peer(signing_key_pair=other_key_pair)
        conn = FakeSecureConn(
            TLS,
            peer,
            conn=FakeTlsIo(cert),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_tls_unknown_shape_is_unauthenticated(self) -> None:
        """A TLS conn the adapter cannot inspect gets no authentication
        credit: unauthenticated sessions write no per-peer state."""
        conn = FakeSecureConn(
            TLS, pid("peer-tls-unknown"), picr_tls_group=X25519_MLKEM768
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-tls-unknown"), now=T0))

    def test_tls_explicit_authentication_override(self) -> None:
        """picr_identity_authenticated=True overrides the TLS check."""
        conn = FakeSecureConn(
            TLS,
            pid("peer-tls-ovr"),
            picr_tls_group=X25519_MLKEM768,
            picr_identity_authenticated=True,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin(pid("peer-tls-ovr"), now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_tls_group_above_u16_is_reported_unknown_not_unobservable(self) -> None:
        peer = pid("peer-tls-group-65536")
        conn = FakeSecureConn(
            TLS,
            peer,
            picr_tls_group=0x10000,
            picr_identity_authenticated=True,
        )
        guard = Guard(clock=lambda: T0)
        pin = picr.Pin(level=3, binding=False, last_refreshed=T0)
        self.assertTrue(guard.restore_pin(peer, pin))
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(RefusedError) as refused:
            run(wrapped.upgrade_security(object(), True, peer))
        self.assertTrue(conn.closed)
        self.assertIn(
            picr.SuiteWeakened,
            {
                type(e.kind.finding)
                for e in refused.exception.outcome.events
                if isinstance(e.kind, picr.FindingEvent)
            },
        )
        self.assertNotIn(
            picr.TransportUnobserved,
            {type(e.kind) for e in refused.exception.outcome.events},
        )

    def test_malformed_empty_offer_on_tls_aborts(self) -> None:
        empty = picr.Offer(picr_version=2, min_pq_level=0, suites=[])
        valid = picr.Offer.new(0, [X25519])
        peer = pid("peer-tls-empty-offer")
        conn = FakeSecureConn(
            TLS,
            peer,
            picr_tls_group=X25519_MLKEM768,
            picr_identity_authenticated=True,
            picr_offers=(picr.Role.Initiator, empty, valid),
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(OfferVerificationError):
            run(wrapped.upgrade_security(object(), True, peer))
        self.assertTrue(conn.closed)
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_picr_offers_malformed_aborts(self) -> None:
        """Malformed picr_offers (wrong role values, wrong types,
        missing fields) is never coerced into a verified binding: it
        aborts with OfferVerificationError and nothing is observed."""
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        malformed = (
            (None, responder, responder),            # None role
            (0, initiator, responder),               # int role
            ("dialer", initiator, responder),        # unknown role string
            (picr.Role.Initiator, initiator, "x"),   # non-Offer entry
            (picr.Role.Initiator, initiator),        # missing field
            "not a tuple",                           # not a tuple at all
        )
        for i, offers in enumerate(malformed):
            with self.subTest(offers=offers):
                peer = pid(f"peer-malformed-{i}")
                conn = FakeSecureConn(NOISE, peer, picr_offers=offers)
                guard = Guard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertRaises(OfferVerificationError):
                    run(wrapped.upgrade_security(object(), False))
                self.assertTrue(conn.closed)
                self.assertIsNone(guard.pin(peer, now=T0))

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_picr_offers_on_tls_recorded_unbound(self) -> None:
        """Spec section 6 defines no TLS binding profile: carried
        offers on /tls/1.0.0 cannot be verified, so the session is
        recorded unbound rather than aborting or running the
        initiator-order predicate."""
        peer, cert = make_tls_peer()
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            TLS,
            peer,
            conn=FakeTlsIo(cert),
            picr_tls_group=X25519_MLKEM768,
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)
        self.assertFalse(pin.binding)

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_binding_proof_masked(self) -> None:
        """A direct picr_binding on TLS is masked too: with no binding
        profile nothing can have run verify()."""
        peer, cert = make_tls_peer()
        conn = FakeSecureConn(
            TLS,
            peer,
            conn=FakeTlsIo(cert),
            picr_tls_group=X25519_MLKEM768,
            picr_binding=HYBRID_PROOF,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertLogs("picr_libp2p.adapter", "WARNING") as logs:
            run(wrapped.upgrade_security(object(), False))
        self.assertIn("no binding profile", logs.output[0])
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertFalse(pin.binding)

    def test_authenticating_annotation_is_typed(self) -> None:
        hints = typing.get_type_hints(GuardedUpgrader.__init__)
        self.assertEqual(
            hints["authenticating"], typing.Optional[frozenset[str]]
        )

    def test_other_attrs_forwarded(self) -> None:
        conn = FakeSecureConn(NOISE, pid("peer-fwd"))
        upgrader = FakeUpgrader(conn)
        upgrader.marker = "inner"
        wrapped = GuardedUpgrader(upgrader, Guard())
        self.assertEqual(wrapped.marker, "inner")
        self.assertEqual(
            run(wrapped.upgrade_connection(conn, pid("peer-fwd"))), "muxed"
        )

    def test_a_failed_offer_check_names_the_peer_and_the_reason(self) -> None:
        peer = pid("peer-offer-error")
        conn = FakeSecureConn(NOISE, peer, picr_offers="not a tuple")
        wrapped, _ = self.wrap(conn, Guard(clock=lambda: T0))
        with self.assertRaises(OfferVerificationError) as ctx:
            run(wrapped.upgrade_security(object(), False))
        self.assertEqual(ctx.exception.peer_id, peer)
        self.assertIsInstance(ctx.exception.error, picr.NegoError)
        self.assertEqual(
            str(ctx.exception),
            f"offer verification failed for {peer}: {ctx.exception.error}",
        )

    def test_an_upgrader_made_without_install_counts_no_quic_transport(
        self,
    ) -> None:
        wrapped, _ = self.wrap(FakeSecureConn(NOISE, pid("peer")), Guard())
        self.assertEqual(wrapped.quic_transports, 0)

    def test_missing_remote_peer_rejected_without_an_identity_proof(
        self,
    ) -> None:
        """Also a session that proves nothing must name its peer."""
        conn = FakeSecureConn(
            TLS, None, conn=FakeTlsIo(None), picr_tls_group=X25519_MLKEM768
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(ValueError):
            run(wrapped.upgrade_security(object(), True, pid("peer")))
        self.assertTrue(conn.closed)
        self.assertEqual(guard.stats().accepted, 0)

    def test_a_tls_group_is_any_16_bit_value(self) -> None:
        for group in (0, 0xFFFF):
            with self.subTest(group=group):
                peer = pid(f"peer-group-{group}")
                conn = FakeSecureConn(
                    TLS,
                    peer,
                    picr_tls_group=group,
                    picr_identity_authenticated=True,
                )
                guard = RecordingGuard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertNoLogs("picr_libp2p.adapter", "WARNING"):
                    run(wrapped.upgrade_security(object(), True, peer))
                self.assertEqual(guard.observations[0][1]["tls_group"], group)
        for group in (-1, 0x10000, True):
            with self.subTest(group=group):
                peer = pid(f"peer-group-{group}")
                conn = FakeSecureConn(
                    TLS,
                    peer,
                    picr_tls_group=group,
                    picr_identity_authenticated=True,
                )
                guard = RecordingGuard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertLogs("picr_libp2p.adapter", "WARNING") as logs:
                    run(wrapped.upgrade_security(object(), True, peer))
                self.assertIn("malformed picr_tls_group", logs.output[0])
                observed = guard.observations[0][1]
                self.assertIsNone(observed["tls_group"])
                self.assertTrue(observed["group_reported"])

    def test_tls_in_the_authenticating_set_needs_no_certificate(self) -> None:
        """An operator who names /tls/1.0.0 trusts it without the check."""
        peer = pid("peer-tls-trusted")
        conn = FakeSecureConn(TLS, peer, picr_tls_group=X25519_MLKEM768)
        guard = Guard(clock=lambda: T0)
        wrapped = GuardedUpgrader(
            FakeUpgrader(conn),
            guard,
            authenticating=frozenset({NOISE, HYBRID, TLS}),
        )
        run(wrapped.upgrade_security(object(), True, peer))
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    @unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
    def test_tls_certificate_on_the_session_itself_is_checked(self) -> None:
        peer, cert = make_tls_peer()
        conn = FakeSecureConn(
            TLS,
            peer,
            get_peer_certificate=lambda: cert,
            picr_tls_group=X25519_MLKEM768,
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_a_failing_certificate_getter_is_no_proof(self) -> None:
        class BrokenTlsIo:
            def get_peer_certificate(self):
                raise RuntimeError("the handshake state is gone")

        peer = pid("peer-tls-broken-getter")
        conn = FakeSecureConn(
            TLS, peer, conn=BrokenTlsIo(), picr_tls_group=X25519_MLKEM768
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_picr_offers_take_the_role_as_a_string_too(self) -> None:
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        for role, local, remote in (
            ("initiator", initiator, responder),
            ("responder", responder, initiator),
        ):
            with self.subTest(role=role):
                peer = pid(f"peer-role-{role}")
                conn = FakeSecureConn(
                    NOISE, peer, picr_offers=(role, local, remote)
                )
                guard = Guard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                run(wrapped.upgrade_security(object(), role == "initiator", peer))
                pin = guard.pin(peer, now=T0)
                self.assertIsNotNone(pin)
                self.assertTrue(pin.binding)

    def test_a_bad_role_aborts_on_tls_too(self) -> None:
        """TLS has no binding profile, but malformed offers still abort,
        and no other text than the two names counts as a role."""
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        for role in (None, 0, "dialer"):
            with self.subTest(role=role):
                peer = pid(f"peer-tls-role-{role}")
                conn = FakeSecureConn(
                    TLS,
                    peer,
                    picr_tls_group=X25519_MLKEM768,
                    picr_identity_authenticated=True,
                    picr_offers=(role, responder, initiator),
                )
                guard = Guard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertRaises(OfferVerificationError):
                    run(wrapped.upgrade_security(object(), False))
                self.assertTrue(conn.closed)
                self.assertIsNone(guard.pin(peer, now=T0))

    def test_offers_without_a_binding_profile_are_logged(self) -> None:
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        peer = pid("peer-tls-offers-logged")
        conn = FakeSecureConn(
            TLS,
            peer,
            picr_tls_group=X25519_MLKEM768,
            picr_identity_authenticated=True,
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = Guard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertLogs("picr_libp2p.adapter", "WARNING") as logs:
            run(wrapped.upgrade_security(object(), True, peer))
        self.assertTrue(
            any("cannot be verified" in line and peer in line for line in logs.output)
        )
        self.assertFalse(guard.pin(peer, now=T0).binding)


if __name__ == "__main__":
    unittest.main()
