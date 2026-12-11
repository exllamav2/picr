"""Adapter tests using fake connections: picr_libp2p.adapter never
imports libp2p, so these run without py-libp2p installed."""

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))

import picr
from picr_libp2p import (
    DowngradeGuard,
    DowngradeRefused,
    GuardedUpgrader,
    OfferVerificationFailed,
)
from picr_libp2p.adapter import LIBP2P_TLS_EXTENSION_OID

HYBRID = "/noise-mlkem768-hfs/0.2.0"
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


class FakeExtension:
    def __init__(self, dotted):
        self.oid = FakeOid(dotted)


class FakeCertificate:
    """Just enough x509.Certificate shape for the adapter's TLS check."""

    def __init__(self, oids):
        self.extensions = [FakeExtension(o) for o in oids]


class FakeTlsIo:
    """Duck-typed stand-in for py-libp2p's TLSReadWriter, reachable as
    secure_conn.conn like on a real SecureSession."""

    def __init__(self, cert=None):
        self._cert = cert

    def get_peer_certificate(self):
        return self._cert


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

    def test_accept_returns_conn(self) -> None:
        conn = FakeSecureConn(NOISE, "peer-ok")
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        out = run(wrapped.upgrade_security(object(), True, "peer-ok"))
        self.assertIs(out, conn)
        self.assertFalse(conn.closed)

    def test_refuse_closes_and_raises(self) -> None:
        conn = FakeSecureConn(NOISE, "peer-ref")
        guard = DowngradeGuard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Refuse),
            clock=lambda: T0,
        )
        guard.store.restore(
            "peer-ref",
            picr.Pin(level=3, binding=True, last_refreshed=T0 - 10),
            T0 - 10,
        )
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(DowngradeRefused) as ctx:
            run(wrapped.upgrade_security(object(), True, "peer-ref"))
        self.assertTrue(conn.closed)
        self.assertEqual(ctx.exception.peer_id, "peer-ref")

    def test_unauthenticated_protocol_writes_nothing(self) -> None:
        """/plaintext/2.0.0 does not prove the peer identity, so the
        session touches no per-peer state."""
        conn = FakeSecureConn("/plaintext/2.0.0", "peer-plain")
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin("peer-plain", now=T0))

    def test_picr_offers_verified(self) -> None:
        """A conn carrying picr_offers has them verified by the guard;
        a passing verify produces a bound session."""
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            NOISE,
            "peer-offers",
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), True, "peer-offers"))
        self.assertFalse(conn.closed)
        pin = guard.pin("peer-offers", now=T0)
        self.assertIsNotNone(pin)
        self.assertTrue(pin.binding)
        self.assertEqual(pin.level, 0)

    def test_picr_offers_mismatch_aborts(self) -> None:
        """The transport ran /noise but the offers imply the hybrid
        suite: OfferVerificationFailed, conn closed."""
        initiator = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            NOISE,
            "peer-mismatch",
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        with self.assertRaises(OfferVerificationFailed):
            run(wrapped.upgrade_security(object(), True, "peer-mismatch"))
        self.assertTrue(conn.closed)

    def test_binding_verified_attribute(self) -> None:
        """A transport that ran verify itself reports the boolean."""
        conn = FakeSecureConn(NOISE, "peer-bv", picr_binding_verified=True)
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin("peer-bv", now=T0)
        self.assertIsNotNone(pin)
        self.assertTrue(pin.binding)

    def test_tls_group_attribute(self) -> None:
        """A TLS session authenticated through a libp2p-extension peer
        certificate pins the negotiated group."""
        conn = FakeSecureConn(
            TLS,
            "peer-tls",
            conn=FakeTlsIo(FakeCertificate([LIBP2P_TLS_EXTENSION_OID])),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin("peer-tls", now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_tls_no_certificate_is_unauthenticated(self) -> None:
        """An AutoTLS-style session with no peer certificate: the peer
        ID came from the unauthenticated primitive key exchange or a
        placeholder, so nothing is pinned."""
        conn = FakeSecureConn(
            TLS,
            "peer-autotls",
            conn=FakeTlsIo(None),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin("peer-autotls", now=T0))

    def test_tls_cert_without_extension_is_unauthenticated(self) -> None:
        """An AutoTLS certificate without the libp2p extension means
        certificate peer verification was skipped."""
        conn = FakeSecureConn(
            TLS,
            "peer-autotls2",
            conn=FakeTlsIo(FakeCertificate(["2.5.29.17"])),
            picr_tls_group=X25519_MLKEM768,
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin("peer-autotls2", now=T0))

    def test_tls_unknown_shape_is_unauthenticated(self) -> None:
        """A TLS conn the adapter cannot inspect gets no authentication
        credit: unauthenticated sessions write no per-peer state."""
        conn = FakeSecureConn(
            TLS, "peer-tls-unknown", picr_tls_group=X25519_MLKEM768
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        self.assertIsNone(guard.pin("peer-tls-unknown", now=T0))

    def test_tls_explicit_authentication_override(self) -> None:
        """picr_identity_authenticated=True overrides the TLS check."""
        conn = FakeSecureConn(
            TLS,
            "peer-tls-ovr",
            picr_tls_group=X25519_MLKEM768,
            picr_identity_authenticated=True,
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin("peer-tls-ovr", now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_picr_offers_malformed_aborts(self) -> None:
        """Malformed picr_offers (wrong role values, wrong types,
        missing fields) is never coerced into a verified binding: it
        aborts with OfferVerificationFailed and nothing is observed."""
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
                peer = f"peer-malformed-{i}"
                conn = FakeSecureConn(NOISE, peer, picr_offers=offers)
                guard = DowngradeGuard(clock=lambda: T0)
                wrapped, _ = self.wrap(conn, guard)
                with self.assertRaises(OfferVerificationFailed):
                    run(wrapped.upgrade_security(object(), False))
                self.assertTrue(conn.closed)
                self.assertIsNone(guard.pin(peer, now=T0))

    def test_picr_offers_on_tls_recorded_unbound(self) -> None:
        """Spec section 6 defines no TLS binding profile: carried
        offers on /tls/1.0.0 cannot be verified, so the session is
        recorded unbound rather than aborting or running the
        initiator-order predicate."""
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        conn = FakeSecureConn(
            TLS,
            "peer-tls-offers",
            conn=FakeTlsIo(FakeCertificate([LIBP2P_TLS_EXTENSION_OID])),
            picr_tls_group=X25519_MLKEM768,
            picr_offers=(picr.Role.Initiator, initiator, responder),
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        self.assertFalse(conn.closed)
        pin = guard.pin("peer-tls-offers", now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)
        self.assertFalse(pin.binding)

    def test_tls_binding_verified_claim_masked(self) -> None:
        """A direct picr_binding_verified on TLS is masked too: with no
        binding profile nothing can have run verify()."""
        conn = FakeSecureConn(
            TLS,
            "peer-tls-bv",
            conn=FakeTlsIo(FakeCertificate([LIBP2P_TLS_EXTENSION_OID])),
            picr_tls_group=X25519_MLKEM768,
            picr_binding_verified=True,
        )
        guard = DowngradeGuard(clock=lambda: T0)
        wrapped, _ = self.wrap(conn, guard)
        run(wrapped.upgrade_security(object(), False))
        pin = guard.pin("peer-tls-bv", now=T0)
        self.assertIsNotNone(pin)
        self.assertFalse(pin.binding)

    def test_other_attrs_forwarded(self) -> None:
        conn = FakeSecureConn(NOISE, "peer-fwd")
        upgrader = FakeUpgrader(conn)
        upgrader.marker = "inner"
        wrapped = GuardedUpgrader(upgrader, DowngradeGuard())
        self.assertEqual(wrapped.marker, "inner")
        self.assertEqual(
            run(wrapped.upgrade_connection(conn, "peer-fwd")), "muxed"
        )


if __name__ == "__main__":
    unittest.main()
