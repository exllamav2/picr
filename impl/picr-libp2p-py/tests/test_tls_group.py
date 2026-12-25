"""The TLS group that Python's ssl module reports for /tls/1.0.0."""

import json
import logging
import ssl
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
from picr_libp2p import Guard, RefusedError, GuardedUpgrader
from picr_libp2p.tls_group import TLS_GROUP_NAME_TO_SUITE, negotiated_tls_group
from peer_ids import pid

try:
    import libp2p  # noqa: F401

    HAS_LIBP2P = True
except ImportError:
    HAS_LIBP2P = False

VECTOR_PATH = ROOT.parent.parent / "tests" / "vectors" / "guard_mapping.json"
X25519 = 0x001D
X25519_MLKEM768 = 0x11EC
T0 = 1_000_000


def session(ssl_object):
    """The nesting of a py-libp2p SecureSession over TLS."""
    stream = SimpleNamespace(_ssl_socket=ssl_object)
    return SimpleNamespace(conn=SimpleNamespace(stream_writer=stream))


def reports(value):
    """An SSLObject whose group() returns or raises value."""

    def group():
        if isinstance(value, Exception):
            raise value
        return value

    return session(SimpleNamespace(group=group))


class NegotiatedTlsGroupTest(unittest.TestCase):
    def test_names_match_the_shared_vector(self) -> None:
        with VECTOR_PATH.open(encoding="utf-8") as handle:
            rows = json.load(handle)["tlsGroups"]
        expected = {
            alias: int(row["suite"], 16)
            for row in rows
            for alias in row["aliases"]
        }
        self.assertEqual(dict(TLS_GROUP_NAME_TO_SUITE), expected)

    def test_a_reported_name_is_the_suite(self) -> None:
        self.assertEqual(
            negotiated_tls_group(reports("X25519MLKEM768")),
            (True, X25519_MLKEM768),
        )
        self.assertEqual(
            negotiated_tls_group(reports("x25519")), (True, X25519)
        )

    def test_a_report_without_a_known_group_is_an_unknown_suite(self) -> None:
        # None: a handshake with a pre-shared key and no key exchange.
        for name in ("frodo976aes", None, 29):
            with self.subTest(name=name):
                self.assertEqual(
                    negotiated_tls_group(reports(name)), (True, None)
                )

    def test_a_runtime_that_cannot_report_is_unobservable(self) -> None:
        for conn in (
            # Python before 3.15.
            session(SimpleNamespace()),
            # Python built with OpenSSL before 3.2.
            reports(NotImplementedError("requires OpenSSL 3.2 or later")),
            # py-libp2p drops the object when the connection is closed.
            session(None),
            SimpleNamespace(conn=SimpleNamespace(stream_writer=None)),
            # Not a TLS session of py-libp2p.
            SimpleNamespace(),
        ):
            with self.subTest(conn=conn):
                self.assertEqual(negotiated_tls_group(conn), (False, None))


class AdapterTlsGroupTest(unittest.TestCase):
    """How GuardedUpgrader uses the report."""

    def setUp(self) -> None:
        self.guard = Guard(clock=lambda: T0)

    def observe(self, conn, protocol="/tls/1.0.0", **attributes):
        conn.negotiated_security_protocol = protocol
        conn.get_remote_peer = lambda: pid("peer-tls")
        conn.picr_identity_authenticated = True
        for name, value in attributes.items():
            setattr(conn, name, value)
        return GuardedUpgrader(None, self.guard)._observe(conn)

    def test_measured_sessions_teach_and_enforce_the_floor(self) -> None:
        self.observe(reports("X25519MLKEM768"))
        self.assertEqual(self.guard.pin(pid("peer-tls"), now=T0).level, 3)
        for name in ("x25519", "frodo976aes", None):
            with self.subTest(name=name), self.assertRaises(RefusedError):
                self.observe(reports(name))
        self.assertEqual(self.guard.stats().suite_weakened, 3)
        self.assertEqual(self.guard.stats().transport_unobserved, 0)

    def test_a_silent_runtime_leaves_the_floor_alone(self) -> None:
        self.observe(reports("X25519MLKEM768"))
        self.observe(session(SimpleNamespace()))
        self.assertEqual(self.guard.stats().transport_unobserved, 1)
        self.assertEqual(self.guard.pin(pid("peer-tls"), now=T0).level, 3)

    def test_an_explicit_group_wins(self) -> None:
        self.observe(reports("x25519"), picr_tls_group=X25519_MLKEM768)
        self.assertEqual(self.guard.pin(pid("peer-tls"), now=T0).level, 3)

    def test_other_protocols_do_not_ask_the_tls_library(self) -> None:
        self.observe(reports("X25519MLKEM768"), protocol="/noise")
        self.assertIsNone(self.guard.pin(pid("peer-tls"), now=T0))


@unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
class TlsGroupIntegrationTest(unittest.TestCase):
    """Real py-libp2p hosts over TCP. The result depends on the Python version."""

    def test_two_hosts(self) -> None:
        import trio

        openssl = ssl.OPENSSL_VERSION_INFO
        reported = hasattr(ssl.SSLObject, "group") and openssl >= (3, 2)
        hybrid = openssl >= (3, 5)
        unseen = "picr: cannot see the key exchange protocol=/tls/1.0.0 "
        with self.assertLogs("picr_libp2p.refusal", "DEBUG") as logs:
            logging.getLogger("picr_libp2p.refusal").debug("start")
            guards = trio.run(self.connect_twice)
        lines = [record.getMessage() for record in logs.records]
        # One from each guard, also after two connections.
        self.assertEqual(
            sum(line.startswith(unseen) for line in lines),
            0 if reported else 2,
            lines,
        )
        for guard in guards:
            stats = guard.stats()
            if not reported:
                self.assertEqual(stats.transport_unobserved, 2)
                self.assertEqual(guard.export_pins(), ())
            elif not hybrid:
                self.assertEqual(stats.accepted, 2)
                self.assertEqual(stats.transport_unobserved, 0)
            else:
                [(_, pin)] = guard.export_pins()
                self.assertEqual((pin.level, pin.last_suite), (3, X25519_MLKEM768))
                self.assertEqual((stats.accepted, stats.refused), (1, 1))
                self.assertEqual(stats.suite_weakened, 1)

    async def connect_twice(self):
        """The second time, the listener allows only X25519."""
        import multiaddr
        import trio
        from libp2p import new_host
        from libp2p.crypto.ed25519 import create_new_key_pair
        from libp2p.network.exceptions import SwarmException
        from libp2p.peer.peerinfo import PeerInfo
        from libp2p.security.tls.transport import TLSTransport
        from picr_libp2p import install

        classical = False

        class Tls(TLSTransport):
            def create_ssl_context(self, server_side=False):
                context = super().create_ssl_context(server_side)
                if classical and server_side:
                    context.set_ecdh_curve("X25519")
                return context

        def guarded_host():
            keys = create_new_key_pair()
            host = new_host(key_pair=keys, sec_opt={"/tls/1.0.0": Tls(keys)})
            host.get_network().retry_config.max_retries = 0
            guard = Guard()
            install(host.get_network(), guard)
            return host, guard

        dialer, dialer_guard = guarded_host()
        listen = [multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]
        async with dialer.run(listen_addrs=[]):
            listener, listener_guard = guarded_host()
            async with listener.run(listen_addrs=listen):
                target = PeerInfo(listener.get_id(), listener.get_addrs())

                def sessions():
                    return [
                        stats.accepted + stats.refused
                        for stats in (dialer_guard.stats(), listener_guard.stats())
                    ]

                with trio.fail_after(20):
                    await dialer.connect(target)
                    while sessions() != [1, 1]:
                        await trio.sleep(0.02)
                    await dialer.disconnect(listener.get_id())
                    while listener.get_network().get_connections(dialer.get_id()):
                        await trio.sleep(0.02)
                    classical = True
                    try:
                        await dialer.connect(target)
                    except SwarmException:
                        pass
                    while sessions() != [2, 2]:
                        await trio.sleep(0.02)
        return dialer_guard, listener_guard


if __name__ == "__main__":
    unittest.main()
