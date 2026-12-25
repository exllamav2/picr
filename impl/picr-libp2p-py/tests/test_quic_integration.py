"""Integration tests for the transports that do not use the upgrader.

The QUIC and WebTransport tests connect real py-libp2p hosts over loopback,
with no mocks for the transport, peer verification or TLS handshake. They are
skipped when py-libp2p or aioquic cannot be imported.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import Guard, RefusedError, create_pin_file

try:
    import libp2p  # noqa: F401
    from aioquic import tls  # noqa: F401

    HAS_QUIC = True
except ImportError:
    HAS_QUIC = False

X25519 = 0x001D
X25519_MLKEM768 = 0x11EC


class RecordingGuard(Guard):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.observations = []

    def after_handshake(self, *args, **kwargs):
        outcome = super().after_handshake(*args, **kwargs)
        self.observations.append((args, kwargs, outcome))
        return outcome


def findings(outcome):
    return [
        e.kind.finding
        for e in outcome.events
        if isinstance(e.kind, picr.FindingEvent)
    ]


@unittest.skipUnless(HAS_QUIC, "py-libp2p QUIC dependencies not installed")
class QuicIntegrationTest(unittest.TestCase):
    def test_quic_pin_then_weakened_group_refused(self) -> None:
        from cryptography.hazmat.backends import default_backend

        if not default_backend().mlkem_supported():
            self.skipTest("cryptography backend does not support ML-KEM")
        import trio

        trio.run(self._run_pin_then_weakened)

    async def _run_pin_then_weakened(self) -> None:
        import secrets

        import multiaddr
        import trio
        from aioquic import tls
        from libp2p import new_host
        from libp2p.crypto.secp256k1 import create_new_key_pair
        from libp2p.network.exceptions import SwarmDialAllFailedError
        from libp2p.peer.peerinfo import PeerInfo
        from libp2p.transport.quic.transport import QUICTransport
        from picr_libp2p.adapter import install

        def quic_host():
            key_pair = create_new_key_pair(secrets.token_bytes(32))
            host = new_host(
                key_pair=key_pair,
                transports=[QUICTransport(key_pair.private_key)],
                enable_tcp=False,
            )
            # Refusal is a dial failure. Disable retries so the test sees
            # one refused handshake rather than one per retry.
            host.get_network().retry_config.max_retries = 0
            return host

        host_a = quic_host()
        host_b = quic_host()
        policy = picr.PinPolicy(on_weakened=picr.Action.Refuse)
        guard_a = RecordingGuard(policy=policy)
        guard_b = RecordingGuard(policy=policy)
        wrapped_a = install(host_a.get_network(), guard_a)
        wrapped_b = install(host_b.get_network(), guard_b)
        self.assertEqual(wrapped_a.quic_transports, 1)
        self.assertEqual(wrapped_b.quic_transports, 1)

        async def wait_until(predicate):
            for _ in range(60):
                if predicate():
                    return True
                await trio.sleep(0.05)
            return False

        listen = [multiaddr.Multiaddr("/ip4/127.0.0.1/udp/0/quic-v1")]
        async with host_a.run(listen_addrs=listen), host_b.run(
            listen_addrs=[]
        ):
            addr = host_a.get_addrs()[0]
            await host_b.connect(PeerInfo(host_a.get_id(), [addr]))
            self.assertTrue(
                await wait_until(
                    lambda: len(guard_a.observations) == 1
                    and len(guard_b.observations) == 1
                )
            )

            # The first real QUIC handshake on each side reports the
            # group selected by TLS, X25519MLKEM768 on this backend,
            # and becomes a level 3 unbound learned pin.
            for guard, peer in (
                (guard_a, host_b.get_id()),
                (guard_b, host_a.get_id()),
            ):
                self.assertEqual(len(guard.observations), 1)
                args, kwargs, outcome = guard.observations[-1]
                self.assertEqual(args, (str(peer), "/quic-v1"))
                self.assertIs(kwargs["authenticated"], True)
                self.assertIsNone(kwargs["binding"])
                self.assertEqual(kwargs.get("tls_group"), X25519_MLKEM768)
                self.assertEqual(outcome.verdict, picr.Verdict.Accept)
                pin = guard.pin(str(peer))
                self.assertIsNotNone(pin)
                self.assertEqual(pin.level, 3)
                self.assertFalse(pin.binding)

            # aioquic has no public supported-groups setting. For this
            # test only, remove X25519MLKEM768 from newly created server
            # contexts. The client still sends its hybrid key share first,
            # but the server cannot select it, so a correct implementation
            # must report X25519 rather than the first offered group.
            original_init = tls.Context.__init__
            client_group_orders = []

            def weaker_init(self, *args, **kwargs):
                original_init(self, *args, **kwargs)
                if self._is_client:
                    client_group_orders.append(
                        [int(group) for group in self._supported_groups]
                    )
                else:
                    self._supported_groups = [
                        group
                        for group in self._supported_groups
                        if int(group) != int(tls.Group.X25519MLKEM768)
                    ]

            tls.Context.__init__ = weaker_init
            try:
                await host_b.disconnect(host_a.get_id())
                await host_a.disconnect(host_b.get_id())
                for _ in range(30):
                    if not host_b.get_network().get_connections(
                        host_a.get_id()
                    ) and not host_a.get_network().get_connections(
                        host_b.get_id()
                    ):
                        break
                    await trio.sleep(0.1)
                self.assertEqual(
                    host_b.get_network().get_connections(host_a.get_id()), []
                )
                self.assertEqual(
                    host_a.get_network().get_connections(host_b.get_id()), []
                )

                with self.assertRaises(SwarmDialAllFailedError):
                    await host_b.connect(PeerInfo(host_a.get_id(), [addr]))
                self.assertTrue(
                    await wait_until(
                        lambda: len(guard_a.observations) == 2
                        and len(guard_b.observations) == 2
                    )
                )
                self.assertTrue(
                    await wait_until(
                        lambda: not host_b.get_network().get_connections(
                            host_a.get_id()
                        )
                        and not host_a.get_network().get_connections(
                            host_b.get_id()
                        )
                    )
                )

                self.assertTrue(client_group_orders)
                for order in client_group_orders:
                    self.assertEqual(order[0], X25519_MLKEM768)

                for guard in (guard_a, guard_b):
                    self.assertEqual(len(guard.observations), 2)
                    args, kwargs, outcome = guard.observations[-1]
                    self.assertEqual(kwargs.get("tls_group"), X25519)
                    self.assertEqual(outcome.verdict, picr.Verdict.Refuse)
                    weakened = [
                        finding
                        for finding in findings(outcome)
                        if isinstance(finding, picr.SuiteWeakened)
                    ]
                    self.assertEqual(len(weakened), 1)
                    self.assertEqual(weakened[0].pinned, 3)
                    self.assertEqual(weakened[0].actual, 0)
            finally:
                tls.Context.__init__ = original_init

    def test_pins_of_a_real_connection_reach_the_file(self) -> None:
        from cryptography.hazmat.backends import default_backend

        if not default_backend().mlkem_supported():
            self.skipTest("cryptography backend does not support ML-KEM")
        import trio

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            create_pin_file(path)
            peer = trio.run(self._run_with_pin_file, path)
            self.assertEqual(
                Guard.open(path).pin(peer).level,
                3,
            )

    async def _run_with_pin_file(self, path: str) -> str:
        """Connect to a guard with the pin file at path, and return the peer
        ID of the dialer."""
        import secrets

        import multiaddr
        import trio
        from libp2p import new_host
        from libp2p.crypto.secp256k1 import create_new_key_pair
        from libp2p.peer.peerinfo import PeerInfo
        from libp2p.transport.quic.transport import QUICTransport
        from picr_libp2p.adapter import install

        def quic_host(guard):
            key_pair = create_new_key_pair(secrets.token_bytes(32))
            host = new_host(
                key_pair=key_pair,
                transports=[QUICTransport(key_pair.private_key)],
                enable_tcp=False,
            )
            install(host.get_network(), guard)
            return host

        guard = Guard.open(path)
        listener = quic_host(guard)
        dialer = quic_host(Guard())
        peer = str(dialer.get_id())
        listen = [multiaddr.Multiaddr("/ip4/127.0.0.1/udp/0/quic-v1")]
        async with listener.run(listen_addrs=listen), dialer.run(
            listen_addrs=[]
        ):
            info = PeerInfo(listener.get_id(), [listener.get_addrs()[0]])
            await dialer.connect(info)
            # The guard saves by itself while the host runs. Do not read the
            # file before: Windows cannot replace a file that is open.
            with trio.fail_after(10):
                while guard.pin_file_status().last_saved is None:
                    await trio.sleep(0.05)
            self.assertIn(peer, picr.load_pins(path, 10)[0])
        guard.close()
        return peer

    def test_webtransport_reports_its_group_and_obeys_static_pins(self) -> None:
        from cryptography.hazmat.backends import default_backend

        if not default_backend().mlkem_supported():
            self.skipTest("cryptography backend does not support ML-KEM")
        import trio

        trio.run(self._run_webtransport)

    async def _run_webtransport(self) -> None:
        import multiaddr
        import trio
        from libp2p import new_host
        from libp2p.network.exceptions import SwarmDialAllFailedError
        from libp2p.peer.peerinfo import PeerInfo
        from picr_libp2p.adapter import install

        def guarded_host():
            host = new_host(enable_webtransport=True, enable_tcp=False)
            host.get_network().retry_config.max_retries = 0
            guard = RecordingGuard()
            install(host.get_network(), guard)
            return host, guard

        dialer, dialer_guard = guarded_host()
        listener, listener_guard = guarded_host()
        address = multiaddr.Multiaddr("/ip4/127.0.0.1/udp/0/quic-v1/webtransport")
        async with listener.run(listen_addrs=[address]), dialer.run(
            listen_addrs=[]
        ):
            target = PeerInfo(listener.get_id(), listener.get_addrs())
            with trio.fail_after(20):
                await dialer.connect(target)
                while not listener_guard.observations:
                    await trio.sleep(0.02)
                for guard, peer in (
                    (dialer_guard, listener.get_id()),
                    (listener_guard, dialer.get_id()),
                ):
                    [(args, kwargs, _)] = guard.observations
                    self.assertEqual(args, (str(peer), "/webtransport"))
                    self.assertIs(kwargs["authenticated"], True)
                    self.assertIsNone(kwargs["binding"])
                    self.assertEqual(kwargs["tls_group"], X25519_MLKEM768)
                    self.assertEqual(guard.pin(str(peer)).level, 3)

                await dialer.disconnect(listener.get_id())
                dialer_guard.set_static_pin(str(listener.get_id()), 5)
                with self.assertRaises(SwarmDialAllFailedError) as failed:
                    await dialer.connect(target)
        self.assertEqual(
            str(RefusedError.find(failed.exception)),
            f"picr pin store refused session with {listener.get_id()} "
            "negotiated as webtransport: level 3 is below the static pin 5 "
            "[BelowStaticPin]",
        )
        self.assertEqual(dialer_guard.stats().below_static_pin, 1)
        self.assertEqual(
            dialer.get_network().get_connections(listener.get_id()), []
        )

    def test_webrtc_is_judged_in_a_real_swarm(self) -> None:
        import trio

        trio.run(self._run_webrtc)

    async def _run_webrtc(self) -> None:
        """py-libp2p's connection class in a real swarm. A real handshake needs
        aiortc, which is not a dependency of this suite."""
        import trio
        from libp2p import new_host
        from libp2p.crypto.ed25519 import create_new_key_pair
        from libp2p.peer.id import ID
        from libp2p.transport.webrtc.connection import WebRTCConnection
        from picr_libp2p.adapter import install

        def inbound():
            peer = ID.from_pubkey(create_new_key_pair().public_key)
            return WebRTCConnection(peer, bridge=None, is_initiator=False)

        host = new_host()
        network = host.get_network()
        guard = RecordingGuard()
        install(network, guard)
        async with host.run(listen_addrs=[]):
            with trio.fail_after(20):
                accepted, refused = inbound(), inbound()
                guard.set_static_pin(str(refused.peer_id), 1)
                await network.add_conn(accepted, direction="inbound")
                self.assertEqual(
                    len(network.get_connections(accepted.peer_id)), 1
                )
                with self.assertRaises(RefusedError) as raised:
                    await network.add_conn(refused, direction="inbound")
                self.assertEqual(raised.exception.protocol, "webrtc")
                self.assertTrue(refused.is_closed)
                self.assertEqual(network.get_connections(refused.peer_id), [])
        self.assertEqual(guard.stats().accepted, 1)
        self.assertEqual(guard.stats().refused, 1)
        self.assertEqual(guard.stats().transport_unobserved, 2)


if __name__ == "__main__":
    unittest.main()
