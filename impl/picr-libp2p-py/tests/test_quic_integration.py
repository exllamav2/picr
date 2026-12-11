"""Integration test for QUIC observation with real py-libp2p hosts.

The test uses loopback QUIC, not mocks for the transport, certificate
verification, or TLS handshake. It is skipped when py-libp2p or aioquic
cannot be imported.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))

import picr
from picr_libp2p import DowngradeGuard

try:
    import libp2p  # noqa: F401
    from aioquic import tls

    HAS_QUIC = True
except ImportError:
    HAS_QUIC = False

X25519 = 0x001D
X25519_MLKEM768 = 0x11EC


class RecordingGuard(DowngradeGuard):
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
                self.assertEqual(args[0], str(peer))
                self.assertEqual(args[1], "/quic-v1")
                self.assertEqual(args[2], True)
                self.assertEqual(args[3], False)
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


if __name__ == "__main__":
    unittest.main()
