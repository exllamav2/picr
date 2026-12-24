"""Integration test against a real py-libp2p install.

Runs two in-process hosts with a Noise-only security list, wraps each
host's upgrader with GuardedUpgrader, and exercises the adapter over a
real connection. Skipped entirely when libp2p cannot be imported, so
the suite still runs on a machine without py-libp2p.
"""

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import DowngradeGuard

try:
    import libp2p  # noqa: F401

    HAS_LIBP2P = True
except ImportError:
    HAS_LIBP2P = False


class RecordingGuard(DowngradeGuard):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.outcomes = []

    def after_handshake(self, *args, **kwargs):
        outcome = super().after_handshake(*args, **kwargs)
        self.outcomes.append(outcome)
        return outcome


def findings(outcome):
    return [
        e.kind.finding
        for e in outcome.events
        if isinstance(e.kind, picr.FindingEvent)
    ]


@unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
class TwoHostIntegrationTest(unittest.TestCase):
    def test_noise_session_then_recorded_pin(self) -> None:
        import trio

        trio.run(self._run)

    async def _run(self) -> None:
        import secrets

        import multiaddr
        import trio

        from libp2p import new_host
        from libp2p.crypto.secp256k1 import create_new_key_pair
        from libp2p.crypto.x25519 import (
            create_new_key_pair as create_x25519_key_pair,
        )
        from libp2p.custom_types import TProtocol
        from libp2p.peer.peerinfo import PeerInfo
        from libp2p.security.noise.transport import (
            Transport as NoiseTransport,
        )
        from picr_libp2p.adapter import install

        def noise_only_host():
            key_pair = create_new_key_pair(secrets.token_bytes(32))
            noise_key_pair = create_x25519_key_pair()
            return new_host(
                key_pair=key_pair,
                sec_opt={
                    TProtocol("/noise"): NoiseTransport(
                        key_pair, noise_privkey=noise_key_pair.private_key
                    )
                },
            )

        host_a = noise_only_host()
        host_b = noise_only_host()
        measurement = picr.PinPolicy(on_weakened=picr.Action.Log)
        guard_a = RecordingGuard(policy=measurement)
        guard_b = RecordingGuard(policy=measurement)
        install(host_a.get_network(), guard_a)
        install(host_b.get_network(), guard_b)

        listen = [multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]
        async with host_a.run(listen_addrs=listen), host_b.run(
            listen_addrs=[]
        ):
            addr = host_a.get_addrs()[0]
            await host_b.connect(PeerInfo(host_a.get_id(), [addr]))
            # Let both sides finish the upgrade and observe.
            await trio.sleep(1.0)

            # One honest unbound classical session on each side:
            # accepted, no finding, no pin (level 0, unbound, is not
            # evidence).
            self.assertTrue(guard_a.outcomes)
            self.assertTrue(guard_b.outcomes)
            for guard in (guard_a, guard_b):
                out = guard.outcomes[-1]
                self.assertEqual(out.verdict, picr.Verdict.Accept)
                self.assertEqual(findings(out), [])

            # Now pretend each peer ran a bound hybrid session before:
            # the next plain /noise connection is a strip scenario.
            now = int(time.time())
            guard_a.store.restore(
                str(host_b.get_id()),
                picr.Pin(level=3, binding=True, last_refreshed=now),
                now,
            )
            guard_b.store.restore(
                str(host_a.get_id()),
                picr.Pin(level=3, binding=True, last_refreshed=now),
                now,
            )

            await host_b.disconnect(host_a.get_id())
            await trio.sleep(0.5)
            await host_b.connect(PeerInfo(host_a.get_id(), [addr]))
            await trio.sleep(1.0)

            for guard in (guard_a, guard_b):
                out = guard.outcomes[-1]
                kinds = {type(f) for f in findings(out)}
                self.assertIn(picr.SuiteWeakened, kinds)
                self.assertIn(picr.BindingLost, kinds)


if __name__ == "__main__":
    unittest.main()
