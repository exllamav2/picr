"""An attacker who has only the public key of a peer, against real py-libp2p
hosts. /plaintext/2.0.0 is in the default security list of new_host() and
proves nothing. Skipped when py-libp2p cannot be imported."""

import functools
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
from hosts import (
    ECHO,
    HAS_LIBP2P,
    NOISE,
    TLS,
    HostTestCase,
    Peer,
    noise,
    running,
    tls,
    trio_test,
)
from picr_libp2p import Guard, RefusedError, install

if HAS_LIBP2P:
    from libp2p import new_host
    from libp2p.crypto.ed25519 import create_new_key_pair
    from libp2p.crypto.keys import KeyPair
    from libp2p.network.exceptions import SwarmDialAllFailedError
    from libp2p.security.insecure.transport import InsecureTransport
    from libp2p.security.tls.transport import TLSTransport

PLAINTEXT = "/plaintext/2.0.0"
LOGGER = "picr_libp2p.adapter"


def pretending_to_be(peer):
    """A host that announces the public key of peer and does not have the
    private one. It offers only plaintext, as if somebody on the path had
    answered "na" to every other protocol."""
    key = peer.host.get_public_key()
    announced = SimpleNamespace(get_public_key=lambda: key)
    return Peer(
        transports={PLAINTEXT: lambda _: InsecureTransport(KeyPair(announced, key))},
        guard=False,
    )


@unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
class UnprovenPeerTest(HostTestCase):
    @trio_test
    async def test_a_pinned_peer_cannot_be_impersonated(self) -> None:
        with_plaintext = {TLS: tls, NOISE: noise, PLAINTEXT: InsecureTransport}
        victim, honest = Peer(transports=with_plaintext), Peer(guard=False)
        attacker = pretending_to_be(honest)
        received = []

        async def listen(stream):
            received.append(await stream.read(8))
            await stream.write(received[-1])
            await stream.close()

        attacker.host.set_stream_handler(ECHO, listen)
        async with running(victim, honest, attacker):
            # Without a pin the guard has nothing to compare with.
            await self.assert_connects(
                victim, honest, PLAINTEXT, attacker.address
            )
            self.assertEqual(received, [b"question"])
            self.assertEqual(victim.guard.export_pins(), ())

            victim.guard.set_static_pin(honest.id.to_string(), 1)
            with self.assertRaises(SwarmDialAllFailedError) as failed:
                await victim.dial(honest, attacker.address)
            refused = RefusedError.find(failed.exception)
            self.assertIsNotNone(refused)
            self.assertEqual(refused.protocol, PLAINTEXT)
            await self.assert_disconnected(victim)
            self.assertEqual(received, [b"question"])

    def test_install_warns_about_a_list_that_proves_nothing(self) -> None:
        autotls = functools.partial(TLSTransport, enable_autotls=True)
        for transports, protocol in (
            # Without sec_opt, py-libp2p uses its default list.
            (None, f"{PLAINTEXT} is not known to authenticate the peer"),
            (
                {TLS: autotls, NOISE: noise},
                f"{TLS} with AutoTLS does not always authenticate the peer",
            ),
            ({TLS: tls, NOISE: noise}, None),
        ):
            key_pair = create_new_key_pair()
            network = new_host(
                key_pair=key_pair,
                sec_opt=transports
                and {
                    name: create(key_pair)
                    for name, create in transports.items()
                },
            ).get_network()
            guard = Guard()
            if protocol is None:
                with self.assertNoLogs(LOGGER, "WARNING"):
                    install(network, guard)
                continue
            with self.assertLogs(LOGGER, "WARNING") as logs:
                install(network, guard)
            [record] = logs.records
            self.assertEqual(
                record.getMessage(),
                f"picr: {protocol}, so a peer without a pin could be anybody. "
                "Give new_host() a security list (sec_opt) in which every "
                "protocol authenticates the peer.",
            )
            with self.assertNoLogs(LOGGER, "WARNING"):
                install(network, guard)


if __name__ == "__main__":
    unittest.main()
