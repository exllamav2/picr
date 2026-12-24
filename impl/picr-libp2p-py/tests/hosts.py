"""Real py-libp2p hosts for the integration tests. HAS_LIBP2P is false when
py-libp2p cannot be imported, and then nothing here can be used."""

import contextlib
import functools
import ssl
import unittest

from picr_libp2p import DowngradeGuard, GuardStats, install

try:
    import trio
    from libp2p import new_host
    from libp2p.crypto.ed25519 import create_new_key_pair
    from libp2p.crypto.x25519 import create_new_key_pair as create_noise_key
    from libp2p.peer.peerinfo import PeerInfo
    from libp2p.security.noise.transport import Transport as NoiseTransport
    from libp2p.security.tls.transport import TLSTransport
    from multiaddr import Multiaddr

    HAS_LIBP2P = True
except ImportError:
    HAS_LIBP2P = False

TLS = "/tls/1.0.0"
NOISE = "/noise"
ECHO = "/picr-test-echo/1.0.0"
# Whether Python can read the group of a TLS connection.
TLS_GROUP_REPORTED = (
    hasattr(ssl.SSLObject, "group") and ssl.OPENSSL_VERSION_INFO >= (3, 2)
)
TLS_SESSION = (
    {}
    if TLS_GROUP_REPORTED
    else {"suite_unknown": 1, "transport_unobserved": 1}
)


def tls(key_pair):
    return TLSTransport(key_pair)


def noise(key_pair, transport=None):
    transport = NoiseTransport if transport is None else transport
    return transport(key_pair, noise_privkey=create_noise_key().private_key)


def trio_test(test):
    """Run an async test. No test needs a minute."""

    @functools.wraps(test)
    def run(self):
        async def limited():
            with trio.fail_after(60):
                await test(self)

        trio.run(limited)

    return run


async def wait_until(predicate, message):
    with trio.move_on_after(20):
        while not predicate():
            await trio.sleep(0.01)
        return
    raise AssertionError(message)


class Peer:
    """A host on loopback that offers TLS and then Noise, over TCP or over
    the transport of `listen`. guard is None for a stock host. errors has
    what the upgrader raised, because py-libp2p does not report the errors
    of a listener."""

    def __init__(
        self,
        *,
        transports=None,
        guard=True,
        listen="/ip4/127.0.0.1/tcp/0",
        **options,
    ):
        key_pair = create_new_key_pair()
        transports = {TLS: tls, NOISE: noise} if transports is None else transports
        self.listen = [Multiaddr(listen)]
        self.host = new_host(
            key_pair=key_pair,
            listen_addrs=self.listen,
            sec_opt={
                protocol: create(key_pair)
                for protocol, create in transports.items()
            },
        )
        self.id = self.host.get_id()
        self.network = self.host.get_network()
        # The tests count single attempts.
        self.network.retry_config.max_retries = 0
        self.guard = DowngradeGuard() if guard else None
        if guard:
            install(self.network, self.guard, **options)
        self.errors = []
        upgrader = self.network.upgrader
        upgrade_security = upgrader.upgrade_security

        async def recording(*args):
            try:
                return await upgrade_security(*args)
            except BaseException as error:
                self.errors.append(error)
                raise

        upgrader.upgrade_security = recording
        self.host.set_stream_handler(ECHO, self.echo)

    @staticmethod
    async def echo(stream):
        await stream.write(await stream.read(8))
        await stream.close()

    @property
    def address(self):
        return self.host.get_addrs()[0]

    def is_disconnected(self):
        return not any(self.network.connections.values())

    async def dial(self, remote, address=None):
        address = remote.address if address is None else address
        await self.host.connect(PeerInfo(remote.id, [address]))
        [connection] = self.network.connections[remote.id]
        return connection.muxed_conn.negotiated_security_protocol


def checked(**options):
    return Peer(negotiation_check=True, **options)


@contextlib.asynccontextmanager
async def running(*peers):
    async with contextlib.AsyncExitStack() as stack:
        for peer in peers:
            await stack.enter_async_context(
                peer.host.run(listen_addrs=peer.listen)
            )
        yield


class HostTestCase(unittest.TestCase):
    async def assert_connects(self, dialer, listener, ran, address=None):
        """Connect and send application data in both directions."""
        self.assertEqual(await dialer.dial(listener, address), ran)
        stream = await dialer.host.new_stream(listener.id, [ECHO])
        await stream.write(b"question")
        self.assertEqual(await stream.read(8), b"question")
        await dialer.host.disconnect(listener.id)
        await self.assert_disconnected(dialer, listener)

    async def assert_disconnected(self, *peers):
        for peer in peers:
            await wait_until(peer.is_disconnected, "a connection stayed open")

    async def assert_stats(self, peer, **stats):
        want = GuardStats(**stats)
        # The listener finishes later than the dialer.
        with trio.move_on_after(20):
            while peer.guard.stats() != want:
                await trio.sleep(0.01)
        self.assertEqual(peer.guard.stats(), want)
