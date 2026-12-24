"""The negotiation check of spec/bp-c-libp2p.md between real py-libp2p
hosts: loopback TCP, real TLS and Noise handshakes and a real yamux
session. Skipped when py-libp2p cannot be imported."""

import contextlib
import functools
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
from hosts import (
    HAS_LIBP2P,
    NOISE,
    TLS,
    TLS_GROUP_REPORTED,
    TLS_SESSION,
    HostTestCase,
    Peer,
    checked,
    noise,
    running,
    tls,
    trio_test,
    wait_until,
)
from picr_libp2p import (
    DowngradeGuard,
    RefusedError,
    NegotiationError,
    NegotiationErrorKind,
    install,
)

if HAS_LIBP2P:
    import trio
    from libp2p import new_host
    from libp2p.crypto.ed25519 import create_new_key_pair
    from libp2p.network.exceptions import SwarmDialAllFailedError
    from libp2p.peer.peerinfo import PeerInfo
    from libp2p.security.exceptions import HandshakeFailure
    from libp2p.security.insecure.transport import InsecureTransport
    from libp2p.security.noise.transport import Transport as NoiseTransport
    from libp2p.security.tls.transport import TLSTransport
    from multiaddr import Multiaddr

HEADER = b"\x13/multistream/1.0.0\n"
TLS_EXPECTED = (
    f"both peers support {TLS}, but the connection was secured with {NOISE}"
)


@contextlib.asynccontextmanager
async def steered(target, refused, wanted):
    """An attacker on the path to `target`. It tells the dialer that the
    listener does not have `refused`, and it asks the listener only for
    `wanted`. Yields the address to dial."""
    header = "/multistream/1.0.0"

    def frame(line):
        return bytes([len(line) + 1]) + line.encode() + b"\n"

    async def expect(stream, *lines):
        for want in map(frame, lines):
            received = b""
            while len(received) < len(want):
                piece = await stream.receive_some(len(want) - len(received))
                assert piece, f"the connection ended before {want!r}"
                received += piece
            assert received == want, f"{received!r} instead of {want!r}"

    async def forward(source, sink, scope):
        with contextlib.suppress(trio.BrokenResourceError):
            async for data in source:
                await sink.send_all(data)
        scope.cancel()

    async def attack(dialer):
        port = int(target.address.value_for_protocol("tcp"))
        listener = await trio.open_tcp_stream("127.0.0.1", port)
        async with dialer, listener:
            await dialer.send_all(frame(header))
            await expect(dialer, header, refused)
            await dialer.send_all(frame("na"))
            await expect(dialer, wanted)
            await listener.send_all(frame(header) + frame(wanted))
            await expect(listener, header, wanted)
            await dialer.send_all(frame(wanted))
            # From here on, the attacker only forwards. It cannot read or
            # change the secured channel.
            async with trio.open_nursery() as nursery:
                scope = nursery.cancel_scope
                nursery.start_soon(forward, dialer, listener, scope)
                nursery.start_soon(forward, listener, dialer, scope)

    async with trio.open_nursery() as nursery:
        [server] = await nursery.start(
            functools.partial(trio.serve_tcp, attack, 0, host="127.0.0.1")
        )
        _, port = server.socket.getsockname()
        yield Multiaddr(f"/ip4/127.0.0.1/tcp/{port}")
        nursery.cancel_scope.cancel()


@unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
class NegotiationIntegrationTest(HostTestCase):
    async def assert_fails(self, dialer, listener, address=None):
        """Dial and expect that both peers end without a connection."""
        with self.assertRaises(SwarmDialAllFailedError) as caught:
            await dialer.dial(listener, address)
        await wait_until(
            lambda: dialer.errors and listener.errors, "nothing was raised"
        )
        await self.assert_disconnected(dialer, listener)
        return caught.exception

    async def assert_refused(self, local, remote, ran, kind, reason):
        await wait_until(lambda: local.errors, "nothing was refused")
        [error] = local.errors
        self.assertIsInstance(error, NegotiationError)
        self.assertEqual(
            (error.kind, error.ran, error.peer_id), (kind, ran, str(remote.id))
        )
        self.assertEqual(
            str(error),
            f"picr negotiation check refused connection with {remote.id}: "
            f"{reason}",
        )

    @trio_test
    async def test_honest_peers_are_verified(self) -> None:
        dialer, listener = checked(), checked()
        async with running(dialer, listener):
            await self.assert_connects(dialer, listener, TLS)
            for peer in (dialer, listener):
                await self.assert_stats(
                    peer, accepted=1, negotiation_verified=1, **TLS_SESSION
                )

    @trio_test
    async def test_different_honest_lists_are_verified(self) -> None:
        # The dialer prefers Noise. Its order decides, not the strength.
        noise_first = checked(transports={NOISE: noise, TLS: tls})
        only_noise = checked(transports={NOISE: noise})
        listener = checked()
        async with running(noise_first, only_noise, listener):
            await self.assert_connects(noise_first, listener, NOISE)
            await self.assert_connects(only_noise, listener, NOISE)
            await self.assert_connects(listener, only_noise, NOISE)
            for peer, count in (
                (noise_first, 1),
                (only_noise, 2),
                (listener, 3),
            ):
                await self.assert_stats(
                    peer, accepted=count, negotiation_verified=count
                )

    @trio_test
    async def test_attack_succeeds_without_the_check(self) -> None:
        dialer, listener = Peer(), Peer()
        async with running(dialer, listener):
            async with steered(listener, TLS, NOISE) as address:
                # Both peers have TLS, but nothing notices.
                await self.assert_connects(dialer, listener, NOISE, address)
            for peer in (dialer, listener):
                await self.assert_stats(peer, accepted=1)

    @trio_test
    async def test_both_peers_refuse_an_attack(self) -> None:
        dialer, listener = checked(), checked()
        async with running(dialer, listener):
            with self.assertLogs("picr_libp2p.refusal", "WARNING") as logs:
                async with steered(listener, TLS, NOISE) as address:
                    failure = await self.assert_fails(
                        dialer, listener, address
                    )
            # Each side writes one line.
            self.assertEqual(len(logs.records), 2)
            for record in logs.records:
                line = record.getMessage()
                self.assertTrue(
                    line.startswith("picr: refused negotiation check peer="),
                    line,
                )
                self.assertIn(" protocol=/noise ", line)
                self.assertIn("but the connection was secured with", line)
                self.assertIn(
                    'advice="a reset does not help against a refused '
                    'negotiation check"',
                    line,
                )
            # This is how an application gets at the refusal.
            self.assertIs(NegotiationError.find(failure), dialer.errors[0])
            self.assertIsNone(RefusedError.find(failure))
            for local, remote in ((dialer, listener), (listener, dialer)):
                await self.assert_refused(
                    local,
                    remote,
                    NOISE,
                    NegotiationErrorKind.Mismatch,
                    TLS_EXPECTED,
                )
                self.assertEqual(local.errors[0].expected, TLS)
                # The pin store never saw the session.
                await self.assert_stats(local, negotiation_refused=1)
            # Without the attacker, the same peers connect.
            await self.assert_connects(listener, dialer, TLS)

    @trio_test
    async def test_the_check_also_runs_after_tls(self) -> None:
        dialer = checked(transports={NOISE: noise, TLS: tls})
        listener = checked()
        async with running(dialer, listener):
            async with steered(listener, NOISE, TLS) as address:
                await self.assert_fails(dialer, listener, address)
            for local, remote in ((dialer, listener), (listener, dialer)):
                await self.assert_refused(
                    local,
                    remote,
                    TLS,
                    NegotiationErrorKind.Mismatch,
                    f"both peers support {NOISE}, but the connection was "
                    f"secured with {TLS}",
                )
                await self.assert_stats(local, negotiation_refused=1)

    @trio_test
    async def test_peers_without_the_check_still_connect(self) -> None:
        for protocol, create in ((TLS, tls), (NOISE, noise)):
            stock = Peer(transports={protocol: create}, guard=False)
            peer = checked()
            async with running(stock, peer):
                await self.assert_connects(stock, peer, protocol)
                await self.assert_connects(peer, stock, protocol)
                measured = protocol == NOISE or TLS_GROUP_REPORTED
                unknown = 0 if measured else 2
                await self.assert_stats(
                    peer,
                    accepted=2,
                    negotiation_absent=2,
                    suite_unknown=unknown,
                    transport_unobserved=unknown,
                )

    @trio_test
    async def test_the_required_check_refuses_other_peers(self) -> None:
        for protocol, create in ((TLS, tls), (NOISE, noise)):
            for required_dials in (True, False):
                stock = Peer(transports={protocol: create}, guard=False)
                required = Peer(require_negotiation_check=True)
                pair = required, stock
                dialer, listener = pair if required_dials else pair[::-1]
                async with running(dialer, listener):
                    # A stock dialer can finish before the listener has
                    # closed the connection.
                    with contextlib.suppress(SwarmDialAllFailedError):
                        await dialer.host.connect(
                            PeerInfo(listener.id, [listener.address])
                        )
                    await self.assert_refused(
                        required,
                        stock,
                        protocol,
                        NegotiationErrorKind.Absent,
                        "the peer does not run the check",
                    )
                    await self.assert_stats(required, negotiation_refused=1)
                    await self.assert_disconnected(required, stock)

    @trio_test
    async def test_the_required_check_accepts_checked_peers(self) -> None:
        required = Peer(require_negotiation_check=True)
        peer = checked()
        async with running(required, peer):
            await self.assert_connects(required, peer, TLS)
            await self.assert_connects(peer, required, TLS)

    @trio_test
    async def test_a_verified_check_lifts_no_learned_floor(self) -> None:
        dialer = checked(transports={NOISE: noise})
        listener = checked()
        now = int(time.time())
        pin = picr.Pin(level=3, binding=False, last_refreshed=now)
        self.assertTrue(listener.guard.restore_pin(str(dialer.id), pin))
        async with running(dialer, listener):
            # The dialer truthfully says that it has only Noise. That is an
            # honest negotiation, but it is below the pin.
            with contextlib.suppress(SwarmDialAllFailedError):
                await dialer.dial(listener)
            await wait_until(lambda: listener.errors, "nothing was refused")
            self.assertIsInstance(listener.errors[0], RefusedError)
            await self.assert_stats(
                listener, refused=1, suite_weakened=1, negotiation_verified=1
            )
            await self.assert_disconnected(dialer, listener)

    @trio_test
    async def test_an_application_finds_the_refusal(self) -> None:
        for listen in ("/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/tcp/0/ws"):
            dialer = Peer(transports={NOISE: noise}, listen=listen)
            listener = Peer(listen=listen)
            peer = str(listener.id)
            dialer.guard.set_static_pin(peer, 3)
            async with running(dialer, listener):
                with self.assertRaises(SwarmDialAllFailedError) as caught:
                    await dialer.dial(listener)
            refused = RefusedError.find(caught.exception)
            self.assertIs(refused, dialer.errors[0])
            self.assertEqual((refused.peer_id, refused.protocol), (peer, NOISE))
            self.assertEqual(
                str(refused),
                f"picr pin store refused session with {peer} negotiated as "
                "/noise: level 0 is below the static pin 3 [BelowStaticPin]",
            )

    @trio_test
    async def test_broken_peers_are_refused(self) -> None:
        kinds = NegotiationErrorKind
        for data, checked_dials, kind, reason in (
            (
                HEADER + b"\x05what\n",
                True,
                kinds.Unexpected,
                "unexpected answer: the peer answered with neither its own "
                "list nor na",
            ),
            (
                HEADER + b"\x27/picr/negotiation/0.1.0:listener:noise\n",
                True,
                kinds.Malformed,
                'malformed message: protocol "noise" does not start with a '
                "slash and a name",
            ),
            (
                b"\x04GET ",
                False,
                kinds.Unexpected,
                "unexpected answer: the frame does not end with a line feed",
            ),
        ):
            broken = Peer(transports={NOISE: scripted(data)}, guard=False)
            peer = checked()
            pair = peer, broken
            dialer, listener = pair if checked_dials else pair[::-1]
            async with running(dialer, listener):
                await self.assert_fails(dialer, listener)
                await self.assert_refused(peer, broken, NOISE, kind, reason)
                await self.assert_stats(peer, negotiation_refused=1)

    @trio_test
    async def test_a_failed_connection_is_not_a_refusal(self) -> None:
        unfinished = HEADER + b"\x30/picr"
        for data, hang_up in (
            (b"", False),
            (unfinished, False),
            (unfinished, True),
        ):
            for checked_dials in (True, False):
                lost = Peer(
                    transports={NOISE: scripted(data, hang_up)}, guard=False
                )
                peer = checked()
                muxers = peer.network.upgrader.muxer_multistream
                muxers.negotiate_timeout = 20 if hang_up else 0.2
                pair = peer, lost
                dialer, listener = pair if checked_dials else pair[::-1]
                async with running(dialer, listener):
                    await self.assert_fails(dialer, listener)
                    [error] = peer.errors
                    self.assertIs(type(error), ConnectionError)
                    self.assertRegex(
                        str(error),
                        f"^picr negotiation check with {lost.id}: "
                        + (".+" if hang_up else "TooSlowError$"),
                    )
                    await self.assert_stats(peer)

    @trio_test
    async def test_the_inbound_timeout_of_the_host_ends_the_check(self) -> None:
        stalled = Peer(transports={NOISE: scripted(b"")}, guard=False)
        listener = checked()
        config = listener.network.connection_config
        config.inbound_upgrade_timeout = 0.2
        async with running(stalled, listener):
            await self.assert_fails(stalled, listener)
            self.assertIsInstance(listener.errors[0], trio.Cancelled)
            await self.assert_stats(listener)

    @trio_test
    async def test_repeated_installs_keep_the_strictest_setting(self) -> None:
        peer, stock = Peer(), Peer(guard=False)
        upgrader = peer.network.upgrader
        for options in (
            {"negotiation_check": True},
            {"require_negotiation_check": True},
            {"negotiation_check": True},
            {},
        ):
            self.assertIs(install(peer.network, peer.guard, **options), upgrader)
        async with running(peer, stock):
            with self.assertRaises(SwarmDialAllFailedError):
                await peer.dial(stock)
            await self.assert_refused(
                peer,
                stock,
                TLS,
                NegotiationErrorKind.Absent,
                "the peer does not run the check",
            )

    def test_unusable_security_lists_are_rejected(self) -> None:
        # These are the real transports, so the test also notices when
        # py-libp2p renames what the adapter reads.
        muxers = ["/yamux/1.0.0"]
        plaintext = "/plaintext/2.0.0"
        unknown = "is not known to authenticate the peer"
        for transports, reason in (
            (None, f"{plaintext} {unknown}"),
            (
                {TLS: tls, plaintext: InsecureTransport},
                f"{plaintext} {unknown}",
            ),
            (
                {TLS: functools.partial(TLSTransport, enable_autotls=True)},
                f"{TLS} with AutoTLS does not always authenticate the peer",
            ),
            (
                {TLS: functools.partial(TLSTransport, muxers=muxers)},
                f"{TLS} offers muxers inside the handshake",
            ),
        ):
            key_pair = create_new_key_pair()
            # Without sec_opt, py-libp2p uses its default list.
            sec_opt = transports and {
                protocol: create(key_pair)
                for protocol, create in transports.items()
            }
            network = new_host(key_pair=key_pair, sec_opt=sec_opt).get_network()
            upgrader = network.upgrader
            guard = DowngradeGuard()
            with self.assertRaises(ValueError) as caught:
                install(network, guard, negotiation_check=True)
            self.assertEqual(
                str(caught.exception), f"picr negotiation check: {reason}"
            )
            self.assertIs(network.upgrader, upgrader)
            # The guard alone works with every list.
            install(network, guard)


def scripted(data, hang_up=False):
    """A Noise transport that completes the handshake and sends `data`.
    Then it hangs up, or waits until the other side closes the
    connection. It always ends with an error."""

    class Script(NoiseTransport):
        async def play(self, conn):
            if data:
                await conn.write(data)
            if not hang_up:
                with contextlib.suppress(Exception):
                    while True:
                        await conn.read(1)
            await conn.close()
            raise HandshakeFailure("the script is over")

        async def secure_inbound(self, conn):
            await self.play(await super().secure_inbound(conn))

        async def secure_outbound(self, conn, peer_id):
            await self.play(await super().secure_outbound(conn, peer_id))

    return functools.partial(noise, transport=Script)


if __name__ == "__main__":
    unittest.main()
