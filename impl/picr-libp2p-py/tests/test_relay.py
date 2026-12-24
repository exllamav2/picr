"""WebSocket connections and connections through a relay use the security
transports of the host, like TCP. So the guard must judge them in the same
way, and it must judge the key exchange with the peer, not the one with the
relay. Skipped when py-libp2p cannot be imported."""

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
    TLS_SESSION,
    HostTestCase,
    Peer,
    checked,
    noise,
    running,
    trio_test,
    wait_until,
)
from picr_libp2p import RefusedError

if HAS_LIBP2P:
    import trio
    from libp2p.connection_types import ConnectionType
    from libp2p.exceptions import BaseLibp2pError
    from libp2p.peer.peerinfo import PeerInfo
    from libp2p.relay.circuit_v2.config import RelayConfig
    from libp2p.relay.circuit_v2.protocol import PROTOCOL_ID, CircuitV2Protocol
    from libp2p.relay.circuit_v2.transport import CircuitV2Transport
    from libp2p.tools.anyio_service import background_trio_service
    from multiaddr import Multiaddr

WEBSOCKET = "/ip4/127.0.0.1/tcp/0/ws"


def stock_relay():
    """A relay that knows nothing of PICR and speaks only Noise."""
    return Peer(transports={NOISE: noise}, guard=False)


@contextlib.asynccontextmanager
async def relayed(relay, dialer, listener):
    """Start the three hosts and connect the two peers to the relay.
    Yields a function that dials the listener through the relay."""
    peers = dialer, listener
    services = [CircuitV2Protocol(relay.host, allow_hop=True)]
    services += [CircuitV2Protocol(peer.host) for peer in peers]
    dialing, listening = (
        CircuitV2Transport(peer.host, service, RelayConfig())
        for peer, service in zip(peers, services[1:])
    )
    async with contextlib.AsyncExitStack() as stack:
        await stack.enter_async_context(running(relay, *peers))
        for service in services:
            await stack.enter_async_context(background_trio_service(service))
            await service.event_started.wait()
        for peer in peers:
            await peer.host.connect(PeerInfo(relay.id, [relay.address]))
        async with trio.open_nursery() as nursery:
            # The relay forwards only to a peer that has a reservation.
            stream = await listener.host.new_stream(relay.id, [PROTOCOL_ID])
            assert await listening.reserve(stream, relay.id, nursery)
            address = f"{relay.address}/p2p-circuit/p2p/{listener.id}"
            yield functools.partial(dialing.dial, Multiaddr(address))
            nursery.cancel_scope.cancel()


@unittest.skipUnless(HAS_LIBP2P, "py-libp2p not installed")
class RelayTest(HostTestCase):
    @trio_test
    async def test_websocket_is_judged_like_tcp(self) -> None:
        dialer, listener = checked(listen=WEBSOCKET), checked(listen=WEBSOCKET)
        async with running(dialer, listener):
            self.assertIn("/ws/", str(listener.address))
            await self.assert_connects(dialer, listener, TLS)
            for peer in (dialer, listener):
                await self.assert_stats(
                    peer, accepted=1, negotiation_verified=1, **TLS_SESSION
                )

    @trio_test
    async def test_a_relayed_connection_is_judged_by_its_own_handshake(
        self,
    ) -> None:
        relay, dialer, listener = stock_relay(), checked(), checked()
        async with relayed(relay, dialer, listener) as dial:
            for peer in (dialer, listener):
                # Noise with the relay, which does not run the check.
                await self.assert_stats(peer, accepted=1, negotiation_absent=1)
            connection = await dial()
            self.assertEqual(
                connection.muxed_conn.negotiated_security_protocol, TLS
            )

            def accepted():
                connections = listener.network.connections.get(dialer.id, [])
                return [each.get_connection_type() for each in connections]

            # py-libp2p marks a relayed connection only at the listener.
            await wait_until(
                lambda: accepted() == [ConnectionType.RELAYED],
                "the connection did not go through the relay",
            )
            for peer in (dialer, listener):
                await self.assert_stats(
                    peer,
                    accepted=2,
                    negotiation_absent=1,
                    negotiation_verified=1,
                    **TLS_SESSION,
                )

    @trio_test
    async def test_a_weakened_peer_is_refused_through_a_relay(self) -> None:
        for dialer_refuses in (True, False):
            relay = stock_relay()
            guarded, weak = checked(), checked(transports={NOISE: noise})
            pin = picr.Pin(
                level=3, binding=False, last_refreshed=int(time.time())
            )
            self.assertTrue(guarded.guard.restore_pin(str(weak.id), pin))
            pair = guarded, weak
            dialer, listener = pair if dialer_refuses else pair[::-1]
            async with relayed(relay, dialer, listener) as dial:
                with self.assertLogs("picr_libp2p.refusal", "WARNING") as logs:
                    # A weak dialer can finish before the listener refuses.
                    failure = None
                    try:
                        await dial()
                    except (RefusedError, BaseLibp2pError) as error:
                        failure = error
                    await wait_until(
                        lambda: guarded.errors, "nothing was refused"
                    )
                [line] = logs.output
                self.assertIn(f"refused session peer={weak.id} ", line)
                [error] = guarded.errors
                self.assertIsInstance(error, RefusedError)
                self.assertEqual(error.protocol, NOISE)
                if dialer_refuses:
                    self.assertIs(RefusedError.find(failure), error)
                await self.assert_stats(
                    guarded,
                    accepted=1,
                    refused=1,
                    suite_weakened=1,
                    negotiation_absent=1,
                    negotiation_verified=1,
                )
                for peer, other in (pair, pair[::-1]):
                    await wait_until(
                        lambda: not peer.network.connections.get(other.id),
                        "a refused connection stayed open",
                    )
                # The relay did nothing wrong.
                self.assertTrue(guarded.network.connections[relay.id])


if __name__ == "__main__":
    unittest.main()
