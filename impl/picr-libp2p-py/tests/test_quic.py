"""Unit tests for the QUIC observation hook."""

import asyncio
import gc
import logging
import sys
import threading
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import Guard, RefusedError
from picr_libp2p import adapter as adapter_module
from picr_libp2p import quic as quic_module
from picr_libp2p.quic import (
    _aioquic_importable,
    enforce_connection,
    install_add_conn_hook,
    is_quic_connection,
    negotiated_group,
    observe_connection,
)
from peer_ids import pid

X25519 = 0x001D
X25519_MLKEM768 = 0x11EC
T0 = 1_000_000


def fake_aioquic_modules():
    """sys.modules entries that let the real capture install without aioquic.

    Fresh classes per call: the capture monkeypatches them in place, so
    sharing them across tests would stack wrappers.
    """

    class KeyExchange:
        def __init__(self, group):
            self.key_share = (group, b"")

        def complete(self, peer_key_share):
            return b"shared"

        @classmethod
        def respond(cls, group, peer_key_share):
            return b"server-share", (group, b"shared")

    class Context:
        """Stands in for aioquic.tls.Context; handle_message runs one respond."""

        def __init__(self, handshake_group=None):
            self.handshake_group = handshake_group

        def handle_message(self, input_data, output_buf):
            if self.handshake_group is not None:
                KeyExchange.respond(self.handshake_group, b"")
            return "handled"

    tls_module = types.ModuleType("aioquic.tls")
    tls_module.Context = Context
    tls_module.KeyExchange = KeyExchange
    package = types.ModuleType("aioquic")
    package.tls = tls_module
    return {"aioquic": package, "aioquic.tls": tls_module}


def findings(outcome):
    return [
        e.kind.finding
        for e in outcome.events
        if isinstance(e.kind, picr.FindingEvent)
    ]


def event_kinds(outcome):
    return {type(e.kind) for e in outcome.events}


class FakeNativeQuic:
    def __init__(self, group):
        self.tls = SimpleNamespace()
        self._version = 1
        if group is not None:
            self.tls.picr_negotiated_group = group


class FakeQuicTransport:
    def protocols(self):
        return ["quic-v1"]


class FakeQuicConnection:
    def __init__(self, peer=pid("peer-quic"), group=X25519_MLKEM768, verified=True):
        self._quic = FakeNativeQuic(group)
        self._transport = FakeQuicTransport()
        self._peer = peer
        self.is_peer_verified = verified
        self.closed = False
        self.events = []

    def remote_peer_id(self):
        return self._peer

    async def close(self):
        self.events.append("close")
        self.closed = True


class FakeWebTransportConnection:
    """The parts of py-libp2p's WebTransportConnection that the hook reads."""

    def __init__(self, peer=pid("peer-wt"), group=X25519_MLKEM768):
        self._quic = FakeNativeQuic(group)
        self._remote_peer_id = peer
        # py-libp2p falls back to its own peer ID here.
        self.peer_id = peer or pid("local-peer")
        self.closed = False

    async def close(self):
        self.closed = True


class FakeWebRtcConnection:
    """A connection that skips the upgrader and reports no group."""

    # Module name without "quic", so the type is not a QUIC lookalike.
    __module__ = "webrtc_transport"

    def __init__(self, peer=pid("peer-webrtc")):
        self.peer_id = peer
        self.closed = False

    async def close(self):
        self.closed = True


class FakeTransportManager:
    def __init__(self, transports):
        self._transports = transports

    def get_transports(self):
        return list(self._transports)


class FakeSwarm:
    def __init__(self):
        self.transport_manager = FakeTransportManager([FakeQuicTransport()])
        self.added = []

    async def add_conn(self, muxed_conn, direction="unknown"):
        self.added.append((muxed_conn, direction))
        return "swarm-conn"


class CountingGuard(Guard):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.calls = 0

    def after_handshake(self, *args, **kwargs):
        self.calls += 1
        return super().after_handshake(*args, **kwargs)


def mark_capture_participated(conn) -> None:
    """Mark a fake TLS context as having run inside the group capture."""
    conn._quic.tls.picr_capture_participated = True


def run(coro):
    return asyncio.run(coro)


class QuicObservationTest(unittest.TestCase):
    def test_negotiated_group_read(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        self.assertEqual(negotiated_group(conn), X25519_MLKEM768)
        unreadable = FakeQuicConnection(group=None)
        self.assertIsNone(negotiated_group(unreadable))

    def test_group_value_rejects_fractional_and_infinite_numbers(self) -> None:
        for value in (4588.5, float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                self.assertIsNone(quic_module._group_value(value))

    def test_connection_shape_detection(self) -> None:
        self.assertTrue(is_quic_connection(FakeQuicConnection()))
        self.assertFalse(is_quic_connection(object()))

    def test_observe_verified_hybrid_pins_level_3(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        guard = Guard(clock=lambda: T0)
        outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        pin = guard.pin(pid("peer-quic"), now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)
        self.assertFalse(pin.binding)

    def test_observe_unverified_writes_nothing(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768, verified=False)
        guard = Guard(clock=lambda: T0)
        outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_missing_verification_flag_does_not_authenticate(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        del conn.is_peer_verified
        guard = Guard(clock=lambda: T0)
        outcome = observe_connection(conn, guard)
        self.assertIn(picr.Unauthenticated, event_kinds(outcome))
        self.assertEqual(guard.export_pins(), ())

    def test_an_unverified_peer_cannot_pass_for_a_pinned_one(self) -> None:
        peer = pid("peer-quic")
        conn = FakeQuicConnection(peer=peer, verified=False)
        guard = Guard(clock=lambda: T0)
        self.assertEqual(
            observe_connection(conn, guard).verdict, picr.Verdict.Accept
        )
        guard.set_static_pin(peer, 3)
        outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.Unauthenticated, event_kinds(outcome))

    def test_fallback_peer_id_does_not_authenticate(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        conn._peer = None
        conn.peer_id = pid("fallback-peer")
        guard = Guard(clock=lambda: T0)
        observe_connection(conn, guard)
        self.assertIsNone(guard.pin(pid("fallback-peer"), now=T0))

    def test_observe_unreadable_group_with_group_capture_flag_is_unknown(
        self,
    ) -> None:
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            outcome = observe_connection(conn, guard, group_capture=True)
        kinds = {type(f) for f in findings(outcome)}
        self.assertIn(picr.SuiteUnknown, kinds)
        self.assertNotIn(picr.TransportUnobserved, event_kinds(outcome))
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_observe_unreadable_group_with_capture_defaults_unobservable(
        self,
    ) -> None:
        # Capture installed but no group recorded: unobservable by default.
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIn(picr.TransportUnobserved, event_kinds(outcome))
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_observe_unreadable_group_without_capture_is_unobservable(
        self,
    ) -> None:
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False):
            outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIn(picr.TransportUnobserved, event_kinds(outcome))
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_unreadable_group_after_pin_without_capture_accepts(self) -> None:
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            observe_connection(
                FakeQuicConnection(group=X25519_MLKEM768), guard
            )
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)
        conn = FakeQuicConnection(group=None)
        with patch("picr_libp2p.quic._capture_installed", False):
            outcome = observe_connection(conn, guard)
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIn(picr.TransportUnobserved, event_kinds(outcome))
        kinds = {type(f) for f in findings(outcome)}
        self.assertNotIn(picr.SuiteWeakened, kinds)
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)

    def test_unreadable_group_after_pin_with_capture_accepts_by_default(
        self,
    ) -> None:
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            observe_connection(
                FakeQuicConnection(group=X25519_MLKEM768), guard
            )
            self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)
            conn = FakeQuicConnection(group=None)
            mark_capture_participated(conn)
            with self.assertLogs("picr_libp2p.quic", level="WARNING") as logs:
                outcome = run(
                    enforce_connection(conn, guard, RefusedError)
                )
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIn(picr.TransportUnobserved, event_kinds(outcome))
        kinds = {type(f) for f in findings(outcome)}
        self.assertNotIn(picr.SuiteWeakened, kinds)
        self.assertFalse(conn.closed)
        self.assertTrue(
            any("recorded no TLS group" in line for line in logs.output)
        )
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)

    def test_unreadable_group_after_pin_with_capture_refuses_when_required(
        self,
    ) -> None:
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            observe_connection(
                FakeQuicConnection(group=X25519_MLKEM768), guard
            )
            self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)
            conn = FakeQuicConnection(group=None)
            mark_capture_participated(conn)
            with self.assertRaises(RefusedError) as refused:
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        kinds = {type(f) for f in findings(refused.exception.outcome)}
        self.assertIn(picr.SuiteWeakened, kinds)
        self.assertTrue(conn.closed)
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)

    def test_capture_participation_is_recorded_on_tls_context(self) -> None:
        modules = fake_aioquic_modules()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            conn = FakeQuicConnection(group=None)
            conn._quic.tls = modules["aioquic.tls"].Context(X25519)
            conn._quic.tls.handle_message(b"", None)
            self.assertTrue(quic_module._install_aioquic_group_capture())

            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        self.assertTrue(conn.closed)

    def test_captured_handshake_is_accepted_when_required(self) -> None:
        modules = fake_aioquic_modules()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            self.assertTrue(quic_module._install_aioquic_group_capture())
            conn = FakeQuicConnection(group=None)
            conn._quic.tls = modules["aioquic.tls"].Context(X25519_MLKEM768)
            conn._quic.tls.handle_message(b"", None)
            outcome = run(
                enforce_connection(
                    conn, guard, RefusedError, require_group_capture=True
                )
            )
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertFalse(conn.closed)
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)

    def test_capture_is_not_marked_by_post_handshake_messages(self) -> None:
        modules = fake_aioquic_modules()
        with patch.dict(sys.modules, modules), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            self.assertTrue(quic_module._install_aioquic_group_capture())
            context = modules["aioquic.tls"].Context(X25519)
            context.state = SimpleNamespace(name="CLIENT_POST_HANDSHAKE")
            context.handle_message(b"", None)
            conn = FakeQuicConnection(group=None)
            conn._quic.tls = context
            self.assertFalse(quic_module._capture_participated(conn))

    def test_strict_precapture_refusal_aligns_outcome_stats_and_audit(self) -> None:
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False):
            with self.assertLogs("picr_libp2p", "WARNING") as logs:
                with self.assertRaises(RefusedError) as refused:
                    run(
                        enforce_connection(
                            conn,
                            guard,
                            RefusedError,
                            require_group_capture=True,
                        )
                    )
        # One line, from the guard.
        [record] = logs.records
        self.assertEqual(record.name, "picr_libp2p.refusal")
        self.assertTrue(
            record.getMessage().startswith("picr: refused session peer="),
            record.getMessage(),
        )
        self.assertIn(" protocol=quic-v1 ", record.getMessage())
        self.assertIn(
            'advice="install the guard before the listeners start, or do not '
            'set require_group_capture"',
            record.getMessage(),
        )
        self.assertIn(
            "require_group_capture is set and the connection cannot report its "
            "TLS group",
            record.getMessage(),
        )
        # Without a finding, the error has the reason of the host.
        self.assertEqual(
            str(refused.exception),
            f"picr pin store refused session with {pid('peer-quic')} "
            "negotiated as quic-v1: require_group_capture is set and the "
            "connection cannot report its TLS group",
        )
        self.assertTrue(conn.closed)
        self.assertEqual(refused.exception.outcome.verdict, picr.Verdict.Refuse)
        self.assertIn(
            picr.TransportUnobserved, event_kinds(refused.exception.outcome)
        )
        self.assertEqual(guard.stats().accepted, 0)
        self.assertEqual(guard.stats().refused, 1)
        self.assertEqual(guard.stats().transport_unobserved, 1)

    def test_strict_precapture_ignores_untrusted_group_evidence(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False):
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        self.assertTrue(conn.closed)
        self.assertEqual(guard.export_pins(), ())

    def test_stricter_duplicate_reclassifies_without_double_counting(self) -> None:
        guard = Guard(clock=lambda: T0)
        guard.restore_pin(pid("peer-quic"), picr.Pin(3, False, T0 - 1))
        conn = FakeQuicConnection(group=None)
        mark_capture_participated(conn)

        with patch("picr_libp2p.quic._capture_installed", True):
            first = run(enforce_connection(conn, guard, RefusedError))
            self.assertEqual(first.verdict, picr.Verdict.Accept)
            self.assertEqual(guard.stats().accepted, 1)

            with self.assertRaises(RefusedError) as refused:
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        kinds = {type(f) for f in findings(refused.exception.outcome)}
        self.assertIn(picr.SuiteWeakened, kinds)
        self.assertEqual(guard.stats().accepted, 0)
        self.assertEqual(guard.stats().refused, 1)
        self.assertEqual(guard.stats().suite_weakened, 1)
        self.assertEqual(guard.stats().transport_unobserved, 0)

    def test_stricter_duplicate_without_capture_counts_one_refusal(self) -> None:
        guard = Guard(clock=lambda: T0)
        conn = FakeQuicConnection(group=None)
        run(enforce_connection(conn, guard, RefusedError))
        self.assertEqual(guard.stats().accepted, 1)
        for _ in range(2):
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        self.assertEqual(guard.stats().accepted, 0)
        self.assertEqual(guard.stats().refused, 1)
        self.assertEqual(guard.stats().transport_unobserved, 1)

    def test_a_stricter_duplicate_of_a_refusal_writes_no_line(self) -> None:
        # The connection is refused already, so judging it again with
        # require_group_capture is no new refusal. The line of the next peer
        # must not count a line as left out.
        guard = Guard(clock=lambda: T0)
        guard.set_static_pin(pid("peer-quic"), 3)
        guard.set_static_pin(pid("peer-other"), 3)
        conn = FakeQuicConnection(group=None)
        other = FakeQuicConnection(peer=pid("peer-other"), group=None)
        with self.assertLogs("picr_libp2p.refusal", "WARNING") as logs:
            for strict in (False, True):
                with self.assertRaises(RefusedError):
                    run(
                        enforce_connection(
                            conn,
                            guard,
                            RefusedError,
                            require_group_capture=strict,
                        )
                    )
            with self.assertRaises(RefusedError):
                run(enforce_connection(other, guard, RefusedError))
        lines = [record.getMessage() for record in logs.records]
        self.assertEqual(len(lines), 2, lines)
        self.assertIn(f"peer={pid('peer-other')} ", lines[1])
        self.assertTrue(lines[1].endswith(" left_out=0"), lines[1])
        self.assertEqual(guard.stats().refused, 2)

    def test_memo_does_not_outlive_its_connection(self) -> None:
        memos = quic_module._IdentityWeakKeyDict()
        conn = FakeQuicConnection()
        self.assertTrue(memos.set(conn, "outcome"))
        self.assertEqual(memos.get(conn), "outcome")
        del conn
        gc.collect()
        self.assertEqual(memos._data, {})

    def test_distinct_equal_connections_do_not_share_memoization(self) -> None:
        class ByPeer(FakeQuicConnection):
            def __hash__(self):
                return hash(self._peer)

            def __eq__(self, other):
                return isinstance(other, ByPeer) and self._peer == other._peer

        guard = Guard(clock=lambda: T0)
        one = ByPeer()
        two = ByPeer()
        run(enforce_connection(one, guard, RefusedError))
        run(enforce_connection(two, guard, RefusedError))
        self.assertEqual(guard.stats().accepted, 2)

    def test_memoized_outcomes_are_detached(self) -> None:
        guard = Guard(clock=lambda: T0)
        conn = FakeQuicConnection()
        first = run(enforce_connection(conn, guard, RefusedError))
        self.assertTrue(first.events)
        first.events.clear()

        second = run(enforce_connection(conn, guard, RefusedError))
        self.assertTrue(second.events)
        self.assertEqual(guard.stats().accepted, 1)

    def test_memoized_refusal_outcomes_are_detached(self) -> None:
        guard = Guard(clock=lambda: T0)
        guard.set_static_pin(pid("peer-quic"), 5)
        conn = FakeQuicConnection(group=X25519)
        with self.assertRaises(RefusedError) as first:
            run(enforce_connection(conn, guard, RefusedError))
        self.assertTrue(first.exception.outcome.events)
        first.exception.outcome.events.clear()

        with self.assertRaises(RefusedError) as second:
            run(enforce_connection(conn, guard, RefusedError))
        self.assertTrue(second.exception.outcome.events)
        self.assertEqual(guard.stats().refused, 1)

    def test_close_failure_does_not_mask_refusal(self) -> None:
        class BrokenQuic(FakeQuicConnection):
            async def close(self):
                raise OSError("already disconnected")

        conn = BrokenQuic()
        guard = Guard(
            policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
        )
        with self.assertRaises(RefusedError):
            run(enforce_connection(conn, guard, RefusedError))

    def test_cancelled_close_cleanup_still_finishes(self) -> None:
        async def scenario():
            conn = FakeQuicConnection()
            guard = Guard(
                policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
            )
            entered = asyncio.Event()

            async def close():
                entered.set()
                await asyncio.sleep(0)
                conn.closed = True

            conn.close = close
            task = asyncio.create_task(
                enforce_connection(conn, guard, RefusedError)
            )
            await entered.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await asyncio.sleep(0)
            self.assertTrue(conn.closed)

        run(scenario())

    def test_trio_cancelled_close_cleanup_still_finishes(self) -> None:
        try:
            import trio
        except ImportError:
            self.skipTest("trio not installed")

        class TcpConn:
            def __init__(self):
                self.negotiated_security_protocol = "/noise"
                self.closed = False

            def get_remote_peer(self):
                return pid("peer-trio")

            async def close(self):
                await trio.lowlevel.checkpoint()
                self.closed = True

        class Upgrader:
            def __init__(self, conn):
                self.conn = conn

            async def upgrade_security(self, raw_conn, is_initiator, peer_id=None):
                return self.conn

        async def scenario(path):
            guard = Guard(
                policy=picr.PinPolicy(global_min_pq_level=5), clock=lambda: T0
            )
            conn = TcpConn() if path == "tcp" else FakeQuicConnection()
            try:
                with trio.CancelScope() as scope:
                    scope.cancel()
                    if path == "tcp":
                        await adapter_module.GuardedUpgrader(
                            Upgrader(conn), guard
                        ).upgrade_security(object(), True, pid("peer-trio"))
                    else:
                        await enforce_connection(conn, guard, RefusedError)
            except RefusedError:
                pass
            self.assertTrue(conn.closed)

        trio.run(scenario, "tcp")
        trio.run(scenario, "quic")

    def test_trio_close_problems_are_logged(self) -> None:
        try:
            import trio
        except ImportError:
            self.skipTest("trio not installed")

        async def broken():
            raise OSError("already disconnected")

        for close, expected in (
            (broken, "failed with OSError"),
            (trio.sleep_forever, "close timed out"),
        ):
            with self.subTest(expected=expected):
                conn = FakeQuicConnection()
                conn.close = close
                guard = Guard(
                    policy=picr.PinPolicy(global_min_pq_level=5),
                    clock=lambda: T0,
                )
                with (
                    patch("picr_libp2p._cleanup._CLOSE_TIMEOUT_SECONDS", 0.01),
                    self.assertLogs("picr_libp2p._cleanup", "WARNING") as logs,
                    self.assertRaises(RefusedError),
                ):
                    trio.run(enforce_connection, conn, guard, RefusedError)
                self.assertEqual(len(logs.output), 1)
                self.assertIn(expected, logs.output[0])

    def test_refusal_closes_before_add_conn(self) -> None:
        conn = FakeQuicConnection(group=X25519)
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        guard.set_static_pin(pid("peer-quic"), 3)
        self.assertEqual(
            install_add_conn_hook(network, guard, RefusedError), 1
        )

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(conn, direction="inbound")

        run(scenario())
        self.assertTrue(conn.closed)
        self.assertEqual(conn.events, ["close"])
        self.assertEqual(network.added, [])

    def test_accept_observes_before_add_conn(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        original_add_conn = network.add_conn
        network.pin_level_at_add = None

        async def checking_add_conn(muxed_conn, direction="unknown"):
            pin = guard.pin(pid("peer-quic"), now=T0)
            network.pin_level_at_add = pin.level if pin is not None else None
            return await original_add_conn(muxed_conn, direction)

        network.add_conn = checking_add_conn
        self.assertEqual(
            install_add_conn_hook(network, guard, RefusedError), 1
        )

        async def scenario():
            result = await network.add_conn(conn, direction="outbound")
            self.assertEqual(result, "swarm-conn")

        run(scenario())
        self.assertEqual(network.pin_level_at_add, 3)
        self.assertEqual(network.added, [(conn, "outbound")])
        self.assertFalse(conn.closed)

    def test_duplicate_add_conn_observes_once(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        network = FakeSwarm()
        guard = CountingGuard(clock=lambda: T0)
        install_add_conn_hook(network, guard, RefusedError)

        async def scenario():
            await network.add_conn(conn, direction="outbound")
            await network.add_conn(conn, direction="outbound")

        run(scenario())
        pin = guard.pin(pid("peer-quic"), now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)
        self.assertEqual(guard.calls, 1)
        self.assertEqual(len(network.added), 2)

    def test_late_registered_quic_transport_is_refused_at_add_conn(
        self,
    ) -> None:
        # QUIC transport registered after install(): add_conn must still
        # observe it, so a downgrade under a live pin is refused.
        conn = FakeQuicConnection(group=X25519)
        network = FakeSwarm()
        network.transport_manager = FakeTransportManager([])
        guard = Guard(clock=lambda: T0)
        guard.set_static_pin(pid("peer-quic"), 3)
        self.assertEqual(
            install_add_conn_hook(network, guard, RefusedError), 0
        )

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(conn, direction="inbound")

        run(scenario())
        self.assertTrue(conn.closed)
        self.assertEqual(network.added, [])

    def test_late_registered_quic_transport_pins_at_add_conn(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        network = FakeSwarm()
        network.transport_manager = FakeTransportManager([])
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(network, guard, RefusedError)

        async def scenario():
            return await network.add_conn(conn, direction="outbound")

        self.assertEqual(run(scenario()), "swarm-conn")
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)
        self.assertEqual(network.added, [(conn, "outbound")])

    def test_eager_capture_reports_group_on_first_late_connection(
        self,
    ) -> None:
        # aioquic importable at install(), no QUIC transport registered yet:
        # the capture is installed eagerly, so the first QUIC connection
        # from a transport registered later reports its group.
        network = FakeSwarm()
        network.transport_manager = FakeTransportManager([])
        guard = Guard(clock=lambda: T0)
        modules = fake_aioquic_modules()
        with patch.dict(sys.modules, modules), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            install_add_conn_hook(network, guard, RefusedError)
            self.assertTrue(quic_module._capture_installed)
            handshake = modules["aioquic.tls"].Context(
                handshake_group=X25519_MLKEM768
            )
            handshake.handle_message(b"", None)
            conn = FakeQuicConnection(group=None)
            conn._quic.tls = handshake

            async def scenario():
                return await network.add_conn(conn, direction="inbound")

            self.assertEqual(run(scenario()), "swarm-conn")
        self.assertEqual(negotiated_group(conn), X25519_MLKEM768)
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)
        self.assertFalse(conn.closed)
        self.assertEqual(network.added, [(conn, "inbound")])

    def test_stdlib_only_late_registration_judges_first_connection_unobservable(
        self,
    ) -> None:
        # aioquic not importable: no capture at install(). The first QUIC
        # connection from a transport registered later is judged
        # unobservable, and add_conn then tries the capture for later ones.
        network = FakeSwarm()
        network.transport_manager = FakeTransportManager([])
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._aioquic_importable", return_value=False), patch(
            "picr_libp2p.quic._capture_installed", False
        ), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=True,
        ) as install:
            install_add_conn_hook(network, guard, RefusedError)
            install.assert_not_called()
            first = FakeQuicConnection(group=None)

            async def scenario():
                return await network.add_conn(first, direction="inbound")

            # The first connection's handshake ran with no capture, so it
            # is unobservable and accepted by default.
            self.assertEqual(run(scenario()), "swarm-conn")
        install.assert_called_once_with()
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))
        self.assertFalse(first.closed)

    def test_aioquic_importable_reflects_import(self) -> None:
        with patch.dict(sys.modules, {"aioquic": None, "aioquic.tls": None}):
            self.assertFalse(_aioquic_importable())
        with patch.dict(sys.modules, fake_aioquic_modules()):
            self.assertTrue(_aioquic_importable())

    def test_require_group_capture_refuses_without_capture(self) -> None:
        # Without capture no group is ever recorded, so the session is
        # unobservable and writes no pin.
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False):
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        conn,
                        guard,
                        RefusedError,
                        require_group_capture=True,
                    )
                )
        self.assertTrue(conn.closed)
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_require_group_capture_accepts_with_capture(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        mark_capture_participated(conn)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", True):
            outcome = run(
                enforce_connection(
                    conn,
                    guard,
                    RefusedError,
                    require_group_capture=True,
                )
            )
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertFalse(conn.closed)
        self.assertEqual(guard.pin(pid("peer-quic"), now=T0).level, 3)

    def test_default_accepts_without_capture(self) -> None:
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False):
            outcome = run(enforce_connection(conn, guard, RefusedError))
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        self.assertIn(picr.TransportUnobserved, event_kinds(outcome))
        self.assertFalse(conn.closed)

    def test_require_group_capture_add_conn_refuses_and_closes(self) -> None:
        conn = FakeQuicConnection(group=None)
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=False,
        ):
            install_add_conn_hook(
                network,
                guard,
                RefusedError,
                require_group_capture=True,
            )

            async def scenario():
                with self.assertRaises(RefusedError):
                    await network.add_conn(conn, direction="inbound")

            run(scenario())
        self.assertTrue(conn.closed)
        self.assertEqual(network.added, [])
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_repeat_install_ors_require_group_capture(self) -> None:
        # The second call's require_group_capture=True must stick even
        # though the first call left it False.
        conn = FakeQuicConnection(group=None)
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(network, guard, RefusedError)
        install_add_conn_hook(
            network, guard, RefusedError, require_group_capture=True
        )

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(conn, direction="inbound")

        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=False,
        ):
            run(scenario())
        self.assertTrue(conn.closed)
        self.assertEqual(network.added, [])

    def test_repeat_install_never_weakens_require_group_capture(self) -> None:
        conn = FakeQuicConnection(group=None)
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(
            network, guard, RefusedError, require_group_capture=True
        )
        install_add_conn_hook(network, guard, RefusedError)

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(conn, direction="inbound")

        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=False,
        ):
            run(scenario())
        self.assertTrue(conn.closed)

    def test_repeat_install_different_guard_raises_and_keeps_hook(self) -> None:
        network = FakeSwarm()
        first_guard = Guard(clock=lambda: T0)
        other_guard = Guard(clock=lambda: T0)
        install_add_conn_hook(network, first_guard, RefusedError)
        hook = network.add_conn
        with self.assertRaises(ValueError):
            install_add_conn_hook(network, other_guard, RefusedError)
        self.assertIs(network.add_conn, hook)

    def test_install_rejects_different_guard_before_wrapping_upgrader(
        self,
    ) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        network.upgrader = object()
        first_guard = Guard(clock=lambda: T0)
        other_guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules):
            first_upgrader = adapter_module.install(network, first_guard)
            hook = network.add_conn
            with self.assertRaises(ValueError):
                adapter_module.install(network, other_guard)
        self.assertIs(network.upgrader, first_upgrader)
        self.assertIs(network.add_conn, hook)

    def test_repeat_install_same_guard_observes_one_noise_session_once(self) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        class Secure:
            negotiated_security_protocol = "/noise"

            def __init__(self):
                self.closed = False

            def get_remote_peer(self):
                return pid("peer-repeat")

            async def close(self):
                self.closed = True

        conn = Secure()

        class Upgrader:
            async def upgrade_security(self, raw_conn, is_initiator, peer_id=None):
                return conn

        network.upgrader = Upgrader()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules):
            adapter_module.install(network, guard)
            adapter_module.install(network, guard)
        run(network.upgrader.upgrade_security(object(), True, pid("peer-repeat")))
        self.assertEqual(guard.stats().accepted, 1)
        self.assertEqual(guard.stats().refused, 0)

    def test_install_repeat_same_guard_combines_settings(self) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        network.upgrader = object()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules):
            adapter_module.install(network, guard)
            adapter_module.install(network, guard, require_group_capture=True)
        conn = FakeQuicConnection(group=None)

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(conn, direction="inbound")

        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=False,
        ):
            run(scenario())
        self.assertTrue(conn.closed)

    def test_install_require_group_capture_is_genuine_bool(self) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        network.upgrader = object()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules):
            with self.assertRaises(TypeError):
                adapter_module.install(
                    network, guard, require_group_capture="false"
                )

    def test_install_with_a_bad_option_leaves_the_network_alone(self) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        upgrader = object()
        network.upgrader = upgrader
        add_conn = network.add_conn
        with patch.dict(sys.modules, modules):
            with self.assertRaises(TypeError):
                adapter_module.install(
                    network, Guard(clock=lambda: T0), require_group_capture=1
                )
        self.assertIs(network.upgrader, upgrader)
        self.assertEqual(network.add_conn, add_conn)

    def test_install_refuses_what_is_not_a_swarm(self) -> None:
        modules, _ = fake_libp2p_swarm_modules()
        network = FakeSwarm()
        upgrader = object()
        network.upgrader = upgrader
        with patch.dict(sys.modules, modules):
            with self.assertRaises(TypeError):
                adapter_module.install(network, Guard(clock=lambda: T0))
        self.assertIs(network.upgrader, upgrader)

    def test_install_by_default_accepts_quic_without_group_capture(self) -> None:
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        network.upgrader = object()
        guard = Guard(clock=lambda: T0)
        with patch.dict(sys.modules, modules):
            adapter_module.install(network, guard)
        conn = FakeQuicConnection(group=None)
        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture",
            return_value=False,
        ):
            run(network.add_conn(conn, direction="inbound"))
        self.assertFalse(conn.closed)
        self.assertEqual(network.added, [(conn, "inbound")])
        self.assertEqual(guard.stats().refused, 0)

    def test_repeat_install_with_another_guard_after_the_upgrader_was_replaced(
        self,
    ) -> None:
        """The QUIC hook still names the first guard, so nothing changes."""
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        plain = object()
        network.upgrader = plain
        with patch.dict(sys.modules, modules):
            adapter_module.install(network, Guard(clock=lambda: T0))
            hook = network.add_conn
            network.upgrader = plain
            with self.assertRaises(ValueError):
                adapter_module.install(network, Guard(clock=lambda: T0))
        self.assertIs(network.upgrader, plain)
        self.assertIs(network.add_conn, hook)

    def test_repeat_install_with_another_guard_after_add_conn_was_wrapped(
        self,
    ) -> None:
        """The upgrader still names the first guard, so nothing changes."""
        modules, Swarm = fake_libp2p_swarm_modules()
        network = type("Net", (FakeSwarm, Swarm), {})()
        network.upgrader = object()
        with patch.dict(sys.modules, modules):
            first_upgrader = adapter_module.install(
                network, Guard(clock=lambda: T0)
            )
            hook = network.add_conn

            async def add_conn(muxed_conn, direction="unknown"):
                return await hook(muxed_conn, direction)

            network.add_conn = add_conn
            with self.assertRaises(ValueError):
                adapter_module.install(network, Guard(clock=lambda: T0))
        self.assertIs(network.upgrader, first_upgrader)
        self.assertIs(network.add_conn, add_conn)

    def test_enforce_require_group_capture_is_genuine_bool(self) -> None:
        conn = FakeQuicConnection()
        guard = Guard(clock=lambda: T0)
        with self.assertRaises(TypeError):
            run(
                enforce_connection(
                    conn,
                    guard,
                    RefusedError,
                    require_group_capture=1,
                )
            )

    def test_unrecognised_quic_type_warns_once_and_passes_by_default(
        self,
    ) -> None:
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(network, guard, RefusedError)
        mystery = QuicLookalike()
        other = QuicLookalike()

        async def scenario():
            await network.add_conn(mystery, direction="inbound")
            await network.add_conn(other, direction="inbound")

        with patch.object(
            quic_module, "_unrecognised_warned", set()
        ), patch.object(quic_module.logger, "warning") as warning:
            run(scenario())
        self.assertEqual(warning.call_count, 1)
        self.assertIn("QuicLookalike", warning.call_args.args[1])
        self.assertEqual(guard.stats().transport_unobserved, 2)
        self.assertEqual(
            network.added, [(mystery, "inbound"), (other, "inbound")]
        )
        self.assertFalse(mystery.closed)

    def test_unrecognised_quic_type_refused_with_require_group_capture(
        self,
    ) -> None:
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(
            network, guard, RefusedError, require_group_capture=True
        )
        mystery = QuicLookalike()

        async def scenario():
            with self.assertRaises(RefusedError):
                await network.add_conn(mystery, direction="inbound")

        with patch.object(quic_module, "_unrecognised_warned", set()):
            run(scenario())
        self.assertTrue(mystery.closed)
        self.assertEqual(network.added, [])
        self.assertEqual(guard.stats().refused, 1)
        self.assertIsNone(guard.pin(pid("peer-quic"), now=T0))

    def test_unrecognised_quic_type_is_refused_whatever_it_recorded(
        self,
    ) -> None:
        # What an update of py-libp2p can cause: the handshake ran inside the
        # capture, but the connection lost the shape that the adapter knows.
        for group in (X25519_MLKEM768, None):
            for seen_before in (False, True):
                with self.subTest(group=group, seen_before=seen_before):
                    guard = Guard(clock=lambda: T0)
                    mystery = QuicLookalike()
                    mystery._quic = FakeNativeQuic(group)
                    mystery._quic.tls.picr_capture_participated = True
                    if seen_before:
                        run(
                            enforce_connection(
                                mystery, guard, RefusedError
                            )
                        )
                        self.assertEqual(guard.stats().accepted, 1)
                    with self.assertRaises(RefusedError):
                        run(
                            enforce_connection(
                                mystery,
                                guard,
                                RefusedError,
                                require_group_capture=True,
                            )
                        )
                    self.assertTrue(mystery.closed)
                    self.assertEqual(guard.stats().accepted, 0)
                    self.assertEqual(guard.stats().refused, 1)
                    self.assertEqual(guard.export_pins(), ())

    def test_non_quic_type_name_is_not_flagged(self) -> None:
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(
            network, guard, RefusedError, require_group_capture=True
        )
        plain = PlainConnection()

        async def scenario():
            return await network.add_conn(plain, direction="inbound")

        with patch.object(
            quic_module, "_unrecognised_warned", set()
        ), patch.object(quic_module.logger, "warning") as warning:
            self.assertEqual(run(scenario()), "swarm-conn")
        warning.assert_not_called()
        self.assertFalse(plain.closed)

    def test_clock_is_sampled_before_observation_lock(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        lock_states = []

        def clock() -> int:
            lock_states.append(quic_module._observed_lock.locked())
            return T0

        guard = Guard(clock=clock)
        run(enforce_connection(conn, guard, RefusedError))
        self.assertEqual(lock_states, [False])

    def test_concurrent_duplicate_enforcement_observes_once(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        barrier = threading.Barrier(2)

        def clock() -> int:
            barrier.wait(30)
            return T0

        guard = CountingGuard(clock=clock)
        errors = []

        def enforce() -> None:
            try:
                run(enforce_connection(conn, guard, RefusedError))
            except BaseException as error:
                errors.append(error)

        threads = [threading.Thread(target=enforce) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(guard.calls, 1)
        self.assertEqual(guard.stats().accepted, 1)

    def test_memo_is_keyed_by_guard_object_not_id(self) -> None:
        # Simulate an id() collision between two guards. Keyed by id, the
        # second guard would read the first guard's memoized outcome and
        # never observe the connection. Keyed by the guard object, it does.
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        first = CountingGuard(clock=lambda: T0)
        second = CountingGuard(clock=lambda: T0)
        with patch.object(quic_module, "id", lambda obj: 4242, create=True):
            run(enforce_connection(conn, first, RefusedError))
            run(enforce_connection(conn, second, RefusedError))
        self.assertEqual(first.calls, 1)
        self.assertEqual(second.calls, 1)
        self.assertEqual(second.pin(pid("peer-quic"), now=T0).level, 3)

    def test_a_second_guard_keeps_the_memo_of_the_first(self) -> None:
        conn = FakeQuicConnection(group=X25519_MLKEM768)
        first = CountingGuard(clock=lambda: T0)
        second = CountingGuard(clock=lambda: T0)
        run(enforce_connection(conn, first, RefusedError))
        run(enforce_connection(conn, second, RefusedError))
        run(enforce_connection(conn, first, RefusedError))
        self.assertEqual(first.calls, 1)
        self.assertEqual(second.calls, 1)

    def test_the_capture_records_the_group_of_a_client_too(self) -> None:
        """On the client, KeyExchange.complete runs for the group that the
        server chose."""
        modules = fake_aioquic_modules()
        tls = modules["aioquic.tls"]

        def handle_message(self, input_data, output_buf):
            tls.KeyExchange(self.handshake_group).complete(b"")
            return "handled"

        tls.Context.handle_message = handle_message
        with patch.dict(sys.modules, modules), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            self.assertTrue(quic_module._install_aioquic_group_capture())
            context = tls.Context(X25519_MLKEM768)
            context.handle_message(b"", None)
        conn = FakeQuicConnection(group=None)
        conn._quic.tls = context
        self.assertEqual(negotiated_group(conn), X25519_MLKEM768)
        self.assertTrue(quic_module._capture_participated(conn))

    def test_an_installed_capture_gives_no_warning(self) -> None:
        with patch.dict(sys.modules, fake_aioquic_modules()), patch(
            "picr_libp2p.quic._capture_installed", False
        ):
            with self.assertNoLogs("picr_libp2p.quic", "WARNING"):
                self.assertTrue(quic_module._install_capture_or_warn())
                self.assertTrue(quic_module._install_capture_or_warn())

    def test_the_capture_says_why_it_cannot_install(self) -> None:
        missing = {"aioquic": None, "aioquic.tls": None}
        static = fake_aioquic_modules()
        respond = static["aioquic.tls"].KeyExchange.respond.__func__
        static["aioquic.tls"].KeyExchange.respond = staticmethod(respond)
        no_respond = fake_aioquic_modules()
        del no_respond["aioquic.tls"].KeyExchange.respond
        for modules, why in (
            (missing, "aioquic is not importable"),
            (static, "respond is not a classmethod"),
            (no_respond, "aioquic TLS internals changed"),
        ):
            with self.subTest(why=why):
                tls = modules["aioquic.tls"]
                handle_message = tls and tls.Context.handle_message
                with patch.dict(sys.modules, modules), patch(
                    "picr_libp2p.quic._capture_installed", False
                ):
                    with self.assertLogs("picr_libp2p.quic", "WARNING") as logs:
                        self.assertFalse(
                            quic_module._install_aioquic_group_capture()
                        )
                    self.assertFalse(quic_module._capture_installed)
                self.assertIn(why, logs.output[0])
                if tls is not None:
                    self.assertIs(tls.Context.handle_message, handle_message)

    def test_an_unverified_quic_session_is_held_to_the_pins_of_its_peer(
        self,
    ) -> None:
        """py-libp2p files the connection under peer_id, so the static pin
        of that peer has to hold."""
        guard = Guard(clock=lambda: T0)
        guard.set_static_pin(pid("peer-named"), 3)
        conn = FakeQuicConnection(peer=None, verified=False)
        conn.peer_id = pid("peer-named")
        with self.assertRaises(RefusedError) as refused:
            run(enforce_connection(conn, guard, RefusedError))
        self.assertEqual(refused.exception.peer_id, pid("peer-named"))
        self.assertTrue(conn.closed)

    def test_a_connection_without_a_peer_is_judged_as_unknown(self) -> None:
        for conn in (PlainConnection(), FakeQuicConnection(peer=None)):
            with self.subTest(connection=type(conn).__name__):
                guard = Guard(clock=lambda: T0)
                outcome = run(enforce_connection(conn, guard, RefusedError))
                self.assertTrue(outcome.events)
                self.assertEqual({e.peer for e in outcome.events}, {"unknown"})

    def test_observe_connection_takes_only_a_bool_for_group_capture(
        self,
    ) -> None:
        with self.assertRaises(TypeError):
            observe_connection(PlainConnection(), Guard(), group_capture=1)

    def test_a_draft_29_session_is_named_quic(self) -> None:
        conn = FakeQuicConnection()
        self.assertEqual(
            quic_module.protocol_id_for(conn), quic_module.QUIC_V1_PROTOCOL_ID
        )
        conn._quic._version = 0xFF00001D
        self.assertEqual(
            quic_module.protocol_id_for(conn),
            quic_module.QUIC_DRAFT29_PROTOCOL_ID,
        )

    def test_a_session_is_in_the_audit_log_once(self) -> None:
        conn = FakeQuicConnection(group=None)
        guard = Guard(clock=lambda: T0)
        with self.assertLogs("picr_libp2p.quic", "INFO") as logs:
            run(enforce_connection(conn, guard, RefusedError))
        self.assertTrue(any("picr audit" in line for line in logs.output))
        with self.assertNoLogs("picr_libp2p.quic", "INFO"):
            run(enforce_connection(conn, guard, RefusedError))

    def test_a_stricter_repeat_keeps_the_time_of_the_session(self) -> None:
        clock = [T0]
        guard = Guard(clock=lambda: clock[0])
        conn = FakeQuicConnection(group=None)
        run(enforce_connection(conn, guard, RefusedError))
        clock[0] = T0 + 50
        with self.assertLogs("picr_libp2p.quic", "INFO") as logs:
            with self.assertRaises(RefusedError) as refused:
                run(
                    enforce_connection(
                        conn, guard, RefusedError, require_group_capture=True
                    )
                )
        self.assertTrue(any("picr audit" in line for line in logs.output))
        events = refused.exception.outcome.events
        self.assertTrue(events)
        self.assertEqual({e.time for e in events}, {T0})
        # The stricter result is kept, so a third call judges nothing again.
        with self.assertNoLogs("picr_libp2p.quic", "INFO"):
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        conn, guard, RefusedError, require_group_capture=True
                    )
                )
        self.assertEqual(guard.stats().refused, 1)

    def test_a_stricter_repeat_of_a_captured_session_without_a_group(
        self,
    ) -> None:
        guard = Guard(clock=lambda: T0)
        conn = FakeQuicConnection(group=None)
        mark_capture_participated(conn)
        run(enforce_connection(conn, guard, RefusedError))
        with self.assertLogs("picr_libp2p.quic", "INFO") as logs:
            outcome = run(
                enforce_connection(
                    conn, guard, RefusedError, require_group_capture=True
                )
            )
        self.assertIn(picr.SuiteUnknown(), findings(outcome))
        self.assertTrue(any("picr audit" in line for line in logs.output))
        with self.assertNoLogs("picr_libp2p.quic", "INFO"):
            run(
                enforce_connection(
                    conn, guard, RefusedError, require_group_capture=True
                )
            )

    def test_a_stricter_repeat_of_a_session_with_a_group_judges_nothing_again(
        self,
    ) -> None:
        guard = Guard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Log),
            clock=lambda: T0,
        )
        guard.restore_pin(
            pid("peer-quic"), picr.Pin(level=3, binding=False, last_refreshed=T0)
        )
        conn = FakeQuicConnection(group=X25519)
        mark_capture_participated(conn)
        outcome = run(enforce_connection(conn, guard, RefusedError))
        self.assertIn(picr.SuiteWeakened(pinned=3, actual=0), findings(outcome))
        with self.assertNoLogs("picr_libp2p.quic", "INFO"):
            again = run(
                enforce_connection(
                    conn, guard, RefusedError, require_group_capture=True
                )
            )
        self.assertEqual(again.events, outcome.events)
        self.assertEqual(guard.stats().accepted, 1)

    def test_a_strict_refusal_of_a_webrtc_session_names_webrtc(self) -> None:
        guard = Guard(clock=lambda: T0)
        fresh = FakeWebRtcConnection(peer=pid("peer-webrtc-fresh"))
        repeat = FakeWebRtcConnection(peer=pid("peer-webrtc-repeat"))
        with self.assertLogs("picr_libp2p.refusal", "WARNING") as logs:
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        fresh, guard, RefusedError, require_group_capture=True
                    )
                )
            run(enforce_connection(repeat, guard, RefusedError))
            with self.assertRaises(RefusedError):
                run(
                    enforce_connection(
                        repeat, guard, RefusedError, require_group_capture=True
                    )
                )
        lines = [record.getMessage() for record in logs.records]
        self.assertEqual(len(lines), 3, lines)
        refused = "picr: refused session "
        # The second connection was accepted before the strict call.
        unseen = "picr: cannot see the key exchange "
        for line, message in zip(lines, (refused, unseen, refused)):
            self.assertTrue(line.startswith(message), line)
            self.assertIn(" protocol=webrtc ", line)

    def test_a_connection_is_closed_when_judging_it_fails(self) -> None:
        def broken_clock():
            raise RuntimeError("the clock is gone")

        conn = FakeQuicConnection()
        with self.assertRaisesRegex(RuntimeError, "the clock is gone"):
            run(
                enforce_connection(
                    conn, Guard(clock=broken_clock), RefusedError
                )
            )
        self.assertTrue(conn.closed)

    def test_shapes_without_the_quic_parts_are_not_quic(self) -> None:
        class BrokenTransport:
            def protocols(self):
                raise RuntimeError("closed")

        class WebTransportShell:
            pass

        self.assertFalse(quic_module.is_quic_transport(BrokenTransport()))
        self.assertFalse(
            is_quic_connection(SimpleNamespace(_transport=FakeQuicTransport()))
        )
        self.assertFalse(
            quic_module.is_webtransport_connection(WebTransportShell())
        )

    def test_a_lookalike_type_is_warned_about_once_on_first_sight(self) -> None:
        network = FakeSwarm()
        install_add_conn_hook(network, Guard(clock=lambda: T0), RefusedError)
        with patch.object(
            quic_module, "_unrecognised_warned", set()
        ), patch.object(quic_module.logger, "warning") as warning:
            run(network.add_conn(QuicLookalike(), direction="inbound"))
            self.assertEqual(warning.call_count, 1)
            run(network.add_conn(QuicLookalike(), direction="inbound"))
            run(network.add_conn(QuicLookalike(), direction="inbound"))
        self.assertEqual(warning.call_count, 1)

    def test_the_hook_takes_only_a_bool_for_group_capture(self) -> None:
        network = FakeSwarm()
        add_conn = network.add_conn
        with self.assertRaises(TypeError):
            install_add_conn_hook(
                network, Guard(), RefusedError, require_group_capture=1
            )
        self.assertEqual(network.add_conn, add_conn)

    def test_a_repeat_hook_install_with_the_same_guard_keeps_one_hook(
        self,
    ) -> None:
        network = FakeSwarm()
        guard = Guard(clock=lambda: T0)
        install_add_conn_hook(network, guard, RefusedError)
        hook = network.add_conn
        install_add_conn_hook(
            network, guard, RefusedError, require_group_capture=True
        )
        self.assertIs(network.add_conn, hook)


class ConnectionWithoutUpgraderTest(unittest.TestCase):
    """WebTransport, WebRTC and whatever a later transport brings."""

    def setUp(self) -> None:
        self.network = FakeSwarm()

    def install(self, policy=None, **options) -> Guard:
        guard = Guard(policy=policy, clock=lambda: T0)
        install_add_conn_hook(
            self.network, guard, RefusedError, **options
        )
        return guard

    def add(self, conn):
        return run(self.network.add_conn(conn, direction="inbound"))

    def assert_refused(self, conn, finding) -> None:
        added = list(self.network.added)
        with self.assertRaises(RefusedError) as refused:
            self.add(conn)
        self.assertIn(
            finding, {type(f) for f in findings(refused.exception.outcome)}
        )
        self.assertTrue(conn.closed)
        self.assertEqual(self.network.added, added)

    def test_webtransport_reports_its_group(self) -> None:
        guard = self.install()
        self.assertEqual(self.add(FakeWebTransportConnection()), "swarm-conn")
        self.assertEqual(guard.pin(pid("peer-wt"), now=T0).level, 3)
        self.assertEqual(guard.stats().transport_unobserved, 0)

        self.assert_refused(
            FakeWebTransportConnection(group=X25519), picr.SuiteWeakened
        )
        self.assertEqual(guard.pin(pid("peer-wt"), now=T0).level, 3)

    def test_webtransport_without_a_group_is_unobservable(self) -> None:
        guard = self.install()
        self.add(FakeWebTransportConnection())
        self.add(FakeWebTransportConnection(group=None))
        self.assertEqual(guard.stats().transport_unobserved, 1)
        self.assertEqual(guard.pin(pid("peer-wt"), now=T0).level, 3)

    def test_webtransport_obeys_require_group_capture(self) -> None:
        guard = self.install(require_group_capture=True)
        conn = FakeWebTransportConnection(group=None)
        self.assert_refused(conn, picr.SuiteUnknown)
        self.assertEqual(guard.stats().refused, 1)

    def test_webtransport_before_authentication_writes_no_pin(self) -> None:
        guard = self.install()
        self.add(FakeWebTransportConnection(peer=None))
        self.assertEqual(guard.export_pins(), ())
        self.assertEqual(guard.stats().accepted, 1)

    def test_webtransport_without_its_private_peer_field(self) -> None:
        # The public peer ID still selects the static pin.
        guard = self.install()
        guard.set_static_pin(pid("peer-wt"), 3)
        conn = FakeWebTransportConnection()
        del conn._remote_peer_id
        conn._quic.tls.picr_capture_participated = True
        with self.assertLogs("picr_libp2p.quic", "DEBUG") as logs:
            logging.getLogger("picr_libp2p.quic").debug("start")
            self.assert_refused(conn, picr.BelowStaticPin)
        # The group is there and not used, so it did record one.
        self.assertNotIn("recorded no TLS group", " ".join(logs.output))
        self.assertEqual(guard.export_pins(), ())

    def test_other_transports_are_unobservable(self) -> None:
        guard = self.install()
        guard.restore_pin(
            pid("peer-webrtc"),
            picr.Pin(level=3, binding=True, last_refreshed=T0),
        )
        pins = guard.export_pins()
        conn = FakeWebRtcConnection()
        self.assertEqual(self.add(conn), "swarm-conn")
        self.assertEqual(self.network.added, [(conn, "inbound")])
        # The learned record is neither read nor written.
        self.assertEqual(guard.export_pins(), pins)
        stats = guard.stats()
        self.assertEqual(stats.accepted, 1)
        self.assertEqual(stats.transport_unobserved, 1)
        self.assertEqual(stats.suite_weakened, 0)

    def test_floors_hold_on_other_transports(self) -> None:
        guard = self.install(picr.PinPolicy(global_min_pq_level=1))
        self.assert_refused(FakeWebRtcConnection(), picr.BelowGlobalFloor)
        self.assertEqual(guard.stats().refused, 1)

    def test_static_pins_hold_on_other_transports(self) -> None:
        guard = self.install()
        guard.set_static_pin(pid("peer-webrtc"), 1)
        self.assert_refused(FakeWebRtcConnection(), picr.BelowStaticPin)
        self.assertEqual(self.add(FakeWebRtcConnection(pid("other"))), "swarm-conn")

    def test_the_peer_that_the_swarm_uses_is_the_one_judged(self) -> None:
        guard = self.install()
        guard.set_static_pin(pid("peer-webrtc"), 1)
        conn = FakeWebRtcConnection()
        conn.remote_peer_id = lambda: pid("other")
        self.assert_refused(conn, picr.BelowStaticPin)

    def test_policy_can_refuse_every_unknown_suite(self) -> None:
        self.install(picr.PinPolicy(on_unknown_suite=picr.Action.Refuse))
        self.assert_refused(FakeWebRtcConnection(), picr.SuiteUnknown)

    def test_a_connection_without_a_peer_obeys_the_global_floor(self) -> None:
        guard = self.install()
        self.add(FakeWebRtcConnection(peer=None))
        self.assertEqual(guard.stats().transport_unobserved, 0)
        self.assertEqual(guard.stats().accepted, 1)

        self.network = FakeSwarm()
        self.install(picr.PinPolicy(global_min_pq_level=1))
        self.assert_refused(
            FakeWebRtcConnection(peer=None), picr.BelowGlobalFloor
        )

    def test_group_capture_is_only_required_where_it_exists(self) -> None:
        self.install(require_group_capture=True)
        with patch("picr_libp2p.quic._capture_installed", False), patch(
            "picr_libp2p.quic._install_aioquic_group_capture"
        ) as capture:
            self.assertEqual(self.add(FakeWebRtcConnection()), "swarm-conn")
            capture.assert_not_called()
            self.assert_refused(
                FakeWebTransportConnection(group=None), picr.SuiteUnknown
            )
            capture.assert_called_once_with()

    def test_the_same_connection_is_judged_once(self) -> None:
        guard = self.install(picr.PinPolicy(global_min_pq_level=1))
        refused = FakeWebRtcConnection()
        for _ in range(2):
            self.assert_refused(refused, picr.BelowGlobalFloor)
        self.assertEqual(guard.stats().refused, 1)

        self.network = FakeSwarm()
        guard = self.install()
        accepted = FakeWebRtcConnection()
        for _ in range(2):
            self.add(accepted)
        self.assertEqual(guard.stats().accepted, 1)
        self.assertEqual(len(self.network.added), 2)

    def test_upgraded_connections_are_not_judged_again(self) -> None:
        # A floor that the hook would enforce a second time, at level 0.
        policy = picr.PinPolicy(global_min_pq_level=3)
        guard = self.install(policy)
        muxed = self.upgrade(guard)
        self.assertEqual(self.add(muxed), "swarm-conn")
        self.assertEqual(guard.stats().accepted, 1)
        self.assertEqual(guard.stats().refused, 0)

    def test_connections_of_another_upgrader_are_judged(self) -> None:
        guard = self.install(picr.PinPolicy(global_min_pq_level=3))
        # Reported to another guard, which has its own policy.
        other = Guard(clock=lambda: T0)
        self.assert_refused(self.upgrade(other), picr.BelowGlobalFloor)
        self.assertEqual(guard.stats().refused, 1)
        # Secured without upgrade_security of a GuardedUpgrader.
        self.assert_refused(
            self.upgrade(guard, observed=False), picr.BelowGlobalFloor
        )
        self.assertEqual(guard.stats().refused, 2)

    def test_a_connection_that_takes_no_mark_is_judged_twice(self) -> None:
        class Muxed:
            __slots__ = ("peer_id",)

            async def close(self):
                pass

        muxed = Muxed()
        muxed.peer_id = pid("peer-noise")
        guard = self.install()
        self.add(self.upgrade(guard, muxed))
        self.assertEqual(guard.stats().accepted, 2)
        self.assertEqual(guard.stats().transport_unobserved, 1)

    def upgrade(self, guard, muxed=None, *, observed=True):
        """Take a hybrid Noise session through a GuardedUpgrader."""
        secure = SimpleNamespace(
            negotiated_security_protocol="/noise-mlkem768-hfs/0.1.0",
            get_remote_peer=lambda: pid("peer-noise"),
        )

        class Upgrader:
            async def upgrade_security(self, raw_conn, is_initiator, peer=None):
                return secure

            async def upgrade_connection(self, conn, peer_id):
                return muxed or FakeWebRtcConnection(pid("peer-noise"))

        upgrader = adapter_module.GuardedUpgrader(Upgrader(), guard)

        async def scenario():
            conn = secure
            if observed:
                conn = await upgrader.upgrade_security(
                    object(), True, pid("peer-noise")
                )
            return await upgrader.upgrade_connection(conn, pid("peer-noise"))

        return run(scenario())


class QuicLookalike:
    """Named like a QUIC connection but without the py-libp2p QUIC shape."""

    def __init__(self) -> None:
        self.closed = False

    def remote_peer_id(self):
        return pid("peer-quic")

    async def close(self):
        self.closed = True


class PlainConnection:
    # Module name without "quic", so the type is not a QUIC lookalike.
    __module__ = "plain_transport"

    def __init__(self) -> None:
        self.closed = False


def fake_libp2p_swarm_modules():
    """sys.modules entries so adapter.install() accepts a stand-in Swarm."""

    class Swarm:
        pass

    swarm_module = types.ModuleType("libp2p.network.swarm")
    swarm_module.Swarm = Swarm
    network_module = types.ModuleType("libp2p.network")
    network_module.swarm = swarm_module
    libp2p_module = types.ModuleType("libp2p")
    libp2p_module.network = network_module
    modules = {
        "libp2p": libp2p_module,
        "libp2p.network": network_module,
        "libp2p.network.swarm": swarm_module,
    }
    return modules, Swarm


if __name__ == "__main__":
    unittest.main()
