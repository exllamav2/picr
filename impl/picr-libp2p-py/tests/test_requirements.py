"""Tests for requirements that spec/requirements.md lists without another
test."""

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import Guard, GuardedUpgrader, RefusedError
from peer_ids import pid

T0 = 1_000_000


class SecureConn:
    """Just enough of py-libp2p's ISecureConn for the upgrader."""

    def __init__(self, protocol: str, peer: str) -> None:
        self.negotiated_security_protocol = protocol
        self._peer = peer
        self.closed = False

    def get_remote_peer(self) -> str:
        return self._peer

    async def close(self) -> None:
        self.closed = True


class Upgrader:
    """Just enough of py-libp2p's TransportUpgrader for the guard."""

    def __init__(self, conn: SecureConn) -> None:
        self.conn = conn

    async def upgrade_security(
        self, raw_conn: object, is_initiator: bool, peer_id: object = None
    ) -> SecureConn:
        return self.conn


class AuditEvents(unittest.TestCase):
    def test_the_events_are_logged_before_the_refusal(self) -> None:
        """draft-v0.2 §7.6: the host processes the audit events of observe
        before it acts on the verdict."""
        peer = pid("peer-audit")
        guard = Guard(clock=lambda: T0)
        guard.store.restore(
            peer, picr.Pin(level=3, binding=False, last_refreshed=T0 - 10)
        )
        conn = SecureConn("/noise", peer)
        wrapped = GuardedUpgrader(Upgrader(conn), guard)
        with self.assertLogs("picr_libp2p.adapter", "INFO") as logs:
            with self.assertRaises(RefusedError) as refused:
                asyncio.run(wrapped.upgrade_security(object(), True, peer))
        events = refused.exception.outcome.events
        self.assertTrue(events)
        lines = [line for line in logs.output if "picr audit" in line]
        self.assertEqual(len(lines), len(events))
        self.assertTrue(conn.closed)


if __name__ == "__main__":
    unittest.main()
