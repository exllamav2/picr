"""The warning for a refused session."""

import logging
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import DowngradeGuard
from picr_libp2p.refusal import MAX_PEERS, PERIOD_SECONDS
from peer_ids import pid

HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
T0 = 1_000_000
LOGGER = "picr_libp2p.refusal"


class RefusalLineTest(unittest.TestCase):
    def make_guard(self, **options) -> DowngradeGuard:
        self.seconds = 0.0
        guard = DowngradeGuard(clock=lambda: T0, **options)
        guard._refusals.clock = lambda: self.seconds
        return guard

    def lines(self, action) -> list:
        """The refusal lines that action writes."""
        with self.assertLogs(LOGGER, "DEBUG") as logs:
            logging.getLogger(LOGGER).debug("start")
            action()
        for record in logs.records[1:]:
            self.assertEqual(record.levelno, logging.WARNING)
        return [record.getMessage() for record in logs.records[1:]]

    def observe(self, guard: DowngradeGuard, peer: str, protocol: str):
        return guard.after_handshake(peer, protocol, True, False, now=T0)

    def refuse(self, guard: DowngradeGuard, peer: str) -> list:
        """One refused Noise session of a peer with a static pin."""

        def action() -> None:
            guard.set_static_pin(peer, 3)
            out = self.observe(guard, peer, NOISE)
            self.assertEqual(out.verdict, picr.Verdict.Refuse)

        return self.lines(action)

    def test_the_line_names_peer_protocol_reason_and_advice(self) -> None:
        guard = self.make_guard()
        self.observe(guard, pid("peer"), HYBRID)

        lines = self.lines(lambda: self.observe(guard, pid("peer"), NOISE))

        self.assertEqual(
            lines,
            [
                f"picr: refused session peer={pid('peer')} protocol=/noise "
                'reason="level 0 is below the learned pin 3" '
                'advice="if the peer changed on purpose, call reset(peer)" '
                "left_out=0"
            ],
        )

    def test_an_accepted_session_writes_nothing(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(on_weakened=picr.Action.Log))
        self.observe(guard, pid("peer"), HYBRID)
        self.assertEqual(
            self.lines(lambda: self.observe(guard, pid("peer"), NOISE)), []
        )

    def test_the_advice_fits_the_reason(self) -> None:
        floor = picr.PinPolicy(global_min_pq_level=1)
        guard = self.make_guard(policy=floor)
        [line] = self.lines(lambda: self.observe(guard, pid("new"), NOISE))
        self.assertIn('reason="level 0 is below the global floor 1"', line)
        self.assertIn('advice="a reset does not help against the global floor"', line)

        # A reset would remove the learned pin, and the static pin would
        # still refuse.
        guard = self.make_guard()
        self.observe(guard, pid("peer"), HYBRID)
        [line] = self.refuse(guard, pid("peer"))
        self.assertIn("is below the static pin 3; level 0 is below the learned pin 3", line)
        self.assertIn('advice="a reset does not help against a static pin"', line)

        unknown = picr.PinPolicy(on_unknown_suite=picr.Action.Refuse)
        guard = self.make_guard(policy=unknown)
        [line] = self.lines(
            lambda: self.observe(guard, pid("peer"), "/future/1.0.0")
        )
        self.assertIn('reason="the suite is unknown"', line)
        self.assertIn("a reset does not help: the policy refuses unknown suites", line)

    def test_a_transport_that_cannot_report_its_key_exchange(self) -> None:
        guard = self.make_guard()
        guard.set_static_pin(pid("peer"), 1)
        [line] = self.lines(
            lambda: guard.after_unobservable_handshake(pid("peer"), True, now=T0)
        )
        self.assertIn(" protocol=native ", line)
        self.assertIn(
            'reason="level 0 is below the static pin 1 '
            '(the transport cannot report its key exchange)"',
            line,
        )

    def test_one_line_per_peer_in_ten_minutes(self) -> None:
        guard = self.make_guard()
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)
        self.assertEqual(self.refuse(guard, pid("peer")), [])
        self.seconds = PERIOD_SECONDS - 1
        self.assertEqual(self.refuse(guard, pid("peer")), [])
        self.seconds = PERIOD_SECONDS
        [line] = self.refuse(guard, pid("peer"))
        self.assertTrue(line.endswith(" left_out=2"), line)

    def test_a_reset_allows_the_next_line(self) -> None:
        guard = self.make_guard()
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)
        # Also when the reset had no learned record to remove, and when it
        # names the peer in another form.
        self.assertIsNone(guard.reset(pid("peer"), now=T0))
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)

    def test_lines_for_at_most_a_hundred_peers(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=1))

        def connect(names) -> list:
            return self.lines(
                lambda: [self.observe(guard, pid(name), NOISE) for name in names]
            )

        self.assertEqual(
            len(connect(f"peer-{i}" for i in range(MAX_PEERS + 3))), MAX_PEERS
        )
        self.seconds = PERIOD_SECONDS
        [line] = connect(["late"])
        self.assertTrue(line.endswith(" left_out=3"), line)

    def test_the_line_is_written_without_the_locks(self) -> None:
        guard = self.make_guard()
        free = []

        class Probe(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                for lock in (guard._lock, guard._refusals._lock):
                    free.append(lock.acquire(blocking=False))
                    if free[-1]:
                        lock.release()

        logger = logging.getLogger(LOGGER)
        probe = Probe()
        logger.addHandler(probe)
        self.addCleanup(logger.removeHandler, probe)
        guard.set_static_pin(pid("peer"), 3)
        self.observe(guard, pid("peer"), NOISE)
        self.assertEqual(free, [True, True])

    def test_no_value_can_start_a_new_line(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=1))
        [line] = self.lines(
            lambda: guard.after_unobservable_handshake("no\npicr: x", False, now=T0)
        )
        self.assertNotIn("\n", line)
        self.assertIn(r'peer="no\npicr: x"', line)


if __name__ == "__main__":
    unittest.main()
