"""The warnings for a refused session and for an accepted weaker one."""

import logging
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import (
    Guard,
    GuardStats,
    OfferVerificationError,
    RefusedError,
)
from picr_libp2p.negotiation import (
    NegotiationError,
    NegotiationErrorKind,
    NegotiationSession,
)
from picr_libp2p.quic import _transport_name
from picr_libp2p.refusal import MAX_PEERS, PERIOD_SECONDS
from peer_ids import pid
from proofs import HYBRID_PROOF

HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
T0 = 1_000_000
LOGGER = "picr_libp2p.refusal"


def refused(*findings) -> RefusedError:
    """The error for a session with these findings and actions."""
    events = [
        picr.AuditEvent(pid("peer"), T0, None, False, picr.FindingEvent(*each))
        for each in findings
    ]
    outcome = picr.Outcome(picr.Verdict.Refuse, events)
    return RefusedError(pid("peer"), NOISE, outcome)


class RefusedErrorTest(unittest.TestCase):
    def test_the_text_is_the_one_of_all_four_languages(self) -> None:
        refuse, log = picr.Action.Refuse, picr.Action.Log
        weakened = picr.SuiteWeakened(pinned=3, actual=0)
        for findings, reason in (
            (
                [(weakened, refuse)],
                "level 0 is below the learned pin 3 [SuiteWeakened]",
            ),
            # A finding that the policy only logs did not refuse the session.
            (
                [
                    (picr.SuiteUnknown(), log),
                    (picr.BelowGlobalFloor(floor=1, actual=0), refuse),
                    (weakened, refuse),
                    (picr.BindingLost(), log),
                ],
                "level 0 is below the global floor 1 (the suite is unknown); "
                "level 0 is below the learned pin 3 (the suite is unknown) "
                "[BelowGlobalFloor, SuiteWeakened]",
            ),
            (
                [(picr.SuiteUnknown(), refuse)],
                "the suite is unknown [SuiteUnknown]",
            ),
            # Only a logged unknown suite says that the suite is unknown.
            (
                [
                    (weakened, log),
                    (picr.BelowGlobalFloor(floor=1, actual=0), refuse),
                ],
                "level 0 is below the global floor 1 [BelowGlobalFloor]",
            ),
        ):
            self.assertEqual(
                str(refused(*findings)),
                f"picr pin store refused session with {pid('peer')} "
                f"negotiated as /noise: {reason}",
            )

    def test_find_follows_the_chain_of_a_traceback(self) -> None:
        error = refused((picr.SuiteUnknown(), picr.Action.Refuse))
        other = ValueError("no refusal")

        def raised(cause=None, context=None, hidden=False) -> Exception:
            try:
                try:
                    raise context or other
                except Exception:
                    if cause is not None or hidden:
                        raise RuntimeError from cause
                    raise RuntimeError
            except RuntimeError as wrapped:
                return wrapped

        second = refused((picr.BindingLost(), picr.Action.Refuse))
        collected = RuntimeError("one error for each address")
        collected.errors = [other, raised(cause=error), second]
        cycle = RuntimeError()
        cycle.__cause__ = cycle
        for found in (
            error,
            raised(cause=error),
            raised(context=error),
            raised(cause=raised(context=error)),
            ExceptionGroup("group", [other, raised(cause=error), second]),
            raised(cause=collected),
        ):
            self.assertIs(RefusedError.find(found), error)
            self.assertIsNone(NegotiationError.find(found))
            self.assertIsNone(OfferVerificationError.find(found))
        for missing in (
            None,
            other,
            cycle,
            ExceptionGroup("group", [other]),
            # A traceback does not show the refusal here. It belongs to
            # something that the program has already handled.
            raised(context=error, hidden=True),
            raised(cause=other, context=error),
        ):
            self.assertIsNone(RefusedError.find(missing))


class RefusalLineTest(unittest.TestCase):
    def make_guard(self, **options) -> Guard:
        self.seconds = 0.0
        guard = Guard(clock=lambda: T0, **options)
        guard._refusals.clock = guard._weaker.clock = lambda: self.seconds
        return guard

    def lines(self, action) -> list:
        """The lines that action writes."""
        with self.assertLogs(LOGGER, "DEBUG") as logs:
            logging.getLogger(LOGGER).debug("start")
            action()
        for record in logs.records[1:]:
            self.assertEqual(record.levelno, logging.WARNING)
        return [record.getMessage() for record in logs.records[1:]]

    def observe(self, guard: Guard, peer: str, protocol: str):
        return guard.after_handshake(
            peer, protocol, authenticated=True, binding=None, now=T0
        )

    def refuse(self, guard: Guard, peer: str) -> list:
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

    def test_a_session_that_does_not_prove_its_peer(self) -> None:
        unproven = "(the connection does not prove who the peer is)"
        below = "level 0 is below the"
        remove = (
            "leave out security protocols that do not prove who the peer is, "
            "such as plaintext"
        )
        refused = "refused session"
        for policy, static_level, message, reason, advice in (
            # A reset would let the next attacker in.
            (
                picr.PinPolicy(on_binding_lost=picr.Action.Refuse),
                None,
                refused,
                f"{below} learned pin 3 {unproven}; the session has no "
                "binding, but earlier sessions had one",
                remove,
            ),
            (
                picr.PinPolicy.report_only(),
                None,
                "weaker session accepted",
                f"{below} learned pin 3 {unproven}",
                "the default policy would refuse this session",
            ),
            (
                picr.PinPolicy.report_only(),
                3,
                refused,
                f"{below} static pin 3 {unproven}",
                "a reset does not help against a static pin",
            ),
            # What ran is below the floor, whoever the peer is.
            (
                picr.PinPolicy(
                    global_min_pq_level=1, on_weakened=picr.Action.Log
                ),
                None,
                refused,
                f"{below} global floor 1 (the suite is unknown)",
                "a reset does not help against the global floor",
            ),
        ):
            guard = self.make_guard(policy=policy)
            guard.restore_pin(pid("peer"), picr.Pin(3, True, T0))
            if static_level is not None:
                guard.set_static_pin(pid("peer"), static_level)
            self.assertEqual(
                self.lines(
                    lambda: guard.after_handshake(
                        pid("peer"),
                        "/plaintext/2.0.0",
                        authenticated=False,
                        binding=None,
                    )
                ),
                [
                    f"picr: {message} peer={pid('peer')} "
                    f'protocol=/plaintext/2.0.0 reason="{reason}" '
                    f'advice="{advice}" left_out=0'
                ],
            )

    def test_a_lost_binding_of_an_unproven_peer_is_no_reason_to_reset(
        self,
    ) -> None:
        guard = self.make_guard(
            policy=picr.PinPolicy(on_binding_lost=picr.Action.Refuse)
        )
        # A pin with a binding and level 0: only the binding is missing.
        guard.restore_pin(pid("peer"), picr.Pin(0, True, T0))
        [line] = self.lines(
            lambda: guard.after_handshake(
                pid("peer"),
                "/plaintext/2.0.0",
                authenticated=False,
                binding=None,
            )
        )
        self.assertIn('advice="leave out security protocols that', line)

    def test_an_accepted_session_below_the_learned_pin(self) -> None:
        for protocol, reason in (
            (NOISE, "level 0 is below the learned pin 3"),
            (
                "/future/1.0.0",
                "level 0 is below the learned pin 3 (the suite is unknown)",
            ),
        ):
            guard = self.make_guard(policy=picr.PinPolicy.report_only())
            # The session loses the binding too. That is not in the line.
            guard.restore_pin(pid("peer"), picr.Pin(3, True, T0))
            self.assertEqual(
                self.lines(lambda: self.observe(guard, pid("peer"), protocol)),
                [
                    f"picr: weaker session accepted peer={pid('peer')} "
                    f'protocol={protocol} reason="{reason}" '
                    'advice="the default policy would refuse this session" '
                    "left_out=0"
                ],
            )
            self.assertEqual(guard.stats().accepted, 1)

    def test_other_accepted_sessions_write_nothing(self) -> None:
        policy = picr.PinPolicy(on_weakened=picr.Action.Log, max_age=10)
        bound = picr.Pin(3, True, T0)
        expired = picr.Pin(3, True, T0 - 10)
        for name, pin, protocol, counters in (
            ("first contact", None, NOISE, {}),
            ("lost binding", bound, HYBRID, {"binding_lost": 1}),
            ("unknown suite", None, "/future/1.0.0", {"suite_unknown": 1}),
            (
                "expired pin",
                expired,
                NOISE,
                {"post_expiry_below_prior": 1, "post_expiry_binding_lost": 1},
            ),
        ):
            with self.subTest(name):
                guard = self.make_guard(policy=policy)
                if pin is not None:
                    self.assertTrue(guard.restore_pin(pid("peer"), pin))
                self.assertEqual(
                    self.lines(
                        lambda: self.observe(guard, pid("peer"), protocol)
                    ),
                    [],
                )
                # The counters show that the session had the finding.
                self.assertEqual(
                    guard.stats(), GuardStats(accepted=1, **counters)
                )

    def test_weaker_sessions_have_limits_of_their_own(self) -> None:
        # Lines about accepted sessions must never use up the line of a
        # refusal. The policy refuses an unknown suite here and only logs
        # the lower level.
        def make_guard() -> Guard:
            return self.make_guard(
                policy=picr.PinPolicy(
                    on_weakened=picr.Action.Log,
                    on_unknown_suite=picr.Action.Refuse,
                )
            )

        def weaker(guard: Guard, name: str) -> list:
            guard.restore_pin(pid(name), picr.Pin(3, False, T0))
            return self.lines(lambda: self.observe(guard, pid(name), NOISE))

        def refused(guard: Guard, name: str) -> list:
            return self.lines(
                lambda: self.observe(guard, pid(name), "/future/1.0.0")
            )

        guard = make_guard()
        for left_out in (0, 2):
            for connect, message in (
                (weaker, "picr: weaker session accepted "),
                (refused, "picr: refused session "),
            ):
                [line] = connect(guard, "peer")
                self.assertTrue(line.startswith(message), line)
                self.assertTrue(line.endswith(f" left_out={left_out}"), line)
                self.assertEqual(connect(guard, "peer"), [])
                self.assertEqual(connect(guard, "peer"), [])
            guard.reset(pid("peer"), now=T0)

        for first, second in ((weaker, refused), (refused, weaker)):
            guard = make_guard()
            lines = [first(guard, f"peer-{i}") for i in range(MAX_PEERS + 1)]
            self.assertEqual(len(sum(lines, [])), MAX_PEERS)
            [line] = second(guard, "late")
            self.assertTrue(line.endswith(" left_out=0"), line)

    def assert_says(self, line: str, reason: str, advice: str) -> None:
        self.assertIn(f' reason="{reason}" advice="{advice}" ', line)

    def test_the_advice_fits_the_reason(self) -> None:
        floor = picr.PinPolicy(global_min_pq_level=1)
        guard = self.make_guard(policy=floor)
        [line] = self.lines(lambda: self.observe(guard, pid("new"), NOISE))
        self.assert_says(
            line,
            "level 0 is below the global floor 1",
            "a reset does not help against the global floor",
        )

        # Every finding is a reason. The advice is for the one that holds
        # even if the others are solved.
        guard = self.make_guard(policy=floor)
        self.observe(guard, pid("peer"), HYBRID)
        [line] = self.refuse(guard, pid("peer"))
        self.assert_says(
            line,
            "level 0 is below the global floor 1; "
            "level 0 is below the static pin 3; "
            "level 0 is below the learned pin 3",
            "a reset does not help against a static pin",
        )

        unknown = picr.PinPolicy(on_unknown_suite=picr.Action.Refuse)
        guard = self.make_guard(policy=unknown)
        [line] = self.lines(
            lambda: self.observe(guard, pid("peer"), "/future/1.0.0")
        )
        self.assert_says(
            line,
            "the suite is unknown",
            "a reset does not help: the policy refuses unknown suites",
        )

        strict = picr.PinPolicy(on_binding_lost=picr.Action.Refuse)
        guard = self.make_guard(policy=strict)
        guard.after_handshake(
            pid("peer"),
            HYBRID,
            authenticated=True,
            binding=HYBRID_PROOF,
            now=T0,
        )
        [line] = self.lines(lambda: self.observe(guard, pid("peer"), HYBRID))
        self.assert_says(
            line,
            "the session has no binding, but earlier sessions had one",
            "if the peer changed on purpose, call reset(peer)",
        )

    def test_an_unknown_suite_is_no_reason_to_reset(self) -> None:
        # The peer may use a suite that this registry does not have yet. A
        # reset would give up its pin.
        guard = self.make_guard()
        self.observe(guard, pid("peer"), HYBRID)
        [line] = self.lines(
            lambda: self.observe(guard, pid("peer"), "/future/1.0.0")
        )
        self.assert_says(
            line,
            "level 0 is below the learned pin 3 (the suite is unknown)",
            "add the suite to the registry if it is strong enough",
        )

        guard.reset(pid("peer"), now=T0)
        guard.set_static_pin(pid("peer"), 3)
        [line] = self.lines(
            lambda: self.observe(guard, pid("peer"), "/future/1.0.0")
        )
        self.assert_says(
            line,
            "level 0 is below the static pin 3 (the suite is unknown)",
            "a reset does not help against a static pin",
        )

    def test_a_transport_that_cannot_report_its_key_exchange(self) -> None:
        for transport, name in ((None, "native"), ("webrtc", "webrtc")):
            with self.subTest(name):
                guard = self.make_guard()
                guard.set_static_pin(pid("peer"), 1)
                [line] = self.lines(
                    lambda: guard.after_unobservable_handshake(
                        pid("peer"),
                        authenticated=True,
                        now=T0,
                        transport=transport,
                    )
                )
                self.assertIn(f" protocol={name} ", line)
                self.assert_says(
                    line,
                    "level 0 is below the static pin 1 "
                    "(the transport cannot report its key exchange)",
                    "a reset does not help against a static pin",
                )
        unknown = picr.PinPolicy(on_unknown_suite=picr.Action.Refuse)
        guard = self.make_guard(policy=unknown)
        [line] = self.lines(
            lambda: guard.after_unobservable_handshake(
                pid("peer"), authenticated=True, now=T0
            )
        )
        self.assert_says(
            line,
            "the suite is unknown "
            "(the transport cannot report its key exchange)",
            "a reset does not help: the policy refuses unknown suites",
        )

    def test_a_transport_key_is_named_without_its_slash(self) -> None:
        refusing = self.make_guard(
            policy=picr.PinPolicy(global_min_pq_level=1)
        )
        accepting = self.make_guard()
        for protocol in ("/quic-v1", "/quic", "/webtransport"):
            for guard in (refusing, accepting):
                [line] = self.lines(
                    lambda: self.observe(guard, pid(protocol), protocol)
                )
                self.assertIn(f" protocol={protocol[1:]} ", line)

    def test_a_connection_is_named_by_its_address(self) -> None:
        def connection(*names: str) -> object:
            address = SimpleNamespace(
                protocols=lambda: [SimpleNamespace(name=name) for name in names]
            )
            return SimpleNamespace(get_transport_addresses=lambda: [address])

        for names, expected in (
            (("ip4", "udp", "quic-v1"), "quic-v1"),
            (("ip4", "udp", "quic"), "quic"),
            (("ip4", "udp", "quic-v1", "webtransport"), "webtransport"),
            (("ip4", "udp", "webrtc-direct"), "webrtc-direct"),
            (("ip4", "tcp", "p2p-circuit", "webrtc"), "webrtc"),
            (("ip4", "tcp"), "native"),
        ):
            with self.subTest(names):
                self.assertEqual(_transport_name(connection(*names)), expected)

        # Without an address, the type of the connection has to do.
        class QUICConnection:
            def get_transport_addresses(self):
                raise RuntimeError("closed")

        self.assertEqual(_transport_name(QUICConnection()), "quic-v1")
        self.assertEqual(_transport_name(object()), "native")

    def test_a_refused_negotiation_check_has_its_own_message(self) -> None:
        guard = self.make_guard()
        for kind, advice in (
            (
                NegotiationErrorKind.Absent,
                "update the peer or do not require the check",
            ),
            (
                NegotiationErrorKind.NoCommonProtocol,
                "a reset does not help against a refused negotiation check",
            ),
        ):
            session = NegotiationSession(
                peer_id=pid(kind.value),
                role="dialer",
                own=(NOISE,),
                ran=NOISE,
            )
            error = NegotiationError(kind, session)
            [line] = self.lines(lambda: guard._refused_negotiation(error))
            self.assertEqual(
                line,
                "picr: refused negotiation check "
                f"peer={pid(kind.value)} protocol=/noise "
                f'reason="{error.reason}" advice="{advice}" left_out=0',
            )
        self.assertEqual(guard.stats().negotiation_refused, 2)

    def test_a_broken_logging_setup_changes_nothing(self) -> None:
        guard = self.make_guard()
        guard.set_static_pin(pid("peer"), 3)

        def broken(record: logging.LogRecord) -> bool:
            raise RuntimeError("the log is gone")

        logger = logging.getLogger(LOGGER)
        logger.addFilter(broken)
        self.addCleanup(logger.removeFilter, broken)

        out = self.observe(guard, pid("peer"), NOISE)

        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertEqual(guard.stats().refused, 1)

        out = self.observe(guard, pid("other"), "/tls/1.0.0")

        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(guard.stats().accepted, 1)

    def test_a_full_store_is_logged_once_in_an_hour(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(capacity=1))
        guard._store_full.clock = lambda: self.seconds
        line = (
            'picr: pin store is full pins=1 advice="new peers get no pin: '
            'raise the capacity of the pin policy"'
        )

        def connect(*names) -> list:
            return self.lines(
                lambda: [self.observe(guard, pid(n), HYBRID) for n in names]
            )

        self.assertEqual(connect("first"), [])
        self.assertEqual(connect("second"), [line])
        self.seconds = 3599
        self.assertEqual(connect("third"), [])
        self.seconds = 3600
        self.assertEqual(connect("fourth"), [line])

    def test_the_hour_of_a_full_store_starts_at_the_last_line(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(capacity=1))
        guard._store_full.clock = lambda: self.seconds
        # A monotonic clock does not start at 0.
        self.seconds = 5000.0

        def connect(name: str) -> int:
            return len(self.lines(lambda: self.observe(guard, pid(name), HYBRID)))

        self.assertEqual(connect("first"), 0)
        self.assertEqual(connect("second"), 1)
        self.seconds += 3599
        self.assertEqual(connect("third"), 0)
        self.seconds += 1
        self.assertEqual(connect("fourth"), 1)

    @staticmethod
    def unseen(protocol: str) -> str:
        """The line about a key exchange that the guard cannot see."""
        return (
            f"picr: cannot see the key exchange protocol={protocol} "
            'advice="no learned pin is made or checked for such sessions, '
            "see 'What the guard sees' in the README\""
        )

    def test_an_unseen_key_exchange(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy.report_only())
        guard.restore_pin(pid("pinned"), picr.Pin(3, True, T0))
        guard.set_static_pin(pid("named"), 1)

        # A refused session has a line of its own, and does not use up this
        # one.
        [line] = self.lines(
            lambda: self.observe(guard, pid("named"), "/tls/1.0.0")
        )
        self.assertTrue(line.startswith("picr: refused session "), line)

        self.assertEqual(
            self.lines(
                lambda: self.observe(guard, pid("pinned"), "/tls/1.0.0")
            ),
            [self.unseen("/tls/1.0.0")],
        )
        self.assertEqual(
            guard.stats(),
            GuardStats(
                accepted=1,
                refused=1,
                below_static_pin=1,
                suite_unknown=2,
                transport_unobserved=2,
            ),
        )

    def test_an_unseen_key_exchange_once_for_each_protocol(self) -> None:
        # The line is about the installation and not about a peer. The host
        # chooses the names of the protocols, so their number has a limit.
        guard = self.make_guard()

        def connect(name: str) -> list:
            return self.lines(
                lambda: guard.after_unobservable_handshake(
                    pid("peer"), authenticated=True, now=T0, transport=name
                )
            )

        for i in range(20):
            name = f"/private/{i}"
            expected = [self.unseen(name)] if i < 16 else []
            self.assertEqual(connect(name), expected)
            self.assertEqual(connect(name), [])
        self.assertEqual(connect("/private/0"), [])

    def test_one_line_per_peer_in_ten_minutes(self) -> None:
        self.assertEqual(PERIOD_SECONDS, 600)
        guard = self.make_guard()
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)
        self.assertEqual(self.refuse(guard, pid("peer")), [])
        self.seconds = PERIOD_SECONDS - 1
        self.assertEqual(self.refuse(guard, pid("peer")), [])
        self.seconds = PERIOD_SECONDS
        [line] = self.refuse(guard, pid("peer"))
        self.assertTrue(line.endswith(" left_out=2"), line)
        self.seconds = 2 * PERIOD_SECONDS
        [line] = self.refuse(guard, pid("peer"))
        self.assertTrue(line.endswith(" left_out=0"), line)

    def test_the_ten_minutes_count_from_the_line(self) -> None:
        guard = self.make_guard()
        self.seconds = 5_000.0
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)
        self.seconds += PERIOD_SECONDS - 1
        self.assertEqual(self.refuse(guard, pid("peer")), [])

    def test_a_reset_allows_the_next_line(self) -> None:
        guard = self.make_guard()
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)
        # Also when the reset had no learned record to remove, and when it
        # names the peer in another form.
        self.assertIsNone(guard.reset(pid("peer"), now=T0))
        self.assertEqual(len(self.refuse(guard, pid("peer"))), 1)

    def test_lines_for_at_most_a_hundred_peers(self) -> None:
        self.assertEqual(MAX_PEERS, 100)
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

    def test_a_peer_below_its_static_pin_always_gets_its_line(self) -> None:
        # Identities cost nothing, so strangers can use up the lines. They
        # must not hide the downgrade of a peer that the operator has named.
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=1))
        self.lines(
            lambda: [
                self.observe(guard, pid(f"peer-{i}"), NOISE)
                for i in range(MAX_PEERS)
            ]
        )
        self.assertEqual(
            self.lines(lambda: self.observe(guard, pid("new"), NOISE)), []
        )

        [line] = self.refuse(guard, pid("named"))

        self.assertIn(f"peer={pid('named')} ", line)
        self.assertTrue(line.endswith(" left_out=1"), line)
        # Still at most one line in ten minutes.
        self.assertEqual(self.refuse(guard, pid("named")), [])

    def test_the_line_is_written_without_the_locks(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy.report_only())
        free = []

        class Probe(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                logs = (guard, guard._refusals, guard._weaker, guard._unseen)
                for log in logs:
                    free.append(log._lock.acquire(blocking=False))
                    if free[-1]:
                        log._lock.release()

        logger = logging.getLogger(LOGGER)
        probe = Probe()
        logger.addHandler(probe)
        self.addCleanup(logger.removeHandler, probe)
        guard.restore_pin(pid("peer"), picr.Pin(3, False, T0))
        self.observe(guard, pid("peer"), NOISE)
        self.assertEqual(free, [True] * 4)
        self.observe(guard, pid("peer"), "/tls/1.0.0")
        self.assertEqual(free, [True] * 8)
        guard.set_static_pin(pid("peer"), 3)
        self.observe(guard, pid("peer"), NOISE)
        self.assertEqual(free, [True] * 12)

    def test_no_value_can_start_a_new_line(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=1))
        [line] = self.lines(
            lambda: guard.after_unobservable_handshake(
                "no\npicr: x", authenticated=False, now=T0
            )
        )
        self.assertNotIn("\n", line)
        self.assertIn(r'peer="no\npicr: x"', line)

        [line] = self.lines(
            lambda: self.make_guard().after_unobservable_handshake(
                pid("peer"),
                authenticated=True,
                now=T0,
                transport="no\npicr: x",
            )
        )
        self.assertNotIn("\n", line)
        self.assertIn(r' protocol="no\npicr: x" ', line)


if __name__ == "__main__":
    unittest.main()
