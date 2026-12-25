"""Unit tests for Guard: picr only, no py-libp2p needed.

Import layout follows impl/picr-py/tests/common.py: sys.path picks up
the picr package from the sibling impl/picr-py directory, and
picr_libp2p from this package's root.
"""

import sys
import threading
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import (
    DEFAULT_PROTOCOL_SUITES,
    DialAdvice,
    Guard,
    GuardStats,
)
from peer_ids import pid
from proofs import HYBRID_PROOF, NOISE_PROOF

HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
TLS = "/tls/1.0.0"
X25519 = 0x001D
X25519_MLKEM768 = 0x11EC

T0 = 1_000_000


def findings(outcome):
    return [
        e.kind.finding
        for e in outcome.events
        if isinstance(e.kind, picr.FindingEvent)
    ]


class GuardTest(unittest.TestCase):
    def make_guard(self, **kwargs) -> Guard:
        return Guard(clock=lambda: T0, **kwargs)

    def test_strip_scenario(self) -> None:
        """Hybrid bound session first, then plain unbound /noise: the
        strip case. With the explicit measurement opt-out, the second
        session reports SuiteWeakened and BindingLost."""
        guard = self.make_guard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Log)
        )
        peer = pid("peer-strip")

        out = guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(findings(out), [])
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)
        self.assertTrue(pin.binding)

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.SuiteWeakened, kinds)
        self.assertIn(picr.BindingLost, kinds)
        weakened = next(
            f for f in findings(out) if isinstance(f, picr.SuiteWeakened)
        )
        self.assertEqual(weakened.pinned, 3)
        self.assertEqual(weakened.actual, 0)

    def test_honest_bound_classical_no_finding(self) -> None:
        """On first contact a bound, verified session on a classical
        suite is not a finding: there is no level to fall below. It sets
        the binding latch, so a later unbound session reports BindingLost
        but not SuiteWeakened."""
        guard = self.make_guard()
        peer = pid("peer-bound")

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=NOISE_PROOF, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(findings(out), [])
        self.assertTrue(
            any(isinstance(e.kind, picr.BindingPinned) for e in out.events)
        )
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 0)
        self.assertTrue(pin.binding)

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.BindingLost, kinds)
        self.assertNotIn(picr.SuiteWeakened, kinds)

    def test_unknown_protocol_id(self) -> None:
        """A negotiated security protocol the mapping does not know is
        an unknown suite: level 0, SuiteUnknown."""
        guard = self.make_guard()
        out = guard.after_handshake(
            pid("peer-unknown"),
            "/future-sec/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.SuiteUnknown, kinds)

    def test_unknown_protocol_not_evidence(self) -> None:
        """An unknown suite never raises a pin."""
        guard = self.make_guard()
        peer = pid("peer-unknown2")
        guard.after_handshake(
            peer, "/future-sec/1.0", authenticated=True, binding=None, now=T0
        )
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_unsettled_hybrid_noise_ids_are_unknown(self) -> None:
        """The 0.2.0 and 0.3.0 draft ids receive no suite credit until
        the draft and id settle, even though they still authenticate
        identity in the adapter."""
        guard = self.make_guard()
        for version in ("0.2.0", "0.3.0"):
            peer = pid(f"peer-draft-{version}")
            protocol = f"/noise-mlkem768-hfs/{version}"
            out = guard.after_handshake(
                peer, protocol, authenticated=True, binding=None, now=T0
            )
            kinds = {type(f) for f in findings(out)}
            self.assertIn(picr.SuiteUnknown, kinds)
            self.assertIsNone(guard.pin(peer, now=T0))

    def test_unauthenticated_never_writes(self) -> None:
        """An unauthenticated session reads and writes no per-peer
        state, even one claiming a bound hybrid suite."""
        guard = self.make_guard()
        peer = pid("peer-unauth")
        out = guard.after_handshake(
            peer, HYBRID, authenticated=False, binding=HYBRID_PROOF, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertTrue(
            any(isinstance(e.kind, picr.Unauthenticated) for e in out.events)
        )
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_refuse_policy(self) -> None:
        """on_weakened=Refuse turns the same strip into a refused
        session. A refused session changes nothing: the pin survives."""
        guard = self.make_guard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Refuse)
        )
        peer = pid("peer-refuse")
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.SuiteWeakened, kinds)
        pin = guard.pin(peer, now=T0 + 10)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_static_pin_refuses_from_first_contact(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-static")
        guard.set_static_pin(peer, 3)
        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.BelowStaticPin, kinds)

    def test_level_0_takes_a_static_pin_back(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-static-back")
        for level, verdict in (
            (3, picr.Verdict.Refuse),
            (0, picr.Verdict.Accept),
        ):
            with self.subTest(level=level):
                guard.set_static_pin(peer, level)
                self.assertEqual(guard.before_dial(peer).required_pq_level, level)
                out = guard.after_handshake(
                    peer, NOISE, authenticated=True, binding=None, now=T0
                )
                self.assertEqual(out.verdict, verdict)

    def test_global_floor_refuses_unknown_suite(self) -> None:
        """A nonzero global floor refuses an authenticated unknown suite."""
        guard = self.make_guard(
            policy=picr.PinPolicy(global_min_pq_level=1)
        )
        peer = pid("peer-floor-unknown")
        out = guard.after_handshake(
            peer,
            "/future-security/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        floor = next(
            (f for f in findings(out) if isinstance(f, picr.BelowGlobalFloor)),
            None,
        )
        self.assertIsNotNone(floor)
        self.assertEqual((floor.floor, floor.actual), (1, 0))
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})

    def test_static_pin_refuses_unknown_suite(self) -> None:
        """A static pin refuses an authenticated unknown suite."""
        guard = self.make_guard()
        peer = pid("peer-static-unknown")
        guard.set_static_pin(peer, 3)
        out = guard.after_handshake(
            peer,
            "/future-security/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        pinned = next(
            (f for f in findings(out) if isinstance(f, picr.BelowStaticPin)),
            None,
        )
        self.assertIsNotNone(pinned)
        self.assertEqual((pinned.pinned, pinned.actual), (3, 0))
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})

    def test_unknown_suite_action_refuses_session(self) -> None:
        """The unknown-suite action itself can refuse an unknown suite."""
        guard = self.make_guard(
            policy=picr.PinPolicy(on_unknown_suite=picr.Action.Refuse)
        )
        peer = pid("peer-action-unknown")
        out = guard.after_handshake(
            peer,
            "/future-security/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertTrue(
            any(
                isinstance(e.kind, picr.FindingEvent)
                and isinstance(e.kind.finding, picr.SuiteUnknown)
                and e.kind.action == picr.Action.Refuse
                for e in out.events
            ),
            out.events,
        )
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_accepted_unknown_session_consumes_expired_pin(self) -> None:
        """An accepted unknown session deletes a stale record and, because
        it is not evidence, does not replace it."""
        guard = self.make_guard(policy=picr.PinPolicy(max_age=10))
        peer = pid("peer-expiry-unknown")
        guard.after_handshake(peer, HYBRID, authenticated=True, binding=None, now=T0)
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

        out = guard.after_handshake(
            peer,
            "/future-security/1.0",
            authenticated=True,
            binding=None,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertTrue(
            any(
                isinstance(e.kind, picr.Expired)
                and e.kind.level == 3
                and not e.kind.binding
                for e in out.events
            )
        )
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})
        self.assertIsNone(guard.pin(peer, now=T0 + 10))
        self.assertEqual(guard.export_pins(), ())


    def test_refused_unknown_session_preserves_expired_pin(self) -> None:
        """A refused session changes nothing, so it emits the expiry
        audit but does not consume the stale learned record."""
        guard = self.make_guard(policy=picr.PinPolicy(max_age=10))
        peer = pid("peer-expiry-refused")
        guard.set_static_pin(peer, 3)
        guard.after_handshake(peer, HYBRID, authenticated=True, binding=None, now=T0)
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

        out = guard.after_handshake(
            peer,
            "/future-security/1.0",
            authenticated=True,
            binding=None,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertTrue(
            any(
                isinstance(e.kind, picr.Expired)
                and e.kind.level == 3
                and not e.kind.binding
                for e in out.events
            )
        )
        pinned = next(
            (f for f in findings(out) if isinstance(f, picr.BelowStaticPin)),
            None,
        )
        self.assertIsNotNone(pinned)
        self.assertEqual((pinned.pinned, pinned.actual), (3, 0))
        exported = dict(guard.export_pins())
        self.assertIn(peer, exported)
        self.assertEqual(exported[peer].level, 3)

    def test_before_dial(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-dial")
        advice = guard.before_dial(peer, now=T0)
        self.assertEqual(advice, DialAdvice(0, False))

        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )
        advice = guard.before_dial(peer, now=T0 + 5)
        self.assertEqual(advice.required_pq_level, 3)
        self.assertTrue(advice.binding_expected)

    def test_tls_group_reported(self) -> None:
        """/tls/1.0.0 takes its suite from the negotiated group the TLS
        stack reports. X25519MLKEM768 (0x11ec) pins at level 3."""
        guard = self.make_guard()
        peer = pid("peer-tls")
        out = guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        pin = guard.pin(peer, now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_tls_group_unreported(self) -> None:
        """Without a reported group /tls/1.0.0 is an unknown suite."""
        guard = self.make_guard()
        out = guard.after_handshake(
            pid("peer-tls2"), TLS, authenticated=True, binding=None, now=T0
        )
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.SuiteUnknown, kinds)

    def test_unreported_tls_group_after_pin_not_refused(self) -> None:
        """A pin at level 3 from a reported X25519MLKEM768 group survives
        an unreported /tls/1.0.0 session: it is Unobservable, logged as
        an unknown suite, neither refused nor refreshed. Default policy."""
        guard = self.make_guard()
        peer = pid("peer-tls-unreported-pin")
        guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        before = guard.pin(peer, now=T0)
        self.assertEqual(before.level, 3)

        out = guard.after_handshake(
            peer, TLS, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})
        self.assertTrue(
            any(isinstance(e.kind, picr.TransportUnobserved) for e in out.events)
        )
        self.assertEqual(dict(guard.export_pins())[peer], before)

    def test_reported_weaker_group_after_pin_still_refused(self) -> None:
        """Only an unreported group is exempt: a reported weaker group
        (X25519) below the learned level 3 is still refused."""
        guard = self.make_guard()
        peer = pid("peer-tls-weaker-pin")
        guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        out = guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=X25519,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.SuiteWeakened, {type(f) for f in findings(out)})
        self.assertFalse(
            any(isinstance(e.kind, picr.TransportUnobserved) for e in out.events)
        )

    def test_reported_zero_tls_group_after_pin_refused(self) -> None:
        """A reported group 0 means no key exchange group ran. It is suite
        0, level 0, weaker than the live level 3 pin: refused as
        SuiteWeakened(3, 0). It is observed, not unobservable, so no
        TransportUnobserved and the pin survives."""
        guard = self.make_guard()
        peer = pid("peer-tls-zero-pin")
        guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        before = guard.pin(peer, now=T0)
        self.assertEqual(before.level, 3)

        out = guard.after_handshake(
            peer,
            TLS,
            authenticated=True,
            binding=None,
            tls_group=0,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        weakened = [
            f for f in findings(out) if isinstance(f, picr.SuiteWeakened)
        ]
        self.assertEqual(len(weakened), 1)
        self.assertEqual((weakened[0].pinned, weakened[0].actual), (3, 0))
        self.assertFalse(
            any(isinstance(e.kind, picr.TransportUnobserved) for e in out.events)
        )
        self.assertEqual(dict(guard.export_pins())[peer], before)

    def test_quic_group_reported(self) -> None:
        """QUIC takes its suite from the negotiated TLS group."""
        guard = self.make_guard()
        out = guard.after_handshake(
            pid("peer-quic-map"),
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        pin = guard.pin(pid("peer-quic-map"), now=T0)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.level, 3)

    def test_quic_group_unreported(self) -> None:
        """Without a reported group QUIC is an unknown suite."""
        guard = self.make_guard()
        out = guard.after_handshake(
            pid("peer-quic-unknown"),
            "/quic-v1",
            authenticated=True,
            binding=None,
            now=T0,
        )
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.SuiteUnknown, kinds)

    def test_unreported_quic_group_after_pin_not_refused(self) -> None:
        """A pin at level 3 from a reported QUIC group survives an
        unreported /quic-v1 session: it is Unobservable, neither refused
        nor refreshed, the same rule as /tls/1.0.0."""
        guard = self.make_guard()
        peer = pid("peer-quic-unreported-pin")
        guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )
        before = guard.pin(peer, now=T0)
        self.assertEqual(before.level, 3)

        out = guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=None,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})
        self.assertTrue(
            any(isinstance(e.kind, picr.TransportUnobserved) for e in out.events)
        )
        self.assertEqual(dict(guard.export_pins())[peer], before)

    def test_reported_zero_quic_group_after_pin_refused(self) -> None:
        """A reported TLS group 0 on QUIC is level 0, not unobservable,
        so it is refused below a learned level 3 as SuiteWeakened(3, 0)."""
        guard = self.make_guard()
        peer = pid("peer-quic-zero-pin")
        guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )

        out = guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=0,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        weakened = next(
            (f for f in findings(out) if isinstance(f, picr.SuiteWeakened)),
            None,
        )
        self.assertIsNotNone(weakened)
        self.assertEqual((weakened.pinned, weakened.actual), (3, 0))
        self.assertFalse(
            any(isinstance(e.kind, picr.TransportUnobserved) for e in out.events)
        )
        self.assertEqual(guard.pin(peer, now=T0 + 10).level, 3)

    def test_reported_classical_quic_group_after_pin_refused(self) -> None:
        """A reported X25519 (0x001d) QUIC group below a learned level 3
        is refused as SuiteWeakened(3, 0)."""
        guard = self.make_guard()
        peer = pid("peer-quic-classical-pin")
        guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=X25519_MLKEM768,
            now=T0,
        )

        out = guard.after_handshake(
            peer,
            "/quic-v1",
            authenticated=True,
            binding=None,
            tls_group=X25519,
            now=T0 + 10,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        weakened = next(
            (f for f in findings(out) if isinstance(f, picr.SuiteWeakened)),
            None,
        )
        self.assertIsNotNone(weakened)
        self.assertEqual((weakened.pinned, weakened.actual), (3, 0))
        self.assertEqual(guard.pin(peer, now=T0 + 10).level, 3)

    def test_check_offers(self) -> None:
        """verify_binding_as over authenticated offers: initiator order
        decides."""
        guard = self.make_guard()
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        # Initiator prefers classical, so /noise is the honest result.
        binding = guard.check_offers(
            picr.Role.Initiator, initiator, responder, NOISE
        )
        self.assertIs(type(binding), picr.VerifiedBinding)
        self.assertEqual(binding.suite, X25519)
        with self.assertRaises(picr.MismatchError):
            guard.check_offers(
                picr.Role.Initiator, initiator, responder, HYBRID
            )

    def test_check_offers_tls_has_no_profile(self) -> None:
        """Spec sections 5 and 6: TLS 1.3 group selection is not
        initiator-ordered and no TLS BP-T profile exists, so
        check_offers refuses to run the generic predicate on
        /tls/1.0.0 even with a reported group."""
        guard = self.make_guard()
        initiator = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        responder = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        with self.assertRaises(picr.NegoError):
            guard.check_offers(
                picr.Role.Initiator,
                initiator,
                responder,
                TLS,
                tls_group=X25519_MLKEM768,
            )
        self.assertFalse(guard.has_binding_profile(TLS))
        self.assertTrue(guard.has_binding_profile(NOISE))

    def test_check_offers_tls_refuses_offers_that_would_agree(self) -> None:
        """The refusal over /tls/1.0.0 is the missing profile, not a
        mismatch: offers whose initiator order picks the reported group get
        no binding either."""
        guard = self.make_guard()
        offer = picr.Offer.new(0, [X25519_MLKEM768, X25519])
        binding = guard.check_offers(picr.Role.Initiator, offer, offer, HYBRID)
        self.assertEqual(binding.suite, X25519_MLKEM768)
        with self.assertRaisesRegex(picr.NegoError, "no binding profile"):
            guard.check_offers(
                picr.Role.Initiator,
                offer,
                offer,
                TLS,
                tls_group=X25519_MLKEM768,
            )

    def test_check_offers_bad_role(self) -> None:
        """A role that is not a picr.Role is rejected instead of being
        coerced into the responder branch."""
        guard = self.make_guard()
        offer = picr.Offer.new(0, [X25519, X25519_MLKEM768])
        for bad_role in ("initiator", "responder", None, 0):
            with self.subTest(role=bad_role):
                with self.assertRaises(picr.NegoError):
                    guard.check_offers(bad_role, offer, offer, HYBRID)

    def test_stats_start_at_zero(self) -> None:
        guard = self.make_guard()
        self.assertEqual(guard.stats(), GuardStats())

    def test_stats_count_accepted_classical_and_pq_sessions(self) -> None:
        guard = self.make_guard()

        classical = guard.after_handshake(
            pid("peer-classical"),
            NOISE,
            authenticated=True,
            binding=None,
            now=T0,
        )
        pq = guard.after_handshake(
            pid("peer-pq"), HYBRID, authenticated=True, binding=None, now=T0
        )
        self.assertEqual(classical.verdict, picr.Verdict.Accept)
        self.assertEqual(pq.verdict, picr.Verdict.Accept)
        self.assertEqual(guard.stats(), GuardStats(accepted=2))

    def test_stats_count_refused_downgrade(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-stats-refused")

        self.assertEqual(
            guard.after_handshake(
                peer, HYBRID, authenticated=True, binding=None, now=T0
            ).verdict,
            picr.Verdict.Accept,
        )
        self.assertEqual(
            guard.after_handshake(
                peer, NOISE, authenticated=True, binding=None, now=T0 + 1
            ).verdict,
            picr.Verdict.Refuse,
        )
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=1, refused=1, suite_weakened=1),
        )

    def test_stats_count_report_only_downgrade_as_accepted(self) -> None:
        guard = self.make_guard(
            policy=picr.PinPolicy(on_weakened=picr.Action.Log)
        )
        peer = pid("peer-stats-report")

        self.assertEqual(
            guard.after_handshake(
                peer, HYBRID, authenticated=True, binding=None, now=T0
            ).verdict,
            picr.Verdict.Accept,
        )
        self.assertEqual(
            guard.after_handshake(
                peer, NOISE, authenticated=True, binding=None, now=T0 + 1
            ).verdict,
            picr.Verdict.Accept,
        )
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=2, suite_weakened=1),
        )

    def test_stats_count_multiple_findings_from_one_session(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=1))

        out = guard.after_handshake(
            pid("peer-stats-floor"),
            "/future-sec/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertEqual(
            guard.stats(),
            GuardStats(refused=1, below_global_floor=1, suite_unknown=1),
        )

    def test_stats_count_below_static_pin(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-stats-static")
        guard.set_static_pin(peer, 1)

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertEqual(
            guard.stats(),
            GuardStats(refused=1, below_static_pin=1),
        )

    def test_stats_count_binding_lost(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-stats-binding")
        self.assertTrue(
            guard.restore_pin(
                peer,
                picr.Pin(
                    level=0,
                    binding=True,
                    last_refreshed=T0,
                    last_suite=X25519,
                ),
            )
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=1, binding_lost=1),
        )

    def test_stats_count_post_expiry_below_prior(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(max_age=10))
        peer = pid("peer-stats-expiry-level")
        self.assertTrue(
            guard.restore_pin(
                peer,
                picr.Pin(
                    level=3,
                    binding=False,
                    last_refreshed=T0,
                    last_suite=X25519_MLKEM768,
                ),
            )
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=1, post_expiry_below_prior=1),
        )

    def test_stats_count_post_expiry_binding_lost(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(max_age=10))
        peer = pid("peer-stats-expiry-binding")
        self.assertTrue(
            guard.restore_pin(
                peer,
                picr.Pin(
                    level=0,
                    binding=True,
                    last_refreshed=T0,
                    last_suite=X25519,
                ),
            )
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=1, post_expiry_binding_lost=1),
        )

    def test_stats_count_repeated_refusals_across_expiry(self) -> None:
        policy = picr.PinPolicy(global_min_pq_level=1, max_age=10)
        guard = self.make_guard(policy=policy)
        peer = pid("stats-retries")
        pin = picr.Pin(level=3, binding=True, last_refreshed=T0)
        self.assertTrue(guard.restore_pin(peer, pin))

        # The global floor refuses even when TLS cannot report a group.
        for _ in range(2):
            out = guard.after_handshake(
                peer, TLS, authenticated=True, binding=None, now=T0
            )
            self.assertEqual(out.verdict, picr.Verdict.Refuse)
        guard.set_static_pin(peer, 2)
        # Both retries see the same pin. Refusal cannot consume expiry.
        for now in (T0, T0 + policy.max_age):
            for _ in range(2):
                out = guard.after_handshake(
                    peer, NOISE, authenticated=True, binding=None, now=now
                )
                self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertEqual(dict(guard.export_pins()), {peer: pin})
        self.assertEqual(
            guard.stats(),
            GuardStats(
                refused=6,
                below_global_floor=6,
                below_static_pin=4,
                suite_unknown=2,
                transport_unobserved=2,
                suite_weakened=2,
                binding_lost=2,
                post_expiry_below_prior=2,
                post_expiry_binding_lost=2,
            ),
        )

    def test_stats_count_a_full_store(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(capacity=1))
        guard.after_handshake(
            pid("first"), HYBRID, authenticated=True, binding=None, now=T0
        )

        out = guard.after_handshake(
            pid("second"), HYBRID, authenticated=True, binding=None, now=T0
        )

        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertIsNone(guard.pin(pid("second"), now=T0))
        self.assertEqual(guard.stats(), GuardStats(accepted=2, store_full=1))

    def test_stats_count_unobservable_transport_session(self) -> None:
        guard = self.make_guard()

        out = guard.after_handshake(
            pid("peer-stats-unobservable"),
            TLS,
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=1, suite_unknown=1, transport_unobserved=1),
        )

    def test_unobservable_handshake_leaves_the_learned_record(self) -> None:
        guard = self.make_guard()
        guard.after_handshake(
            pid("peer"), HYBRID, authenticated=True, binding=None, now=T0
        )
        learned = guard.pin(pid("peer"), now=T0)

        out = guard.after_unobservable_handshake(
            pid("peer"), authenticated=True, now=T0 + 1
        )

        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(findings(out), [picr.SuiteUnknown()])
        self.assertIsInstance(out.events[-1].kind, picr.TransportUnobserved)
        self.assertEqual(guard.pin(pid("peer"), now=T0 + 1), learned)
        self.assertEqual(
            guard.stats(),
            GuardStats(accepted=2, suite_unknown=1, transport_unobserved=1),
        )

    def test_unobservable_handshake_cannot_pass_a_configured_level(self) -> None:
        cases = {
            "global floor": (picr.PinPolicy(global_min_pq_level=1), None),
            "static pin": (picr.PinPolicy(), 1),
            "on_unknown_suite": (
                picr.PinPolicy(on_unknown_suite=picr.Action.Refuse),
                None,
            ),
        }
        for name, (policy, static_level) in cases.items():
            with self.subTest(name):
                guard = Guard(policy=policy)
                if static_level is not None:
                    guard.set_static_pin(pid("peer"), static_level)
                out = guard.after_unobservable_handshake(
                    pid("peer"), authenticated=True, now=T0
                )
                self.assertEqual(out.verdict, picr.Verdict.Refuse)
                self.assertEqual(guard.stats().refused, 1)

    def test_unobservable_handshake_without_authentication(self) -> None:
        guard = self.make_guard()
        out = guard.after_unobservable_handshake(
            pid("peer"), authenticated=False, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        guard.set_static_pin(pid("peer"), 3)
        out = guard.after_unobservable_handshake(
            pid("peer"), authenticated=False, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)

        floor = Guard(policy=picr.PinPolicy(global_min_pq_level=1))
        out = floor.after_unobservable_handshake(
            pid("peer"), authenticated=False, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)

        for authenticated in (1, None, "yes"):
            with self.assertRaises(TypeError):
                guard.after_unobservable_handshake(
                    pid("peer"), authenticated=authenticated
                )
        with self.assertRaises(TypeError):
            guard.after_unobservable_handshake(None, authenticated=True)

    def test_concurrent_observation_and_export_stay_consistent(self) -> None:
        workers = 8
        peers_per_worker = 200
        guard = self.make_guard()
        done = threading.Event()
        errors = []
        previous = sys.getswitchinterval()
        # Switch threads as often as possible so an unlocked read of the
        # store while another thread adds a peer is likely to be caught.
        sys.setswitchinterval(1e-6)
        self.addCleanup(sys.setswitchinterval, previous)

        def observe(worker: int) -> None:
            try:
                for index in range(peers_per_worker):
                    peer = pid(f"peer-{worker}-{index}")
                    guard.after_handshake(
                        peer, HYBRID, authenticated=True, binding=None, now=T0
                    )
                    guard.after_handshake(
                        peer, NOISE, authenticated=True, binding=None, now=T0
                    )
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        def export() -> None:
            try:
                while not done.is_set():
                    guard.export_pins()
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        exporter = threading.Thread(target=export)
        observers = [
            threading.Thread(target=observe, args=(worker,))
            for worker in range(workers)
        ]
        exporter.start()
        for thread in observers:
            thread.start()
        for thread in observers:
            thread.join()
        done.set()
        exporter.join()

        sessions = workers * peers_per_worker
        self.assertEqual(errors, [])
        self.assertEqual(len(guard.export_pins()), sessions)
        self.assertEqual(
            guard.stats(),
            GuardStats(
                accepted=sessions, refused=sessions, suite_weakened=sessions
            ),
        )

    def test_concurrent_clock_samples_do_not_insert_stale_pins(self) -> None:
        first_sampled = threading.Event()
        release_first = threading.Event()
        tick_lock = threading.Lock()
        tick = [T0]

        def clock() -> int:
            with tick_lock:
                value = tick[0]
                tick[0] += 10
            if value == T0:
                first_sampled.set()
                release_first.wait(2)
            return value

        guard = Guard(
            policy=picr.PinPolicy(max_age=10),
            clock=clock,
        )
        peer = pid("peer-clock-race")
        first_results = []

        def observe_hybrid() -> None:
            first_results.append(
                guard.after_handshake(peer, HYBRID, authenticated=True, binding=None)
            )

        first = threading.Thread(target=observe_hybrid)
        first.start()
        self.assertTrue(first_sampled.wait(2))
        guard.after_handshake(
            peer, "/future-security/1.0", authenticated=True, binding=None
        )
        release_first.set()
        first.join(2)
        self.assertFalse(first.is_alive())
        self.assertEqual(len(first_results), 1)

        for _, pin in guard.export_pins():
            self.assertGreaterEqual(pin.last_refreshed, T0 + 10)

    def test_stats_snapshot_is_frozen(self) -> None:
        guard = self.make_guard()
        guard.after_handshake(
            pid("peer-stats-frozen"),
            NOISE,
            authenticated=True,
            binding=None,
            now=T0,
        )

        snapshot = guard.stats()
        self.assertEqual(snapshot, GuardStats(accepted=1))
        with self.assertRaises(FrozenInstanceError):
            snapshot.accepted = 999
        self.assertEqual(guard.stats(), GuardStats(accepted=1))

    def test_stats_snapshots_are_detached(self) -> None:
        guard = self.make_guard()
        first = vars(guard.stats())
        first.pop("accepted")
        first["refused"] = "not an int"

        self.assertEqual(vars(guard.stats()).get("accepted"), 0)
        guard.after_handshake(
            pid("peer-stats-detached"),
            HYBRID,
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(guard.stats(), GuardStats(accepted=1))

    def test_default_protocol_suites_cannot_be_mutated(self) -> None:
        with self.assertRaises(TypeError):
            DEFAULT_PROTOCOL_SUITES["/noise"] = X25519_MLKEM768  # type: ignore[index]
        self.assertEqual(Guard().suite_for("/noise"), X25519)

    def test_after_handshake_flags_are_genuine_bools(self) -> None:
        good = {"authenticated": True, "binding": None}
        guard = Guard()
        guard.after_handshake(pid("peer-flag"), TLS, **good)
        for flag in (
            {"authenticated": "true"},
            {"group_capture": "false"},
            {"group_reported": 1},
        ):
            with self.subTest(flag=flag), self.assertRaises(TypeError):
                guard.after_handshake(pid("peer-flag"), TLS, **{**good, **flag})

    def test_session_flags_have_no_position(self) -> None:
        """Four of them are bools or optional numbers, so two swapped ones
        would go unnoticed."""
        guard = Guard()
        peer = pid("peer-position")
        with self.assertRaisesRegex(TypeError, "positional"):
            guard.after_handshake(peer, TLS, True, None)  # type: ignore[misc]
        with self.assertRaisesRegex(TypeError, "positional"):
            guard.after_handshake(  # type: ignore[misc]
                peer, TLS, True, None, None, None, False, True
            )
        with self.assertRaisesRegex(TypeError, "positional"):
            guard.after_unobservable_handshake(peer, True)  # type: ignore[misc]
        self.assertEqual(guard.stats(), GuardStats())

    def test_only_a_proof_makes_a_bound_session(self) -> None:
        """A claim that a check ran is no proof, and neither are the
        booleans of version 0.2."""
        guard = self.make_guard()
        peer = pid("peer-claim")
        claim = SimpleNamespace(suite=X25519_MLKEM768, picr_version=2)
        for binding in (True, False, 1, "proof", X25519_MLKEM768, claim):
            with self.subTest(binding=binding):
                with self.assertRaises(TypeError):
                    guard.after_handshake(
                        peer,
                        HYBRID,
                        authenticated=True,
                        binding=binding,
                        now=T0,
                    )
        self.assertIsNone(guard.pin(peer, now=T0))
        self.assertEqual(guard.stats(), GuardStats())

    def test_a_proof_for_another_suite_is_an_error(self) -> None:
        """A proof and a transport that name two suites cannot both be
        right, so nothing is recorded."""
        guard = self.make_guard()
        peer = pid("peer-two-suites")
        with self.assertRaisesRegex(ValueError, "0x11ec.*0x001d"):
            guard.after_handshake(
                peer, NOISE, authenticated=True, binding=HYBRID_PROOF, now=T0
            )
        with self.assertRaisesRegex(ValueError, "0x11ec.*0x001d"):
            guard.after_handshake(
                peer,
                TLS,
                authenticated=True,
                binding=HYBRID_PROOF,
                now=T0,
                tls_group=X25519,
            )
        self.assertIsNone(guard.pin(peer, now=T0))
        self.assertEqual(guard.stats(), GuardStats())

    def test_a_proof_without_a_reported_suite_proves_nothing(self) -> None:
        for protocol, kwargs, expected in (
            ("/future-sec/1.0", {}, picr.SuiteUnknown),
            (TLS, {"group_capture": True}, picr.SuiteUnknown),
            (TLS, {}, picr.TransportUnobserved),
        ):
            with self.subTest(protocol=protocol, **kwargs):
                guard = self.make_guard()
                peer = pid("peer-no-suite")
                out = guard.after_handshake(
                    peer,
                    protocol,
                    authenticated=True,
                    binding=HYBRID_PROOF,
                    now=T0,
                    **kwargs,
                )
                events = [
                    e.kind.finding
                    if isinstance(e.kind, picr.FindingEvent)
                    else e.kind
                    for e in out.events
                ]
                self.assertIn(expected, [type(event) for event in events])
                self.assertIsNone(guard.pin(peer, now=T0))

    def test_constructor_uses_none_not_truthiness_for_defaults(self) -> None:
        for policy in (False, 0, "", {}, []):
            with self.subTest(policy=policy), self.assertRaises(TypeError):
                Guard(policy=policy)

        empty = Guard(protocol_suites={})
        self.assertIsNone(empty.suite_for("/noise"))

        class QuietClock:
            def __bool__(self) -> bool:
                return False

            def __call__(self) -> int:
                return T0

        clock = QuietClock()
        guard = Guard(clock=clock)
        guard.after_handshake(
            pid("peer-quiet-clock"), NOISE, authenticated=True, binding=None
        )
        self.assertEqual(guard.stats().accepted, 1)

        with self.assertRaises(TypeError):
            Guard(registry=False)
        with self.assertRaises(TypeError):
            Guard(clock=0)

    def test_peer_ids_are_text_at_guard_boundaries(self) -> None:
        guard = self.make_guard()
        pin = picr.Pin(3, False, T0)
        for call in (
            lambda: guard.set_static_pin(b"peer", 3),
            lambda: guard.restore_pin(b"peer", pin),
            lambda: guard.after_handshake(
                b"peer", HYBRID, authenticated=True, binding=None, now=T0
            ),
            lambda: guard.before_dial(b"peer", now=T0),
            lambda: guard.pin(b"peer", now=T0),
            lambda: guard.reset(b"peer", now=T0),
        ):
            with self.subTest(call=call):
                with self.assertRaises(TypeError):
                    call()

    def test_pin_round_trip(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-persist")
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )
        pins = dict(guard.export_pins())
        fresh = self.make_guard()
        self.assertTrue(fresh.restore_pin(peer, pins[peer]))
        self.assertEqual(fresh.before_dial(peer, now=T0 + 1).required_pq_level, 3)

    def test_pin_boundaries_are_immutable(self) -> None:
        """The guard exposes the core's frozen Pin records without a
        mutable alias into the store."""
        guard = self.make_guard()
        peer = pid("peer-alias")
        source = picr.Pin(
            level=3,
            binding=True,
            last_refreshed=T0,
            last_suite=X25519_MLKEM768,
        )
        want = picr.Pin(
            level=3,
            binding=True,
            last_refreshed=T0,
            last_suite=X25519_MLKEM768,
        )
        self.assertTrue(guard.restore_pin(peer, source))

        exported = dict(guard.export_pins())[peer]
        returned = guard.pin(peer, now=T0)
        self.assertIsNotNone(returned)
        for label, pin in [
            ("restore input", source),
            ("pin getter", returned),
            ("export", exported),
        ]:
            for field, bad in [
                ("level", 0),
                ("binding", False),
                ("last_refreshed", T0 + 999),
                ("last_suite", X25519),
            ]:
                with self.subTest(boundary=label, field=field):
                    with self.assertRaises(FrozenInstanceError):
                        setattr(pin, field, bad)
        self.assertEqual(guard.pin(peer, now=T0), want)

    def test_reset_returns_audit_event(self) -> None:
        """reset hands back the Reset event, like the other guards'
        audit queues, instead of dropping it."""
        guard = self.make_guard()
        peer = pid("peer-reset")
        self.assertIsNone(guard.reset(peer, now=T0))
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )
        event = guard.reset(peer, now=T0 + 1)
        self.assertIsNotNone(event)
        self.assertEqual(event.peer, peer)
        self.assertEqual(event.time, T0 + 1)
        self.assertEqual(event.kind, picr.Reset(level=3, binding=True))
        self.assertIsNone(guard.store.pin(peer, T0 + 1))

    def test_refuse_on_binding_lost(self) -> None:
        """on_binding_lost=Refuse refuses an unbound session from a peer
        whose live pin says it binds. The refused session leaves the pin
        untouched."""
        guard = self.make_guard(
            policy=picr.PinPolicy(on_binding_lost=picr.Action.Refuse)
        )
        peer = pid("peer-binding-refuse")
        guard.after_handshake(
            peer, NOISE, authenticated=True, binding=NOISE_PROOF, now=T0
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 10
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.BindingLost, {type(f) for f in findings(out)})
        pin = guard.pin(peer, now=T0 + 10)
        self.assertIsNotNone(pin)
        self.assertTrue(pin.binding)

    def test_refuse_on_unknown_suite(self) -> None:
        """on_unknown_suite=Refuse refuses an authenticated session whose
        suite the mapping does not know, and learns nothing from it."""
        guard = self.make_guard(
            policy=picr.PinPolicy(on_unknown_suite=picr.Action.Refuse)
        )
        out = guard.after_handshake(
            pid("peer-unknown-refuse"),
            "/future-sec/1.0",
            authenticated=True,
            binding=None,
            now=T0,
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.SuiteUnknown, {type(f) for f in findings(out)})
        self.assertIsNone(guard.pin(pid("peer-unknown-refuse"), now=T0))

    def test_expiry_boundary(self) -> None:
        """A pin is live until max_age after its last refresh. One second
        before that, an unbound weaker session is a SuiteWeakened refusal
        under on_weakened=Refuse; at exactly max_age the record is stale,
        so the same session is accepted and only logs a post-expiry
        finding."""
        guard = self.make_guard(
            policy=picr.PinPolicy(
                max_age=100, on_weakened=picr.Action.Refuse
            )
        )
        peer = pid("peer-expiry-boundary")
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 99
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.SuiteWeakened, {type(f) for f in findings(out)})
        self.assertIsNotNone(guard.pin(peer, now=T0 + 99))

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 100
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        kinds = {type(f) for f in findings(out)}
        self.assertNotIn(picr.SuiteWeakened, kinds)
        self.assertIn(picr.Expired, {type(e.kind) for e in out.events})

    def test_expired_pin_is_gone_for_dial_and_observe(self) -> None:
        """After expiry the peer has no pin: before_dial advises the
        floor again, and the accepted classical session starts a fresh
        record with no watermark."""
        guard = self.make_guard(policy=picr.PinPolicy(max_age=100))
        peer = pid("peer-expired-gone")
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )
        self.assertEqual(guard.before_dial(peer, now=T0 + 100).required_pq_level, 0)
        self.assertFalse(guard.before_dial(peer, now=T0 + 100).binding_expected)
        self.assertIsNone(guard.pin(peer, now=T0 + 100))

        guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 100
        )
        self.assertIsNone(guard.pin(peer, now=T0 + 100))

    def test_post_expiry_findings_are_informational(self) -> None:
        """Expiry never refuses: a session below an expired hybrid pin,
        with the binding gone, logs PostExpiryBelowPrior and
        PostExpiryBindingLost even when both refusal policies are set."""
        guard = self.make_guard(
            policy=picr.PinPolicy(
                max_age=100,
                on_weakened=picr.Action.Refuse,
                on_binding_lost=picr.Action.Refuse,
            )
        )
        peer = pid("peer-post-expiry")
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 100
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        kinds = {type(f) for f in findings(out)}
        self.assertIn(picr.PostExpiryBelowPrior, kinds)
        self.assertIn(picr.PostExpiryBindingLost, kinds)
        self.assertNotIn(picr.SuiteWeakened, kinds)
        self.assertNotIn(picr.BindingLost, kinds)
        for e in out.events:
            if isinstance(e.kind, picr.FindingEvent):
                self.assertEqual(e.kind.action, picr.Action.Log)
        prior = next(
            f for f in findings(out) if isinstance(f, picr.PostExpiryBelowPrior)
        )
        self.assertEqual(prior.prior, 3)
        self.assertEqual(prior.actual, 0)

    def test_global_floor_refuses_unknown_peer(self) -> None:
        """The global floor applies to peers with no pin, and to
        unauthenticated sessions too: it is checked before the identity
        gate, so it refuses from anyone."""
        guard = self.make_guard(policy=picr.PinPolicy(global_min_pq_level=3))
        self.assertEqual(
            guard.before_dial(pid("peer-floor"), now=T0).required_pq_level, 3
        )

        out = guard.after_handshake(
            pid("peer-floor"), NOISE, authenticated=True, binding=None, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.BelowGlobalFloor, {type(f) for f in findings(out)})
        self.assertIsNone(guard.pin(pid("peer-floor"), now=T0))

        out = guard.after_handshake(
            pid("peer-floor"), NOISE, authenticated=False, binding=None, now=T0
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.BelowGlobalFloor, {type(f) for f in findings(out)})

    def test_static_pin_survives_reset(self) -> None:
        """Static pins are configuration: reset forgets the learned pin
        but the static floor still refuses."""
        guard = self.make_guard()
        peer = pid("peer-static-reset")
        guard.set_static_pin(peer, 3)
        guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=HYBRID_PROOF, now=T0
        )

        event = guard.reset(peer, now=T0 + 1)
        self.assertEqual(event.kind, picr.Reset(level=3, binding=True))
        self.assertIsNone(guard.pin(peer, now=T0 + 1))
        self.assertEqual(
            guard.before_dial(peer, now=T0 + 1).required_pq_level, 3
        )

        out = guard.after_handshake(
            peer, NOISE, authenticated=True, binding=None, now=T0 + 2
        )
        self.assertEqual(out.verdict, picr.Verdict.Refuse)
        self.assertIn(picr.BelowStaticPin, {type(f) for f in findings(out)})

    def test_a_peer_with_a_pin_has_to_prove_who_it_is(self) -> None:
        """Spec section 7.6: a session that does not prove its peer counts
        as level 0 for the pins of the peer that it claims, whatever ran. It
        changes nothing."""
        refuse, log = picr.Action.Refuse, picr.Action.Log
        default = picr.PinPolicy(max_age=100)
        only_log = picr.PinPolicy(max_age=100, on_weakened=log)
        strict = picr.PinPolicy(max_age=100, on_binding_lost=refuse)
        learned = picr.Pin(3, False, T0 - 99, X25519_MLKEM768)
        expired = picr.Pin(3, True, T0 - 100, X25519_MLKEM768)
        bound = picr.Pin(0, True, T0, X25519)
        weakened = picr.SuiteWeakened(pinned=3, actual=0)
        below = picr.BelowStaticPin(pinned=2, actual=0)
        for name, policy, pin, static_level, want in (
            ("no pin", default, None, None, []),
            ("no static pin any more", default, None, 0, []),
            ("static pin", default, None, 2, [(below, refuse)]),
            ("learned pin", default, learned, None, [(weakened, refuse)]),
            ("only logged", only_log, learned, None, [(weakened, log)]),
            (
                "both",
                only_log,
                learned,
                2,
                [(below, refuse), (weakened, log)],
            ),
            ("expired pin", default, expired, None, []),
            ("binding", default, bound, None, [(picr.BindingLost(), log)]),
            (
                "strict binding",
                strict,
                bound,
                None,
                [(picr.BindingLost(), refuse)],
            ),
        ):
            for session in (HYBRID, NOISE, None):
                with self.subTest(name, session=session):
                    guard = self.make_guard(policy=policy)
                    peer = pid("peer-claimed")
                    if pin is not None:
                        self.assertTrue(guard.restore_pin(peer, pin))
                    if static_level is not None:
                        guard.set_static_pin(peer, static_level)
                    before = guard.export_pins()

                    def observe(claimed: str) -> picr.Outcome:
                        if session is None:
                            return guard.after_unobservable_handshake(
                                claimed, authenticated=False
                            )
                        return guard.after_handshake(
                            claimed,
                            session,
                            authenticated=False,
                            binding=HYBRID_PROOF if session == HYBRID else None,
                        )

                    out = observe(peer)
                    got = [
                        (event.kind.finding, event.kind.action)
                        for event in out.events
                        if isinstance(event.kind, picr.FindingEvent)
                        and event.kind.finding != picr.SuiteUnknown()
                    ]
                    self.assertEqual(got, want)
                    refused = refuse in {action for _, action in want}
                    self.assertEqual(
                        out.verdict,
                        picr.Verdict.Refuse if refused else picr.Verdict.Accept,
                    )
                    self.assertEqual(guard.stats().refused, int(refused))
                    self.assertEqual(guard.export_pins(), before)
                    # The pins of one peer say nothing about another one.
                    other = observe(pid("peer-other"))
                    self.assertEqual(other.verdict, picr.Verdict.Accept)
                    self.assertEqual(guard.export_pins(), before)

    def test_peers_are_isolated(self) -> None:
        """Learning about one peer does not raise the requirement, the
        binding expectation or the weakened check for another peer."""
        guard = self.make_guard()
        guard.after_handshake(
            pid("peer-known"),
            HYBRID,
            authenticated=True,
            binding=HYBRID_PROOF,
            now=T0,
        )

        self.assertEqual(guard.before_dial(pid("peer-other"), now=T0), DialAdvice(0, False))
        self.assertIsNone(guard.pin(pid("peer-other"), now=T0))
        out = guard.after_handshake(
            pid("peer-other"),
            NOISE,
            authenticated=True,
            binding=None,
            now=T0 + 1,
        )
        self.assertEqual(out.verdict, picr.Verdict.Accept)
        self.assertEqual(findings(out), [])

    def test_a_refused_time_changes_nothing(self) -> None:
        """A time that is not a u64 is refused and does not stay behind:
        the next call with a good time works as before."""
        guard = self.make_guard()
        peer = pid("peer-bad-time")
        for bad in (1 << 64, T0 + 0.5, -1):
            with self.subTest(now=bad):
                with self.assertRaises((TypeError, ValueError)):
                    guard.before_dial(peer, now=bad)
                with self.assertRaises((TypeError, ValueError)):
                    guard.after_handshake(
                        peer, HYBRID, authenticated=True, binding=None, now=bad
                    )
                out = guard.after_handshake(
                    peer, HYBRID, authenticated=True, binding=None, now=T0
                )
                self.assertEqual(out.verdict, picr.Verdict.Accept)
                self.assertEqual(guard.pin(peer, now=T0).last_refreshed, T0)
                self.assertEqual(
                    guard.before_dial(peer, now=T0).required_pq_level, 3
                )

    def test_default_clock_puts_the_present_time_into_a_pin(self) -> None:
        """A guard without a clock of its own reads the time of the system."""
        import time

        guard = Guard()
        peer = pid("peer-default-clock")
        before = int(time.time())
        guard.after_handshake(peer, HYBRID, authenticated=True, binding=None)
        after = int(time.time())
        pin = guard.pin(peer)
        self.assertIsNotNone(pin)
        self.assertGreaterEqual(pin.last_refreshed, before)
        self.assertLessEqual(pin.last_refreshed, after)

    def test_default_clock_never_goes_backwards(self) -> None:
        """A backwards step of the system clock is clamped within the
        process, as in the Rust, Go and JS guards."""
        from unittest import mock

        guard = Guard()
        readings = iter([1_100_000.0, 900_000.0, 1_100_005.5])
        with mock.patch("picr_libp2p.guard.time.time", lambda: next(readings)):
            self.assertEqual(guard._clock(), 1_100_000)
            self.assertEqual(guard._clock(), 1_100_000)
            self.assertEqual(guard._clock(), 1_100_005)

    def test_dial_advice_is_a_frozen_value(self) -> None:
        advice = self.make_guard().before_dial(pid("peer-advice"), now=T0)
        self.assertEqual(hash(advice), hash(DialAdvice(**vars(advice))))
        with self.assertRaises(FrozenInstanceError):
            advice.required_pq_level = 0

    def test_a_registry_of_the_host_is_used(self) -> None:
        """A suite that the host leaves out of its registry is unknown."""
        registry = picr.SuiteRegistry.standard().without([X25519_MLKEM768])
        guard = self.make_guard(registry=registry)
        peer = pid("peer-own-registry")
        out = guard.after_handshake(
            peer, HYBRID, authenticated=True, binding=None, now=T0
        )
        self.assertIs(guard.registry, registry)
        self.assertEqual(findings(out), [picr.SuiteUnknown()])
        self.assertIsNone(guard.pin(peer, now=T0))

    def test_no_protocol_has_no_binding_profile(self) -> None:
        self.assertFalse(self.make_guard().has_binding_profile(None))

    def test_a_session_without_proof_is_level_0_against_a_level_1_pin(self) -> None:
        guard = self.make_guard()
        peer = pid("peer-level-1")
        self.assertTrue(
            guard.restore_pin(
                peer, picr.Pin(level=1, binding=False, last_refreshed=T0 - 1)
            )
        )
        out = guard.after_handshake(
            peer, NOISE, authenticated=False, binding=None, now=T0
        )
        self.assertIn(picr.SuiteWeakened(pinned=1, actual=0), findings(out))
        self.assertEqual(out.verdict, picr.Verdict.Refuse)

    def test_an_unobservable_session_takes_the_given_time(self) -> None:
        guard = self.make_guard()
        out = guard.after_unobservable_handshake(
            pid("peer-unobservable-time"), authenticated=True, now=T0 + 5
        )
        self.assertTrue(out.events)
        self.assertEqual({e.time for e in out.events}, {T0 + 5})

    def test_pin_takes_the_given_time(self) -> None:
        guard = self.make_guard(policy=picr.PinPolicy(max_age=10))
        peer = pid("peer-pin-time")
        guard.after_handshake(peer, HYBRID, authenticated=True, binding=None)
        self.assertIsNotNone(guard.pin(peer, now=T0 + 9))
        self.assertIsNone(guard.pin(peer, now=T0 + 10))


if __name__ == "__main__":
    unittest.main()
