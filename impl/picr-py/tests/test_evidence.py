"""Typed session evidence: only a check that passes gives a proof, a session
is one of three kinds, and the pin store takes nothing else."""

import copy
import pickle
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr
from picr import (
    Offer,
    PinPolicy,
    PinStore,
    Role,
    Session,
    SuiteInfo,
    SuiteRegistry,
    Verdict,
    VerifiedBinding,
    group,
    verify,
    verify_as,
    verify_binding,
    verify_binding_as,
)

CLASSICAL = group.X25519
HYBRID = group.X25519_MLKEM768

REGISTRY = SuiteRegistry.standard()
# The initiator prefers the classical suite, so that suite must run.
INITIATOR = Offer.new(0, [CLASSICAL, HYBRID])
RESPONDER = Offer.new(0, [HYBRID, CLASSICAL])


def names(events) -> list:
    return [
        type(event.kind.finding if isinstance(event.kind, picr.FindingEvent)
             else event.kind).__name__
        for event in events
    ]


def proof() -> VerifiedBinding:
    return verify_binding(INITIATOR, RESPONDER, CLASSICAL, REGISTRY)


class EvidenceTests(unittest.TestCase):
    def test_only_a_check_that_passes_gives_a_proof(self) -> None:
        binding = proof()
        self.assertIs(type(binding), VerifiedBinding)
        self.assertEqual(binding.suite, CLASSICAL)
        self.assertEqual(binding.picr_version, picr.PICR_VERSION)
        with self.assertRaises(picr.MismatchError):
            verify_binding(INITIATOR, RESPONDER, HYBRID, REGISTRY)

        initiator = verify_binding_as(
            Role.Initiator, INITIATOR, RESPONDER, CLASSICAL, REGISTRY
        )
        responder = verify_binding_as(
            Role.Responder, RESPONDER, INITIATOR, CLASSICAL, REGISTRY
        )
        self.assertEqual(initiator, binding)
        self.assertEqual(responder, binding)
        with self.assertRaises(picr.MismatchError):
            verify_binding_as(
                Role.Responder, INITIATOR, RESPONDER, CLASSICAL, REGISTRY
            )
        with self.assertRaises(TypeError):
            verify_binding_as(
                "initiator", INITIATOR, RESPONDER, CLASSICAL, REGISTRY
            )

        self.assertEqual(
            verify(INITIATOR, RESPONDER, CLASSICAL, REGISTRY), CLASSICAL
        )
        self.assertEqual(
            verify_as(
                Role.Responder, RESPONDER, INITIATOR, CLASSICAL, REGISTRY
            ),
            CLASSICAL,
        )

    def test_nobody_can_build_or_change_a_proof(self) -> None:
        for arguments in ((), (HYBRID,)):
            with self.assertRaises(TypeError):
                VerifiedBinding(*arguments)
        binding = proof()
        for name in ("suite", "_suite", "other"):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    setattr(binding, name, HYBRID)
        with self.assertRaises(AttributeError):
            del binding._suite
        self.assertEqual(binding.suite, CLASSICAL)
        self.assertNotEqual(binding, CLASSICAL)
        self.assertIs(copy.copy(binding), binding)
        self.assertIs(copy.deepcopy(binding), binding)
        with self.assertRaises(TypeError):
            pickle.dumps(binding)

        class Claim(VerifiedBinding):
            @property
            def suite(self) -> int:
                return HYBRID

        forged = [
            SimpleNamespace(suite=HYBRID, picr_version=picr.PICR_VERSION),
            object.__new__(Claim),
            HYBRID,
            True,
            None,
        ]
        for value in forged:
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    Session.bound(0, value)
        # A proof that was never filled in gives no session.
        with self.assertRaises(AttributeError):
            Session.bound(0, object.__new__(VerifiedBinding))

    def test_a_session_is_one_of_three_kinds_and_does_not_change(
        self,
    ) -> None:
        with self.assertRaises(TypeError):
            Session()
        kinds = (
            (Session.bound(7, proof()), CLASSICAL, True, False),
            (Session.unbound(7, HYBRID), HYBRID, False, False),
            (Session.unbound(7, None), None, False, False),
            (Session.unobservable(7), None, False, True),
        )
        for session, suite, bound, unobservable in kinds:
            with self.subTest(session=session):
                self.assertEqual(session.time, 7)
                self.assertEqual(session.suite, suite)
                self.assertEqual(session.binding_verified, bound)
                self.assertEqual(session.is_unobservable, unobservable)
                for name in ("suite", "_suite", "_binding_verified"):
                    with self.assertRaises(AttributeError):
                        setattr(session, name, HYBRID)
                with self.assertRaises(AttributeError):
                    del session._suite
                self.assertEqual(session.suite, suite)
                self.assertNotEqual(session, suite)
                self.assertIs(copy.copy(session), session)
                self.assertIs(copy.deepcopy(session), session)
                with self.assertRaises(TypeError):
                    pickle.dumps(session)

        self.assertEqual(Session.unbound(1, HYBRID), Session.unbound(1, HYBRID))
        self.assertEqual(
            len({Session.unbound(1, HYBRID), Session.unbound(1, HYBRID)}), 1
        )
        for other in (
            Session.unbound(2, HYBRID),
            Session.unbound(1, None),
            Session.unobservable(1),
        ):
            self.assertNotEqual(Session.unbound(1, HYBRID), other)
        self.assertNotEqual(
            Session.bound(1, proof()), Session.unbound(1, CLASSICAL)
        )
        self.assertEqual(
            [repr(session) for session, _, _, _ in kinds],
            [
                "Session.bound(time=7, suite=0x001d)",
                "Session.unbound(time=7, suite=0x11ec)",
                "Session.unbound(time=7, suite=None)",
                "Session.unobservable(time=7)",
            ],
        )

    def test_the_store_refuses_everything_that_is_not_a_session(self) -> None:
        store = PinStore(PinPolicy())
        store.observe("peer", Session.unbound(1, HYBRID), REGISTRY)
        before = store.pins()

        class Claim(Session):
            @property
            def binding_verified(self) -> bool:
                return True

        claim = object.__new__(Claim)
        for name, value in (("_time", 2), ("_suite", HYBRID)):
            object.__setattr__(claim, name, value)
        forged = [
            SimpleNamespace(
                time=2,
                suite=HYBRID,
                binding_verified=True,
                is_unobservable=False,
            ),
            claim,
            None,
        ]
        for value in forged:
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    store.observe("peer", value, REGISTRY)
                with self.assertRaises(TypeError):
                    store.observe_unauthenticated("peer", value, REGISTRY)
        with self.assertRaises(AttributeError):
            store.observe("peer", object.__new__(Session), REGISTRY)
        self.assertEqual(store.pins(), before)

    def test_a_proof_does_not_explain_a_suite_below_the_learned_pin(
        self,
    ) -> None:
        store = PinStore(PinPolicy())
        store.observe("peer", Session.unbound(1, HYBRID), REGISTRY)

        unproven = store.observe(
            "peer", Session.unbound(2, CLASSICAL), REGISTRY
        )
        self.assertEqual(unproven.verdict, Verdict.Refuse)
        self.assertEqual(names(unproven.events), ["SuiteWeakened"])

        # A proof covers only the suites its offers list, not the earlier
        # choice that led to them, so it is compared against the level too.
        proven = store.observe("peer", Session.bound(3, proof()), REGISTRY)
        self.assertEqual(proven.verdict, Verdict.Refuse)
        self.assertEqual(names(proven.events), ["SuiteWeakened"])
        self.assertEqual(store.pin("peer", 3).level, 3)
        self.assertFalse(store.binding_expected("peer", 3))

    def test_a_proof_for_a_suite_the_store_does_not_know_is_no_binding(
        self,
    ) -> None:
        extra = 0xFE00
        wide = SuiteRegistry([(extra, SuiteInfo.hybrid(5))])
        narrow = SuiteRegistry([(CLASSICAL, SuiteInfo.classical())])
        offer = Offer.new(0, [extra])
        store = PinStore(PinPolicy())
        out = store.observe(
            "peer",
            Session.bound(1, verify_binding(offer, offer, extra, wide)),
            narrow,
        )
        self.assertEqual(names(out.events), ["SuiteUnknown"])
        self.assertEqual(len(store), 0)

    def test_an_unauthenticated_session_touches_no_peer_state(self) -> None:
        store = PinStore(PinPolicy(global_min_pq_level=1))
        store.set_static_pin("peer", 5)
        strong = store.observe_unauthenticated(
            "peer", Session.unbound(1, HYBRID), REGISTRY
        )
        self.assertEqual(strong.verdict, Verdict.Accept)
        self.assertEqual(names(strong.events), ["Unauthenticated"])
        self.assertEqual(len(store), 0)

        weak = store.observe_unauthenticated(
            "peer", Session.unbound(2, CLASSICAL), REGISTRY
        )
        self.assertEqual(weak.verdict, Verdict.Refuse)
        self.assertEqual(
            names(weak.events), ["BelowGlobalFloor", "Unauthenticated"]
        )

        known = store.observe("peer", Session.unbound(3, HYBRID), REGISTRY)
        self.assertEqual(names(known.events), ["BelowStaticPin"])


if __name__ == "__main__":
    unittest.main()
