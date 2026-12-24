"""Regression tests ported from impl/picr-core/tests/{regressions,vectors}.rs.

Test names mirror the Rust originals so the mapping is easy to audit.
"""

from copy import copy
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import List, Optional, Tuple
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import picr
from picr import (
    Action,
    Offer,
    Pin,
    PinPolicy,
    PinStore,
    Role,
    Session,
    SuiteInfo,
    SuiteRegistry,
    Verdict,
    group,
)

CLASSICAL = 0x001D
HYBRID1 = 0x0201
HYBRID2 = 0x0202
HYBRID3 = 0x11EC
HYBRID5 = 0x0205
PQ5 = 0x0301
UNKNOWN = 0x9999


def registry() -> SuiteRegistry:
    return SuiteRegistry(
        [
            (CLASSICAL, SuiteInfo.classical()),
            (HYBRID1, SuiteInfo.hybrid(1)),
            (HYBRID2, SuiteInfo.hybrid(2)),
            (HYBRID3, SuiteInfo.hybrid(3)),
            (HYBRID5, SuiteInfo.hybrid(5)),
            (PQ5, SuiteInfo.pq_only(5)),
        ]
    )


def session(time: int, suite: Optional[int], binding: bool) -> Session:
    """A session of an observed suite. binding asks for a verified binding,
    which exists only for a suite that the registry knows."""
    if not binding:
        return Session.unbound(time, suite)
    reg = registry()
    if suite is None or reg.pq_level(suite) is None:
        raise ValueError("a binding needs a suite that the registry knows")
    offer = Offer.new(0, [suite])
    return Session.bound(time, picr.verify_binding(offer, offer, suite, reg))


def kinds(outcome: picr.Outcome) -> List[picr.EventKind]:
    return [event.kind for event in outcome.events]


def finding_actions(outcome: picr.Outcome) -> List[Tuple[picr.Finding, Action]]:
    return [
        (event.kind.finding, event.kind.action)
        for event in outcome.events
        if isinstance(event.kind, picr.FindingEvent)
    ]


def snapshot(store: PinStore) -> dict:
    return dict(store.iter())


def new_store(policy: PinPolicy) -> PinStore:
    return PinStore(policy)


def policy(**overrides) -> PinPolicy:
    return PinPolicy(**overrides)


class RegistryTests(unittest.TestCase):
    def test_repeated_standard_id_and_equal_level_preference(self) -> None:
        with self.assertRaises(picr.RegistryDuplicateSuiteError):
            SuiteRegistry.standard_with([(group.X25519, SuiteInfo.classical())])
        reg = SuiteRegistry.standard()
        for order in ([group.MLKEM768, HYBRID3], [HYBRID3, group.MLKEM768]):
            self.assertEqual(
                picr.expected(Offer.new(3, order), Offer.new(3, order[::-1]), reg),
                order[0],
            )

    def test_registry_owns_its_validated_rows(self) -> None:
        row = [CLASSICAL, SuiteInfo.classical()]
        reg = SuiteRegistry([row])
        row[1] = SuiteInfo.hybrid(5)
        self.assertEqual(reg.pq_level(CLASSICAL), 0)

    def test_registry_values_do_not_alias_the_table(self) -> None:
        info = SuiteInfo.classical()
        reg = SuiteRegistry([(CLASSICAL, info)])
        for exposed in (info, reg.get(CLASSICAL)):
            with self.subTest(exposed=exposed):
                vars(exposed)["pq_level"] = 5
                self.assertEqual(reg.pq_level(CLASSICAL), 0)

    def test_suite_registry_rejects_duplicate_ids(self) -> None:
        with self.assertRaises(picr.RegistryDuplicateSuiteError):
            SuiteRegistry([(HYBRID3, SuiteInfo.hybrid(3)), (HYBRID3, SuiteInfo.hybrid(3))])

    def test_suite_registry_rejects_pq_level_above_max(self) -> None:
        with self.assertRaises(picr.RegistryLevelAboveMaxError) as cm:
            SuiteRegistry([(HYBRID3, SuiteInfo.hybrid(picr.MAX_PQ_LEVEL + 1))])
        self.assertEqual(cm.exception.level, picr.MAX_PQ_LEVEL + 1)

    def test_standard_registry_contains_every_assigned_group(self) -> None:
        reg = SuiteRegistry.standard()
        entries = [
            (group.SECP256R1, SuiteInfo.classical()),
            (group.SECP384R1, SuiteInfo.classical()),
            (group.SECP521R1, SuiteInfo.classical()),
            (group.X25519, SuiteInfo.classical()),
            (group.X448, SuiteInfo.classical()),
            (group.MLKEM512, SuiteInfo.pq_only(1)),
            (group.MLKEM768, SuiteInfo.pq_only(3)),
            (group.MLKEM1024, SuiteInfo.pq_only(5)),
            (group.SECP256R1_MLKEM768, SuiteInfo.hybrid(3)),
            (group.X25519_MLKEM768, SuiteInfo.hybrid(3)),
            (group.SECP384R1_MLKEM1024, SuiteInfo.hybrid(5)),
            (group.SECP256R1_MLKEM512, SuiteInfo.hybrid(1)),
            (group.MLKEM512_X25519, SuiteInfo.hybrid(1)),
            (group.CURVESM2_MLKEM768, SuiteInfo.hybrid(3)),
            (group.MLKEM1024_X448, SuiteInfo.hybrid(5)),
        ]
        self.assertEqual(picr.STANDARD_REGISTRY_VERSION, 2)
        for sid, info in entries:
            self.assertEqual(reg.get(sid), info, hex(sid))
        self.assertIsNone(reg.get(group.PRIVATE_USE_START))

    def test_standard_with_accepts_private_use_and_not_redefinition(self) -> None:
        reg = SuiteRegistry.standard_with(
            [(group.PRIVATE_USE_START, SuiteInfo.hybrid(1)), (0xFEFF, SuiteInfo.pq_only(5))]
        )
        self.assertEqual(reg.get(group.PRIVATE_USE_START), SuiteInfo.hybrid(1))
        self.assertEqual(reg.get(0xFEFF), SuiteInfo.pq_only(5))
        self.assertEqual(reg.get(group.X25519_MLKEM768), SuiteInfo.hybrid(3))

        reg2 = SuiteRegistry.standard_with([(0x11F0, SuiteInfo.hybrid(3))])
        self.assertEqual(reg2.pq_level(0x11F0), 3)
        with self.assertRaises(picr.RegistryDuplicateSuiteError):
            SuiteRegistry.standard_with([(group.X25519, SuiteInfo.hybrid(5))])
        with self.assertRaises(picr.RegistryLevelAboveMaxError):
            SuiteRegistry.try_new([(0x0001, SuiteInfo.hybrid(picr.MAX_PQ_LEVEL + 1))])

    def test_registry_check_own_offer_names_first_unknown_suite(self) -> None:
        reg = registry()
        reg.check_own_offer([HYBRID3, CLASSICAL])
        with self.assertRaises(picr.UnknownSuiteError) as cm:
            reg.check_own_offer([HYBRID3, UNKNOWN, 0x7777])
        self.assertEqual(cm.exception.suite, UNKNOWN)
        # Suite 0 is an unknown suite too, not a missing answer.
        with self.assertRaises(picr.UnknownSuiteError) as cm:
            reg.check_own_offer([0])
        self.assertEqual(cm.exception.suite, 0)

    def test_without_takes_out_the_given_suites_and_nothing_else(self) -> None:
        private = group.PRIVATE_USE_START
        withdrawn = [group.X25519_MLKEM768, private]
        everything = SuiteRegistry.standard_with([(private, SuiteInfo.hybrid(1))])
        # An iterator can be read only once.
        rest = everything.without(iter(withdrawn))

        for suite in range(0x10000):
            info = everything.get(suite)
            if suite in withdrawn:
                self.assertIsNotNone(info, hex(suite))
                info = None
            self.assertEqual(rest.get(suite), info, hex(suite))
        with self.assertRaises(picr.UnknownSuiteError) as cm:
            rest.check_own_offer(withdrawn)
        self.assertEqual(cm.exception.suite, withdrawn[0])

        # A wrong id must not pass in silence, also not next to a right one.
        with self.assertRaises(picr.UnknownSuiteError) as cm:
            everything.without([private, UNKNOWN, 0x7777])
        self.assertEqual(cm.exception.suite, UNKNOWN)
        self.assertEqual(str(cm.exception), "suite 0x9999 is not in registry")
        with self.assertRaises(picr.UnknownSuiteError):
            rest.without([private])


class OfferTests(unittest.TestCase):
    def test_encode_and_verify_use_the_exact_suite_order_validated(self) -> None:
        class ChangingOrder(list):
            reads = 0

            def __iter__(self):
                self.reads += 1
                return super().__iter__() if self.reads == 1 else reversed(self)

        regular = Offer.new(0, [HYBRID3, CLASSICAL])
        with self.subTest("encode"):
            local = Offer(2, 0, ChangingOrder(regular.suites))
            self.assertEqual(local.encode(), regular.encode())
        with self.subTest("verify"):
            local = Offer(2, 0, ChangingOrder(regular.suites))
            self.assertEqual(picr.verify(local, regular, HYBRID3, registry()), HYBRID3)

    def test_oversized_offer_length_truncation_is_gone(self) -> None:
        offer = Offer.new(0, list(range(65)))
        with self.assertRaises(picr.OfferTooManySuitesError) as cm:
            offer.encode()
        self.assertEqual(cm.exception.count, 65)

        boundary = Offer.new(0, list(range(64)))
        self.assertTrue(boundary.encode())

    def test_offer_encoding_collisions_are_gone(self) -> None:
        first = Offer.new(0, [HYBRID1, HYBRID3])
        second = Offer.new(0, [HYBRID3, HYBRID1])
        third = Offer.new(1, [HYBRID1, HYBRID3])

        self.assertNotEqual(first.encode(), second.encode())
        self.assertNotEqual(first.encode(), third.encode())
        self.assertEqual(Offer.decode(first.encode()), first)
        self.assertEqual(Offer.decode(second.encode()), second)
        self.assertEqual(Offer.decode(third.encode()), third)

    def test_offer_decode_checks_large_count_before_allocating(self) -> None:
        for count in (65, 128, 255):
            buf = bytes([0x00, 0x02, 0x00, count])
            with self.assertRaises(picr.OfferTooManySuitesError) as cm:
                Offer.decode(buf)
            self.assertEqual(cm.exception.count, count)


class NegoTests(unittest.TestCase):
    def test_independent_registries_with_shared_attributes_agree(self) -> None:
        left = SuiteRegistry(
            [(HYBRID3, SuiteInfo.hybrid(3)), (HYBRID1, SuiteInfo.hybrid(1)), (0x9000, SuiteInfo.pq_only(5))]
        )
        right = SuiteRegistry(
            [(0x9001, SuiteInfo.classical()), (HYBRID1, SuiteInfo.hybrid(1)), (HYBRID3, SuiteInfo.hybrid(3))]
        )
        initiator = Offer.new(0, [HYBRID3, HYBRID1])
        responder = Offer.new(0, [HYBRID1, HYBRID3])
        self.assertEqual(picr.expected(initiator, responder, left), HYBRID3)
        self.assertEqual(picr.expected(initiator, responder, right), HYBRID3)

    def test_verify_as_keeps_both_sides_on_same_expected_suite(self) -> None:
        reg = registry()
        initiator = Offer.new(0, [HYBRID5, HYBRID3])
        responder = Offer.new(0, [HYBRID3, HYBRID5])

        self.assertEqual(picr.verify(initiator, responder, HYBRID5, reg), HYBRID5)
        with self.assertRaises(picr.MismatchError) as cm:
            picr.verify(responder, initiator, HYBRID5, reg)
        self.assertEqual(cm.exception.expected, HYBRID3)
        self.assertEqual(cm.exception.actual, HYBRID5)

        self.assertEqual(
            picr.verify_as(Role.Initiator, initiator, responder, HYBRID5, reg),
            HYBRID5,
        )
        self.assertEqual(
            picr.verify_as(Role.Responder, responder, initiator, HYBRID5, reg),
            HYBRID5,
        )


class PinStoreTests(unittest.TestCase):
    def test_frozen_pin_dicts_do_not_alias_store_state(self) -> None:
        for access in ("restore", "pin", "iter"):
            with self.subTest(access=access):
                store = new_store(policy())
                source = Pin(level=3, binding=False, last_refreshed=1)
                self.assertTrue(store.restore("peer", source))
                exposed = {"restore": source, "pin": store.pin("peer", 1),
                           "iter": dict(store.iter())["peer"]}[access]
                # Frozen dataclasses still expose a writable field dictionary.
                vars(exposed)["level"] = 0
                self.assertEqual(store.required_pq_level("peer", 1), 3)

    def test_unauthenticated_epoch_poisoning_is_gone(self) -> None:
        reg = registry()
        store = new_store(policy())

        outcome = store.observe_unauthenticated("peer", session(0, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(kinds(outcome), [picr.Unauthenticated()])
        self.assertTrue(store.is_empty())

        outcome = store.observe("peer", session(1, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(kinds(outcome), [picr.Raised(from_=0, to=3)])
        self.assertEqual(store.pin("peer", 1).level, 3)

    def test_unauthenticated_session_touches_no_state_but_floor_refuses(self) -> None:
        reg = registry()
        store = new_store(policy(global_min_pq_level=1))

        outcome = store.observe_unauthenticated("peer", session(0, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(kinds(outcome), [picr.Unauthenticated()])
        self.assertTrue(store.is_empty())

        store.observe("peer", session(1, HYBRID3, False), reg)
        before = snapshot(store)

        outcome = store.observe_unauthenticated("peer", session(2, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            kinds(outcome),
            [
                picr.FindingEvent(
                    finding=picr.BelowGlobalFloor(floor=1, actual=0),
                    action=Action.Refuse,
                ),
                picr.Unauthenticated(),
            ],
        )
        self.assertEqual(snapshot(store), before)

    def test_static_pin_is_not_applied_to_unauthenticated_sessions(self) -> None:
        reg = registry()
        store = new_store(policy())
        store.set_static_pin("peer", 5)

        outcome = store.observe_unauthenticated("peer", session(0, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(kinds(outcome), [picr.Unauthenticated()])

        outcome = store.observe("peer", session(1, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(outcome),
            [(picr.BelowStaticPin(pinned=5, actual=0), Action.Refuse)],
        )
        self.assertTrue(store.is_empty())

    def test_clear_static_pin_removes_only_that_peers_refusal(self) -> None:
        reg = registry()
        store = new_store(policy())
        store.set_static_pin("pinned", 3)
        store.set_static_pin("other", 5)
        store.observe("learned", session(0, HYBRID3, False), reg)

        refused = store.observe("pinned", session(0, CLASSICAL, False), reg)
        self.assertEqual(refused.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(refused),
            [(picr.BelowStaticPin(pinned=3, actual=0), Action.Refuse)],
        )

        store.clear_static_pin("pinned")
        accepted = store.observe("pinned", session(1, CLASSICAL, False), reg)
        self.assertEqual(accepted.verdict, Verdict.Accept)
        self.assertEqual(finding_actions(accepted), [])
        self.assertEqual(store.required_pq_level("pinned", 1), 0)

        still_refused = store.observe("other", session(1, HYBRID3, False), reg)
        self.assertEqual(still_refused.verdict, Verdict.Refuse)
        self.assertEqual(store.required_pq_level("other", 1), 5)

        self.assertEqual(
            store.pin("learned", 1),
            Pin(level=3, binding=False, last_refreshed=0, last_suite=HYBRID3),
        )

        # Clearing a peer with no static pin is a no-op.
        store.clear_static_pin("absent")
        store.clear_static_pin("pinned")
        again = store.observe("other", session(2, HYBRID3, False), reg)
        self.assertEqual(again.verdict, Verdict.Refuse)

    def test_default_pinned_weakening_refuses_and_log_is_explicit_opt_out(self) -> None:
        reg = registry()

        strict = new_store(policy())
        strict.observe("peer", session(0, HYBRID3, False), reg)
        before = snapshot(strict)
        refused = strict.observe("peer", session(1, CLASSICAL, False), reg)
        self.assertEqual(refused.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(refused),
            [(picr.SuiteWeakened(pinned=3, actual=0), Action.Refuse)],
        )
        self.assertEqual(snapshot(strict), before)

        logging = new_store(policy(on_weakened=Action.Log))
        logging.observe("peer", session(0, HYBRID3, False), reg)
        accepted = logging.observe("peer", session(1, CLASSICAL, False), reg)
        self.assertEqual(accepted.verdict, Verdict.Accept)
        self.assertEqual(
            finding_actions(accepted),
            [(picr.SuiteWeakened(pinned=3, actual=0), Action.Log)],
        )
        self.assertEqual(logging.pin("peer", 1).level, 3)

    def test_unbound_hybrid_starvation_is_gone(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Log, max_age=10))

        for time in (0, 5):
            outcome = store.observe("peer", session(time, HYBRID3, False), reg)
            self.assertEqual(outcome.verdict, Verdict.Accept)
        continued = store.observe("peer", session(11, HYBRID3, False), reg)
        self.assertEqual(continued.verdict, Verdict.Accept)
        self.assertFalse(any(isinstance(k, picr.Expired) for k in kinds(continued)))
        self.assertEqual(store.pin("peer", 11).last_refreshed, 11)

        stripped = store.observe("peer", session(12, CLASSICAL, False), reg)
        self.assertEqual(
            finding_actions(stripped),
            [(picr.SuiteWeakened(pinned=3, actual=0), Action.Log)],
        )

    def test_within_class_downgrade_is_visible_as_pq_level_drop(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Log))

        store.observe("peer", session(0, HYBRID5, False), reg)
        outcome = store.observe("peer", session(1, HYBRID1, False), reg)
        self.assertEqual(
            finding_actions(outcome),
            [(picr.SuiteWeakened(pinned=5, actual=1), Action.Log)],
        )
        self.assertEqual(store.pin("peer", 1).level, 5)

    def test_strong_evidence_survives_forced_classical_session(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Log))

        strong = store.observe("peer", session(0, HYBRID5, True), reg)
        self.assertEqual(
            kinds(strong),
            [picr.Raised(from_=0, to=5), picr.BindingPinned()],
        )

        stripped = store.observe("peer", session(1, CLASSICAL, False), reg)
        self.assertEqual(stripped.verdict, Verdict.Accept)
        self.assertEqual(
            finding_actions(stripped),
            [
                (picr.SuiteWeakened(pinned=5, actual=0), Action.Log),
                (picr.BindingLost(), Action.Log),
            ],
        )
        pin = store.pin("peer", 1)
        self.assertEqual(pin.level, 5)
        self.assertTrue(pin.binding)

    def test_binding_evidence_survives_next_unbound_session(self) -> None:
        reg = registry()
        store = new_store(policy())

        bound = store.observe("peer", session(0, HYBRID5, True), reg)
        self.assertEqual(
            kinds(bound),
            [picr.Raised(from_=0, to=5), picr.BindingPinned()],
        )

        unbound = store.observe("peer", session(1, HYBRID5, False), reg)
        self.assertEqual(
            finding_actions(unbound),
            [(picr.BindingLost(), Action.Log)],
        )
        pin = store.pin("peer", 1)
        self.assertEqual(pin.level, 5)
        self.assertTrue(pin.binding)

    def test_watermark_is_max_not_min_of_observed_levels(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Log))

        store.observe("peer", session(0, HYBRID5, False), reg)
        lower = store.observe("peer", session(1, HYBRID3, False), reg)
        self.assertEqual(
            finding_actions(lower),
            [(picr.SuiteWeakened(pinned=5, actual=3), Action.Log)],
        )
        self.assertEqual(store.pin("peer", 1).level, 5)

    def test_mlkem1024x448_raises_pin_and_mlkem512_stays_refused(self) -> None:
        reg = SuiteRegistry.standard()
        store = new_store(policy())

        store.observe("peer", session(0, HYBRID3, False), reg)
        self.assertEqual(store.pin("peer", 0).level, 3)
        raised = store.observe("peer", session(1, group.MLKEM1024_X448, False), reg)
        self.assertEqual(raised.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(raised),
            [picr.Raised(from_=3, to=5), picr.SuiteChanged(from_=HYBRID3)],
        )
        self.assertEqual(store.pin("peer", 1).level, 5)
        refused = store.observe("peer", session(2, group.SECP256R1_MLKEM512, False), reg)
        self.assertEqual(refused.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(refused),
            [(picr.SuiteWeakened(pinned=5, actual=1), Action.Refuse)],
        )

    def test_upgrade_raises_immediately_after_lower_pin(self) -> None:
        reg = registry()
        store = new_store(policy())

        lower = store.observe("peer", session(0, HYBRID3, False), reg)
        self.assertEqual(kinds(lower), [picr.Raised(from_=0, to=3)])
        higher = store.observe("peer", session(1, HYBRID5, False), reg)
        self.assertEqual(
            kinds(higher),
            [picr.Raised(from_=3, to=5), picr.SuiteChanged(from_=HYBRID3)],
        )
        self.assertEqual(
            store.pin("peer", 1),
            Pin(level=5, binding=False, last_refreshed=1, last_suite=HYBRID5),
        )

    def test_refresh_watermark_never_moves_backwards(self) -> None:
        reg = registry()
        store = new_store(policy(max_age=60))

        store.observe("peer", session(0, HYBRID3, False), reg)
        store.observe("peer", session(90, HYBRID3, False), reg)
        store.observe("peer", session(50, HYBRID3, False), reg)
        self.assertEqual(store.pin("peer", 90).last_refreshed, 90)

        later = store.observe("peer", session(149, HYBRID3, False), reg)
        self.assertFalse(any(isinstance(k, picr.Expired) for k in kinds(later)))

    def test_bound_classical_session_pins_binding_then_unbound_is_lost(self) -> None:
        reg = registry()
        store = new_store(policy())

        bound = store.observe("peer", session(0, CLASSICAL, True), reg)
        self.assertEqual(kinds(bound), [picr.BindingPinned()])
        self.assertEqual(
            store.pin("peer", 0),
            Pin(level=0, binding=True, last_refreshed=0, last_suite=CLASSICAL),
        )

        unbound = store.observe("peer", session(1, CLASSICAL, False), reg)
        self.assertEqual(unbound.verdict, Verdict.Accept)
        self.assertEqual(
            finding_actions(unbound),
            [(picr.BindingLost(), Action.Log)],
        )
        self.assertEqual(
            store.pin("peer", 1),
            Pin(level=0, binding=True, last_refreshed=0, last_suite=CLASSICAL),
        )

    def test_level_zero_without_binding_is_not_evidence(self) -> None:
        reg = registry()
        store = new_store(policy(max_age=10))

        outcome = store.observe("peer", session(0, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(outcome.events, [])
        self.assertTrue(store.is_empty())

        store.observe("peer", session(1, HYBRID1, False), reg)
        self.assertEqual(store.pin("peer", 1).last_refreshed, 1)

        store.observe("peer", session(5, CLASSICAL, False), reg)
        self.assertEqual(store.pin("peer", 9).last_refreshed, 1)

        outcome = store.observe("peer", session(11, HYBRID1, False), reg)
        self.assertTrue(
            any(isinstance(k, picr.Expired) and k.level == 1 and not k.binding for k in kinds(outcome))
        )

    def test_unknown_suite_is_level_zero(self) -> None:
        reg = registry()
        store = new_store(policy())

        for peer, suite in (("unbound-unknown", UNKNOWN), ("unbound-none", None)):
            outcome = store.observe(peer, session(0, suite, False), reg)
            self.assertEqual(outcome.verdict, Verdict.Accept)
            self.assertEqual(
                kinds(outcome),
                [picr.FindingEvent(finding=picr.SuiteUnknown(), action=Action.Log)],
            )
            self.assertIsNone(store.pin(peer, 0))

        # A claimed binding needs a proof. One from a registry that knows the
        # suite does not make it known here, and without a suite there is no
        # claim to make.
        wider = SuiteRegistry([(UNKNOWN, SuiteInfo.hybrid(3))])
        offer = Offer.new(0, [UNKNOWN])
        proof = picr.verify_binding(offer, offer, UNKNOWN, wider)
        outcome = store.observe("bound-unknown", Session.bound(1, proof), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(outcome),
            [picr.FindingEvent(finding=picr.SuiteUnknown(), action=Action.Log)],
        )
        self.assertIsNone(store.pin("bound-unknown", 1))
        with self.assertRaises(TypeError):
            Session.bound(1, None)

        refusing = new_store(policy(on_unknown_suite=Action.Refuse))
        outcome = refusing.observe("peer", Session.bound(0, proof), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(outcome),
            [(picr.SuiteUnknown(), Action.Refuse)],
        )
        self.assertTrue(refusing.is_empty())

    def test_binding_claim_without_a_known_suite_is_ignored(self) -> None:
        reg = registry()
        store = new_store(policy())
        # The proof comes from a registry that knows one suite more.
        wider = SuiteRegistry([(0x7777, SuiteInfo.hybrid(3))])
        offer = Offer.new(0, [0x7777])
        proof = picr.verify_binding(offer, offer, 0x7777, wider)
        store.observe("peer", Session.unbound(0, None), reg)
        store.observe("peer", Session.bound(0, proof), reg)
        self.assertIsNone(store.pin("peer", 0))

    def test_refused_session_changes_nothing(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Refuse))

        store.observe("peer", session(0, HYBRID3, False), reg)
        before = snapshot(store)

        outcome = store.observe("peer", session(1, HYBRID1, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            kinds(outcome),
            [
                picr.FindingEvent(
                    finding=picr.SuiteWeakened(pinned=3, actual=1),
                    action=Action.Refuse,
                )
            ],
        )
        self.assertEqual(snapshot(store), before)

    def test_refused_session_does_not_delete_stale_record(self) -> None:
        reg = registry()
        store = new_store(policy(global_min_pq_level=1, max_age=10))

        store.observe("peer", session(0, HYBRID3, False), reg)
        before = snapshot(store)

        outcome = store.observe("peer", session(10, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(snapshot(store), before)

    def test_lazy_expiry_deletes_record_and_reports_post_expiry(self) -> None:
        reg = registry()
        store = new_store(policy(max_age=10))

        store.observe("peer", session(0, HYBRID3, False), reg)
        outcome = store.observe("peer", session(10, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(outcome),
            [
                picr.Expired(level=3, binding=False),
                picr.FindingEvent(
                    finding=picr.PostExpiryBelowPrior(prior=3, actual=0),
                    action=Action.Log,
                ),
            ],
        )
        self.assertTrue(store.is_empty())
        self.assertIsNone(store.pin("peer", 10))

    def test_post_expiry_below_prior_is_always_logged_not_refused(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Refuse, max_age=10))

        store.observe("peer", session(0, HYBRID3, False), reg)
        outcome = store.observe("peer", session(10, HYBRID1, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(outcome),
            [
                picr.Expired(level=3, binding=False),
                picr.FindingEvent(
                    finding=picr.PostExpiryBelowPrior(prior=3, actual=1),
                    action=Action.Log,
                ),
                picr.Raised(from_=0, to=1),
            ],
        )
        self.assertEqual(store.pin("peer", 10).level, 1)

    def test_post_expiry_any_lower_level_is_reported(self) -> None:
        reg = registry()
        for suite, actual in ((CLASSICAL, 0), (HYBRID1, 1), (HYBRID2, 2)):
            store = new_store(policy(max_age=10))
            store.observe("peer", session(0, HYBRID3, False), reg)
            outcome = store.observe("peer", session(10, suite, False), reg)
            self.assertIn(
                (picr.PostExpiryBelowPrior(prior=3, actual=actual), Action.Log),
                finding_actions(outcome),
            )

        store = new_store(policy(max_age=10))
        store.observe("peer", session(0, HYBRID3, False), reg)
        outcome = store.observe("peer", session(10, HYBRID3, False), reg)
        self.assertFalse(
            any(isinstance(k, picr.PostExpiryBelowPrior) for k in kinds(outcome))
        )

    def test_post_expiry_binding_loss_is_reported(self) -> None:
        reg = registry()
        store = new_store(policy(max_age=10))
        store.observe("peer", session(0, CLASSICAL, True), reg)
        outcome = store.observe("peer", session(20, CLASSICAL, False), reg)
        self.assertIn(
            (picr.PostExpiryBindingLost(), Action.Log),
            finding_actions(outcome),
        )

    def test_weakened_finding_does_not_block_later_refresh(self) -> None:
        reg = registry()
        store = new_store(policy(on_weakened=Action.Log, max_age=60))

        store.observe("peer", session(0, HYBRID3, False), reg)
        weakened = store.observe("peer", session(1, HYBRID1, False), reg)
        self.assertEqual(
            finding_actions(weakened),
            [(picr.SuiteWeakened(pinned=3, actual=1), Action.Log)],
        )

        refreshed = store.observe("peer", session(2, HYBRID3, False), reg)
        self.assertEqual(refreshed.events, [])
        self.assertEqual(store.pin("peer", 2).last_refreshed, 2)

        later = store.observe("peer", session(61, HYBRID3, False), reg)
        self.assertFalse(any(isinstance(k, picr.Expired) for k in kinds(later)))

    def test_binding_lost_refuse_prevents_refresh(self) -> None:
        reg = registry()
        store = new_store(policy(on_binding_lost=Action.Refuse, max_age=100))

        store.observe("peer", session(0, HYBRID3, True), reg)
        before = snapshot(store)

        outcome = store.observe("peer", session(50, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            kinds(outcome),
            [picr.FindingEvent(finding=picr.BindingLost(), action=Action.Refuse)],
        )
        self.assertEqual(snapshot(store), before)
        self.assertEqual(store.pin("peer", 50).last_refreshed, 0)

    def test_bound_session_below_watermark_is_weakened(self) -> None:
        reg = registry()
        store = new_store(policy(max_age=10, on_weakened=Action.Log))

        store.observe("peer", session(0, HYBRID3, False), reg)
        # A verified binding covers only what its offers list, so a bound
        # session below the pin is compared against the level too.
        low_bound = store.observe("peer", session(5, CLASSICAL, True), reg)
        self.assertEqual(
            kinds(low_bound),
            [
                picr.FindingEvent(
                    finding=picr.SuiteWeakened(pinned=3, actual=0),
                    action=Action.Log,
                ),
                picr.BindingPinned(),
            ],
        )
        self.assertEqual(store.pin("peer", 5).last_refreshed, 0)

        refused = new_store(policy(max_age=10))
        refused.observe("peer", session(0, HYBRID3, False), reg)
        before = refused.pin("peer", 0)
        low_bound = refused.observe("peer", session(5, CLASSICAL, True), reg)
        self.assertEqual(low_bound.verdict, Verdict.Refuse)
        self.assertEqual(refused.pin("peer", 5), before)

        at_expiry = store.observe("peer", session(10, HYBRID3, False), reg)
        self.assertEqual(
            kinds(at_expiry),
            [
                picr.Expired(level=3, binding=True),
                picr.FindingEvent(
                    finding=picr.PostExpiryBindingLost(), action=Action.Log
                ),
                picr.Raised(from_=0, to=3),
            ],
        )

    def test_capacity_purges_stale_records_before_accepting_new_peer(self) -> None:
        reg = registry()
        store = new_store(policy(capacity=2, max_age=10))

        store.observe("old", session(0, HYBRID3, False), reg)
        store.observe("live", session(0, HYBRID3, False), reg)
        store.observe("live", session(9, HYBRID3, False), reg)

        outcome = store.observe("new", session(10, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(len(outcome.events), 2)
        self.assertEqual(outcome.events[0].peer, "old")
        self.assertEqual(outcome.events[0].time, 10)
        self.assertIsNone(outcome.events[0].suite)
        self.assertFalse(outcome.events[0].binding_verified)
        self.assertEqual(outcome.events[0].kind, picr.Expired(level=3, binding=False))
        self.assertEqual(outcome.events[1].peer, "new")
        self.assertEqual(outcome.events[1].kind, picr.Raised(from_=0, to=3))

        self.assertEqual(store.len(), 2)
        self.assertIsNone(store.pin("old", 10))
        self.assertIsNotNone(store.pin("live", 10))
        self.assertIsNotNone(store.pin("new", 10))

    def test_capacity_purge_reports_expired_victim_level_and_binding(self) -> None:
        reg = registry()
        store = new_store(policy(capacity=2, max_age=10))

        store.observe("victim", session(0, HYBRID5, True), reg)
        store.observe("sybil-1", session(0, HYBRID5, True), reg)
        store.observe("sybil-1", session(9, HYBRID5, True), reg)
        self.assertIsNotNone(store.pin("victim", 9))

        purge = store.observe("sybil-2", session(11, HYBRID5, True), reg)
        victim_expiry = next(e for e in purge.events if e.peer == "victim")
        self.assertEqual(victim_expiry.time, 11)
        self.assertIsNone(victim_expiry.suite)
        self.assertFalse(victim_expiry.binding_verified)
        self.assertEqual(victim_expiry.kind, picr.Expired(level=5, binding=True))
        self.assertIsNone(store.pin("victim", 11))

        stripped = store.observe("victim", session(12, CLASSICAL, False), reg)
        self.assertEqual(stripped.verdict, Verdict.Accept)
        self.assertEqual(stripped.events, [])

    def test_capacity_never_evicts_live_pin_and_emits_store_full(self) -> None:
        reg = registry()
        store = new_store(policy(capacity=1, max_age=100))

        store.observe("first", session(0, HYBRID3, False), reg)
        before = snapshot(store)

        outcome = store.observe("new", session(1, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(len(outcome.events), 1)
        self.assertEqual(outcome.events[0].peer, "new")
        self.assertEqual(outcome.events[0].kind, picr.StoreFull())

        self.assertEqual(store.len(), 1)
        self.assertIsNotNone(store.pin("first", 1))
        self.assertNotIn("new", snapshot(store))
        self.assertEqual(snapshot(store), before)

    def test_reset_deletes_record_but_leaves_static_pin(self) -> None:
        reg = registry()
        store = new_store(policy())
        store.set_static_pin("peer", 2)

        store.observe("peer", session(0, HYBRID3, True), reg)
        reset = store.reset("peer", 5)
        self.assertEqual(
            reset,
            picr.AuditEvent(
                peer="peer",
                time=5,
                suite=None,
                binding_verified=False,
                kind=picr.Reset(level=3, binding=True),
            ),
        )
        self.assertIsNone(store.pin("peer", 5))
        self.assertTrue(store.is_empty())
        self.assertEqual(store.required_pq_level("peer", 5), 2)

        outcome = store.observe("peer", session(6, CLASSICAL, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(outcome),
            [(picr.BelowStaticPin(pinned=2, actual=0), Action.Refuse)],
        )
        self.assertTrue(store.is_empty())

    def test_static_pin_violation_always_refuses(self) -> None:
        reg = registry()
        store = new_store(policy())
        store.set_static_pin("peer", 2)

        for time in (0, 1_000_000):
            outcome = store.observe("peer", session(time, HYBRID1, False), reg)
            self.assertEqual(outcome.verdict, Verdict.Refuse)
            self.assertEqual(
                kinds(outcome),
                [
                    picr.FindingEvent(
                        finding=picr.BelowStaticPin(pinned=2, actual=1),
                        action=Action.Refuse,
                    )
                ],
            )
        self.assertTrue(store.is_empty())

    def test_required_pq_level_and_binding_expected_use_live_state(self) -> None:
        reg = registry()
        store = new_store(policy(global_min_pq_level=1, max_age=10))
        store.set_static_pin("peer", 2)

        self.assertEqual(store.required_pq_level("stranger", 0), 1)
        self.assertFalse(store.binding_expected("stranger", 0))

        store.observe("peer", session(0, HYBRID3, True), reg)
        self.assertEqual(store.required_pq_level("peer", 1), 3)
        self.assertTrue(store.binding_expected("peer", 1))

        self.assertEqual(store.required_pq_level("peer", 10), 2)
        self.assertFalse(store.binding_expected("peer", 10))

    def test_restore_validates_levels_and_capacity(self) -> None:
        valid = Pin(level=3, binding=True, last_refreshed=0)

        store = new_store(policy())
        self.assertFalse(store.restore("bad-level", Pin(level=6, binding=True, last_refreshed=0)))
        self.assertTrue(store.is_empty())
        self.assertTrue(store.restore("good", valid))
        self.assertEqual(store.pin("good", 0), valid)

        capped = new_store(policy(capacity=1))
        self.assertTrue(capped.restore("first", valid))
        self.assertFalse(capped.restore("second", valid))
        replacement = Pin(level=2, binding=True, last_refreshed=0)
        self.assertTrue(capped.restore("first", replacement))
        self.assertEqual(capped.len(), 1)
        self.assertEqual(capped.pin("first", 0), replacement)

    def test_restore_rejects_inconsistent_records(self) -> None:
        store = new_store(policy())
        self.assertFalse(store.restore("no-evidence", Pin(level=0, binding=False, last_refreshed=0)))
        self.assertFalse(store.restore("high-level", Pin(level=6, binding=True, last_refreshed=0)))
        self.assertTrue(store.is_empty())

        self.assertTrue(store.restore("binding-only", Pin(level=0, binding=True, last_refreshed=0)))
        self.assertTrue(store.restore("pq-only", Pin(level=3, binding=False, last_refreshed=0)))
        self.assertEqual(store.len(), 2)

    def test_reset_leftover_state_is_gone(self) -> None:
        reg = registry()
        store = new_store(policy())
        store.observe("peer", session(0, HYBRID3, False), reg)

        reset = store.reset("peer", 1)
        self.assertEqual(reset.kind, picr.Reset(level=3, binding=False))
        self.assertTrue(store.is_empty())

        resumed = session(2, HYBRID3, False)
        outcome = store.observe("peer", resumed, reg)
        fresh = new_store(policy())
        fresh_outcome = fresh.observe("peer", resumed, reg)
        self.assertEqual(outcome, fresh_outcome)
        self.assertEqual(store.pin("peer", 2), fresh.pin("peer", 2))

    def test_different_preference_orders_refuse_below_the_pin(self) -> None:
        reg = registry()
        alice = new_store(policy(on_weakened=Action.Refuse))
        alice_offer = Offer.new(0, [CLASSICAL, HYBRID3])
        bob_offer = Offer.new(0, [HYBRID3, CLASSICAL])

        # Bob dials: his order picks the hybrid, and Alice pins Bob at 3.
        picked = picr.verify_as(Role.Responder, alice_offer, bob_offer, HYBRID3, reg)
        first = alice.observe("bob", session(0, picked, True), reg)
        self.assertEqual(first.verdict, Verdict.Accept)
        self.assertEqual(alice.pin("bob", 0).level, 3)

        # Alice dials: her own order honestly picks classical. The offers
        # verify, but a binding covers only what the offers list, so the
        # store cannot tell this from a downgrade and refuses it.
        picked = picr.verify_as(Role.Initiator, alice_offer, bob_offer, CLASSICAL, reg)
        second = alice.observe("bob", session(1, picked, True), reg)
        self.assertEqual(second.verdict, Verdict.Refuse)
        self.assertEqual(
            finding_actions(second),
            [(picr.SuiteWeakened(pinned=3, actual=0), Action.Refuse)],
        )

        # With both offers ordered strongest first, either side's order
        # picks the hybrid, and the session is accepted.
        alice_offer = Offer.new(0, [HYBRID3, CLASSICAL])
        picked = picr.verify_as(Role.Initiator, alice_offer, bob_offer, HYBRID3, reg)
        third = alice.observe("bob", session(2, picked, True), reg)
        self.assertEqual(third.verdict, Verdict.Accept)
        self.assertEqual(finding_actions(third), [])

    def test_audit_events_carry_session_context(self) -> None:
        reg = registry()
        store = new_store(policy())
        bound = session(42, HYBRID3, True)

        outcome = store.observe("peer", bound, reg)
        self.assertEqual(len(outcome.events), 2)
        for event in outcome.events:
            self.assertEqual(event.peer, "peer")
            self.assertEqual(event.time, 42)
            self.assertEqual(event.suite, HYBRID3)
            self.assertTrue(event.binding_verified)

        reset = store.reset("peer", 43)
        self.assertEqual(reset.peer, "peer")
        self.assertEqual(reset.time, 43)
        self.assertIsNone(reset.suite)
        self.assertFalse(reset.binding_verified)

    def test_pin_boundaries_are_immutable(self) -> None:
        """Restore inputs, pin getters, and iter exports share only frozen
        records, so normal caller mutation cannot rewrite store state."""
        store = new_store(policy())
        source = Pin(level=3, binding=True, last_refreshed=0, last_suite=HYBRID3)
        want = Pin(level=3, binding=True, last_refreshed=0, last_suite=HYBRID3)
        self.assertTrue(store.restore("peer", source))

        def assert_frozen(pin: Pin) -> None:
            for field, bad in [
                ("level", 0),
                ("binding", False),
                ("last_refreshed", 999),
                ("last_suite", HYBRID5),
            ]:
                with self.subTest(field=field):
                    with self.assertRaises(FrozenInstanceError):
                        setattr(pin, field, bad)

        assert_frozen(source)
        returned = store.pin("peer", 0)
        self.assertIsNotNone(returned)
        assert_frozen(returned)
        assert_frozen(snapshot(store)["peer"])
        self.assertEqual(store.pin("peer", 0), want)

    def test_shallow_copy_shares_purge_bound(self) -> None:
        store = new_store(policy(capacity=1, max_age=1))
        alias = copy(store)
        self.assertTrue(alias.restore("old", Pin(3, False, 1)))
        out = store.observe("new", session(2, HYBRID5, False), registry())
        self.assertIn(picr.Expired(level=3, binding=False), kinds(out))
        self.assertIsNotNone(alias.pin("new", 2))
        self.assertEqual(len(store), 1)

    def test_purge_bound_covers_restored_stale_record(self) -> None:
        reg = registry()
        store = new_store(policy(capacity=1, max_age=10))
        old = Pin(level=5, binding=True, last_refreshed=0)
        self.assertTrue(store.restore("old", old))

        out = store.observe("new", session(20, HYBRID5, True), reg)
        self.assertIn(picr.Expired(level=5, binding=True), kinds(out))
        self.assertNotIn(picr.StoreFull(), kinds(out))
        self.assertIsNotNone(store.pin("new", 20))

    def test_purge_bound_is_recomputed_after_a_purge(self) -> None:
        reg = registry()
        store = new_store(policy(capacity=2, max_age=100))
        store.observe("a", session(0, HYBRID5, True), reg)
        store.observe("b", session(50, HYBRID5, True), reg)

        early = store.observe("x", session(99, HYBRID5, True), reg)
        self.assertEqual(kinds(early), [picr.StoreFull()])

        first = store.observe("c", session(100, HYBRID5, True), reg)
        self.assertIsNone(store.pin("a", 100))
        self.assertIsNotNone(store.pin("c", 100))
        self.assertNotIn(picr.StoreFull(), kinds(first))

        mid = store.observe("y", session(149, HYBRID5, True), reg)
        self.assertEqual(kinds(mid), [picr.StoreFull()])

        second = store.observe("d", session(150, HYBRID5, True), reg)
        self.assertNotIn(picr.StoreFull(), kinds(second))
        self.assertIsNotNone(store.pin("d", 150))

    def test_full_store_is_not_searched_before_a_pin_can_expire(self) -> None:
        # Otherwise every new peer costs a look at every record.
        reg = registry()
        store = new_store(policy(capacity=2, max_age=100))
        store.observe("a", session(0, HYBRID5, True), reg)
        store.observe("b", session(10, HYBRID5, True), reg)
        store.observe("a", session(50, HYBRID5, True), reg)
        searches = 0

        def items(pins):
            nonlocal searches
            searches += 1
            return dict.items(pins)

        with patch.object(type(store._pins), "items", items):
            # The search at 105 finds nothing, and 110 as the next time.
            for time, expected in ((99, 0), (105, 1), (109, 1), (110, 2)):
                out = store.observe(f"new-{time}", session(time, HYBRID5, True), reg)
                self.assertEqual(searches, expected)
                self.assertEqual(picr.StoreFull() in kinds(out), time < 110)

    def test_restore_overwrites_live_higher_pin_with_lower(self) -> None:
        # restore() trusts its storage: a lower record replaces a live
        # higher pin outright, so the watermark drops. Matches the Go
        # Restore, which assigns the record unconditionally.
        reg = registry()
        store = new_store(policy())
        store.observe("peer", session(0, HYBRID5, True), reg)
        self.assertEqual(store.pin("peer", 1).level, 5)

        lower = Pin(level=3, binding=False, last_refreshed=1, last_suite=HYBRID3)
        self.assertTrue(store.restore("peer", lower))
        self.assertEqual(store.pin("peer", 1), lower)
        self.assertEqual(store.required_pq_level("peer", 1), 3)
        self.assertFalse(store.binding_expected("peer", 1))

    def test_restore_stale_snapshot_replaces_fresher_live_pin(self) -> None:
        # A snapshot older than the live record overwrites its
        # last_refreshed backwards. Here the live pin (refreshed at 8)
        # would still be live at 12, but the restored snapshot (refreshed
        # at 0) is stale at 12, so the peer's next session expires it.
        reg = registry()
        store = new_store(policy(max_age=10))
        store.observe("peer", session(0, HYBRID3, False), reg)
        store.observe("peer", session(8, HYBRID3, False), reg)
        self.assertEqual(store.pin("peer", 12).last_refreshed, 8)

        stale = Pin(level=3, binding=False, last_refreshed=0, last_suite=HYBRID3)
        self.assertTrue(store.restore("peer", stale))
        self.assertIsNone(store.pin("peer", 12))
        self.assertEqual(store.required_pq_level("peer", 12), 0)

        outcome = store.observe("peer", session(12, HYBRID3, False), reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(outcome),
            [picr.Expired(level=3, binding=False), picr.Raised(from_=0, to=3)],
        )
        self.assertEqual(store.pin("peer", 12).last_refreshed, 12)


class PolicyTests(unittest.TestCase):
    def test_pin_policy_reference_defaults(self) -> None:
        self.assertEqual(PinPolicy(), PinPolicy(
            global_min_pq_level=0, on_weakened=Action.Refuse,
            on_binding_lost=Action.Log, on_unknown_suite=Action.Log,
            max_age=180 * 86400, capacity=100_000,
        ))

    def test_pin_policy_validation_reports_each_config_error(self) -> None:
        cases = [
            (policy(global_min_pq_level=picr.MAX_PQ_LEVEL + 1), picr.GlobalMinAboveMaxError),
            (policy(max_age=0), picr.ZeroMaxAgeError),
            (policy(capacity=0), picr.ZeroCapacityError),
        ]
        for pol, err_cls in cases:
            with self.assertRaises(err_cls):
                pol.validate()
            with self.assertRaises(err_cls):
                PinStore(pol)

        PinStore(policy())

    def test_set_static_pin_rejects_level_above_max(self) -> None:
        store = new_store(policy())
        with self.assertRaises(picr.StaticPinAboveMaxError):
            store.set_static_pin("peer", picr.MAX_PQ_LEVEL + 1)
        store.set_static_pin("peer", picr.MAX_PQ_LEVEL)


class UnobservableTests(unittest.TestCase):
    def test_observe_does_not_use_a_mutated_unobservable_claim(self) -> None:
        store = new_store(policy(global_min_pq_level=3))
        s = Session.unobservable(1)
        with self.assertRaises(AttributeError):
            s._suite = HYBRID3
        with self.assertRaises(TypeError):
            vars(s)
        # Around the class, as hostile code could.
        object.__setattr__(s, "_suite", HYBRID3)
        with self.assertRaises(ValueError):
            store.observe("peer", s, registry())
        self.assertTrue(store.is_empty())

    def test_unobservable_session_neither_reads_nor_writes_record(self) -> None:
        """Spec 7.2 rule 8: an unobservable session is level 0 for floors
        but never touches the learned record, even a stale one."""
        reg = registry()
        store = new_store(policy(max_age=100))
        store.observe("peer", session(0, HYBRID3, False), reg)
        before = dict(store.iter())

        unobserved = picr.Session.unobservable(200)
        outcome = store.observe("peer", unobserved, reg)
        self.assertEqual(outcome.verdict, Verdict.Accept)
        self.assertEqual(
            kinds(outcome),
            [
                picr.FindingEvent(
                    finding=picr.SuiteUnknown(), action=Action.Log
                ),
                picr.TransportUnobserved(),
            ],
        )
        self.assertEqual(dict(store.iter()), before)

    def test_unobservable_session_rejects_suite_or_binding_claim(self) -> None:
        """Unobservable sessions carry no suite and no binding claim:
        no constructor takes either."""
        with self.assertRaises(TypeError):
            picr.Session.unobservable(0, HYBRID3)
        with self.assertRaises(TypeError):
            picr.Session(
                time=0,
                identity_authenticated=True,
                suite=None,
                binding_verified=True,
                unobservable=True,
            )


class NegoPrecedenceTests(unittest.TestCase):
    """A malformed offer is reported by role, and with both offers
    malformed the initiator's error comes first (impl/picr-core/src/nego.rs
    `expected`)."""

    STALE = picr.PICR_VERSION - 1
    FUTURE = picr.PICR_VERSION + 1

    def offer(self, version: int, suites: List[int]) -> picr.Offer:
        return picr.Offer(picr_version=version, min_pq_level=0, suites=suites)

    def test_unsupported_initiator_version_is_reported(self) -> None:
        reg = registry()
        bad_i = self.offer(self.STALE, [HYBRID3])
        good_r = picr.Offer.new(0, [HYBRID3])
        with self.assertRaises(picr.InitiatorMalformedError) as cm:
            picr.expected(bad_i, good_r, reg)
        self.assertIsInstance(cm.exception.error, picr.OfferUnsupportedVersionError)
        self.assertEqual(cm.exception.error.version, self.STALE)
        with self.assertRaises(picr.InitiatorMalformedError):
            picr.verify(bad_i, good_r, HYBRID3, reg)

    def test_unsupported_responder_version_is_reported(self) -> None:
        reg = registry()
        good_i = picr.Offer.new(0, [HYBRID3])
        bad_r = self.offer(self.FUTURE, [HYBRID3])
        with self.assertRaises(picr.ResponderMalformedError) as cm:
            picr.expected(good_i, bad_r, reg)
        self.assertIsInstance(cm.exception.error, picr.OfferUnsupportedVersionError)
        self.assertEqual(cm.exception.error.version, self.FUTURE)
        with self.assertRaises(picr.ResponderMalformedError):
            picr.verify(good_i, bad_r, HYBRID3, reg)

    def test_both_malformed_reports_initiator_first(self) -> None:
        reg = registry()
        bad_i = self.offer(self.STALE, [HYBRID3])
        bad_r = picr.Offer.new(0, [])  # no suites on the responder side
        with self.assertRaises(picr.InitiatorMalformedError) as cm:
            picr.expected(bad_i, bad_r, reg)
        self.assertIsInstance(cm.exception.error, picr.OfferUnsupportedVersionError)
        with self.assertRaises(picr.InitiatorMalformedError):
            picr.verify(bad_i, bad_r, HYBRID3, reg)

    def test_both_malformed_precedence_holds_through_verify_as(self) -> None:
        reg = registry()
        bad_i = self.offer(self.STALE, [HYBRID3])
        bad_r = self.offer(self.FUTURE, [HYBRID3])
        with self.assertRaises(picr.InitiatorMalformedError) as cm:
            picr.verify_as(Role.Initiator, bad_i, bad_r, HYBRID3, reg)
        self.assertEqual(cm.exception.error.version, self.STALE)
        # Responder is the local side: local is bad_r, remote is bad_i.
        with self.assertRaises(picr.InitiatorMalformedError) as cm:
            picr.verify_as(Role.Responder, bad_r, bad_i, HYBRID3, reg)
        self.assertEqual(cm.exception.error.version, self.STALE)


if __name__ == "__main__":
    unittest.main()
