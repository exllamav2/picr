"""Named PinPolicy constructors and invalid-action rejection."""

import sys
import unittest
from dataclasses import fields
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr
from picr import Action, InvalidActionType, PinPolicy, PinStore, Session, SuiteInfo, SuiteRegistry

CLASSICAL = 0x001D
HYBRID3 = 0x11EC


def registry() -> SuiteRegistry:
    return SuiteRegistry(
        [
            (CLASSICAL, SuiteInfo.classical()),
            (HYBRID3, SuiteInfo.hybrid(3)),
        ]
    )


def session(time: int, suite: int) -> Session:
    return Session(
        time=time,
        identity_authenticated=True,
        suite=suite,
        binding_verified=False,
    )


def weakened_store(policy: PinPolicy) -> PinStore:
    store = PinStore(policy)
    outcome = store.observe("alice", session(10, HYBRID3), registry())
    if outcome.verdict is not picr.Verdict.Accept:
        raise AssertionError(f"pinning session was not accepted: {outcome}")
    return store


def weakened_events(outcome):
    return [
        event.kind
        for event in outcome.events
        if isinstance(event.kind, picr.FindingEvent)
        and isinstance(event.kind.finding, picr.SuiteWeakened)
    ]


class NamedPoliciesTests(unittest.TestCase):
    def test_named_policies_enforce_equals_default(self) -> None:
        self.assertEqual(PinPolicy.enforce(), PinPolicy())
        self.assertEqual(PinPolicy.enforce().on_weakened, Action.Refuse)
        self.assertEqual(PinPolicy.enforce().on_binding_lost, Action.Log)
        self.assertEqual(PinPolicy.enforce().on_unknown_suite, Action.Log)

    def test_named_policies_report_only_differs_only_in_on_weakened(self) -> None:
        report = PinPolicy.report_only()
        default = PinPolicy()
        self.assertEqual(report.on_weakened, Action.Log)
        for field in fields(PinPolicy):
            if field.name == "on_weakened":
                continue
            with self.subTest(field=field.name):
                self.assertEqual(
                    getattr(report, field.name),
                    getattr(default, field.name),
                )

    def test_named_policies_enforce_refuses_weakening(self) -> None:
        store = weakened_store(PinPolicy.enforce())
        before = dict(store.iter())
        outcome = store.observe("alice", session(20, CLASSICAL), registry())
        self.assertEqual(outcome.verdict, picr.Verdict.Refuse)
        weakened = weakened_events(outcome)
        self.assertEqual(len(weakened), 1)
        self.assertEqual(weakened[0].action, Action.Refuse)
        self.assertEqual(dict(store.iter()), before)

    def test_named_policies_report_only_logs_weakening(self) -> None:
        store = weakened_store(PinPolicy.report_only())
        outcome = store.observe("alice", session(20, CLASSICAL), registry())
        self.assertEqual(outcome.verdict, picr.Verdict.Accept)
        weakened = weakened_events(outcome)
        self.assertEqual(len(weakened), 1)
        self.assertEqual(weakened[0].action, Action.Log)
        self.assertEqual(weakened[0].finding.pinned, 3)
        self.assertEqual(weakened[0].finding.actual, 0)

    def test_invalid_action_rejected_at_policy_construction(self) -> None:
        for field in ("on_weakened", "on_binding_lost", "on_unknown_suite"):
            for bad in (None, "Log", "Refuse", 0, 1, True, False):
                with self.subTest(field=field, value=bad):
                    with self.assertRaises(InvalidActionType) as cm:
                        PinPolicy(**{field: bad})
                    self.assertIsInstance(cm.exception, TypeError)
                    self.assertEqual(cm.exception.field, field)

    def test_invalid_action_rejected_at_store_construction(self) -> None:
        policy = PinPolicy()
        setattr(policy, "on_weakened", "Refuse")
        with self.assertRaises(InvalidActionType):
            PinStore(policy)

    def test_invalid_action_valid_members_accepted(self) -> None:
        PinPolicy(on_weakened=Action.Log, on_binding_lost=Action.Refuse)
        PinStore(PinPolicy.report_only())


if __name__ == "__main__":
    unittest.main()
