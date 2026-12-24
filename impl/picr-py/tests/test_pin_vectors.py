"""Conformance tests for tests/vectors/pin.json.

The format is described in tests/vectors/README.md: a registry, then
cases with a policy, static pins (possibly empty), and steps of observe,
reset, restore, query, check_pins and export_restore. Event lists are compared
exactly and in order.
"""

import sys
import unittest
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common
import picr



class Recorded(NamedTuple):
    """The session of a recorded observe step."""

    session: picr.Session
    authenticated: bool


def _recorded(spec, reg: picr.SuiteRegistry) -> Recorded:
    """A record claims a verified binding only for a suite that reg knows
    (draft-v0.2 section 7). No Session can claim one for another suite, so
    such a record is an error.
    """
    authenticated = spec["identity_authenticated"]
    claimed = spec["binding_verified"]
    unobservable = spec.get("unobservable", False)
    for flag in (authenticated, claimed, unobservable):
        if not isinstance(flag, bool):
            raise TypeError(f"session flags must be booleans, not {flag!r}")
    time = spec["time"]
    suite = None if spec["suite"] is None else common.suite_id(spec["suite"])
    if unobservable:
        if suite is not None or claimed:
            raise ValueError("an unobservable session has no suite or binding")
        session = picr.Session.unobservable(time)
    elif claimed:
        if suite is None or reg.pq_level(suite) is None:
            raise ValueError(
                "a binding claim needs a suite that the registry knows"
            )
        offer = picr.Offer.new(0, [suite])
        binding = picr.verify_binding(offer, offer, suite, reg)
        session = picr.Session.bound(time, binding)
    else:
        session = picr.Session.unbound(time, suite)
    return Recorded(session, authenticated)


def _observe(store, peer, recorded: Recorded, reg):
    observe = (
        store.observe
        if recorded.authenticated
        else store.observe_unauthenticated
    )
    return observe(peer, recorded.session, reg)


def _pin_from_json(spec) -> picr.Pin:
    return picr.Pin(
        level=spec["level"],
        binding=spec["binding"],
        last_refreshed=spec["last_refreshed"],
        last_suite=(
            None
            if spec.get("last_suite") is None
            else common.suite_id(spec["last_suite"])
        ),
    )


def _pin_json(pin: picr.Pin) -> dict:
    return {
        "level": pin.level,
        "binding": pin.binding,
        "last_refreshed": pin.last_refreshed,
        "last_suite": (
            None if pin.last_suite is None else f"0x{pin.last_suite:04x}"
        ),
    }


def _export_pins(store: picr.PinStore) -> dict:
    return {peer: _pin_json(pin) for peer, pin in store.iter()}


def _policy(spec) -> picr.PinPolicy:
    return picr.PinPolicy(
        global_min_pq_level=spec["global_min_pq_level"],
        on_weakened=picr.Action(spec["on_weakened"]),
        on_binding_lost=picr.Action(spec["on_binding_lost"]),
        on_unknown_suite=picr.Action(spec["on_unknown_suite"]),
        max_age=spec["max_age"],
        capacity=spec["capacity"],
    )


def _config_error_json(exc: picr.ConfigError) -> dict:
    if isinstance(exc, picr.GlobalMinAboveMaxError):
        return {"kind": "GlobalMinAboveMax", "level": exc.level}
    if isinstance(exc, picr.StaticPinAboveMaxError):
        return {"kind": "StaticPinAboveMax", "level": exc.level}
    if isinstance(exc, picr.ZeroMaxAgeError):
        return {"kind": "ZeroMaxAge"}
    if isinstance(exc, picr.ZeroCapacityError):
        return {"kind": "ZeroCapacity"}
    raise AssertionError(f"unsupported config error type {type(exc).__name__}")


def _run_case(tc: unittest.TestCase, reg: picr.SuiteRegistry, case) -> None:
    if "policy_error" in case:
        policy_error = case["policy_error"]
        try:
            picr.PinStore(_policy(case["policy"]))
        except picr.ConfigError as exc:
            tc.assertEqual(_config_error_json(exc), policy_error)
        else:
            tc.fail("pin store constructor unexpectedly accepted invalid policy")
        tc.assertEqual(case["static_pins"], {})
        tc.assertEqual(case["steps"], [])
        return

    store = picr.PinStore(_policy(case["policy"]))
    for peer, level in case["static_pins"].items():
        store.set_static_pin(peer, level)

    for index, step in enumerate(case["steps"]):
        with tc.subTest(step=index, op=step["op"]):
            op = step["op"]
            expect = step.get("expect", {})
            if op == "observe":
                recorded = _recorded(step["session"], reg)
                outcome = _observe(store, step["peer"], recorded, reg)
                tc.assertEqual(
                    outcome.verdict.name, expect["verdict"]
                )
                common.check_events(
                    tc,
                    expect["events"],
                    outcome.events,
                )
            elif op == "reset":
                ev = store.reset(step["peer"], step["time"])
                want = expect["events"]
                if want:
                    tc.assertIsNotNone(ev)
                    common.check_event(tc, want[0], ev)
                    tc.assertEqual(len(want), 1)
                else:
                    tc.assertIsNone(ev)
            elif op == "restore":
                ok = store.restore(step["peer"], _pin_from_json(step["pin"]))
                tc.assertEqual(ok, expect["ok"])
            elif op == "query":
                peer, now = step["peer"], step["time"]
                tc.assertEqual(
                    store.required_pq_level(peer, now),
                    expect["required_pq_level"],
                )
                tc.assertEqual(
                    store.binding_expected(peer, now),
                    expect["binding_expected"],
                )
            elif op == "check_pins":
                tc.assertEqual(_export_pins(store), expect["pins"])
            elif op == "export_restore":
                exported = _export_pins(store)
                tc.assertEqual(exported, expect["exported"])

                migrated = picr.PinStore(_policy(case["policy"]))
                for peer, level in case["static_pins"].items():
                    migrated.set_static_pin(peer, level)

                restore_results = []
                for peer in sorted(exported):
                    ok = migrated.restore(peer, _pin_from_json(exported[peer]))
                    restore_results.append({"peer": peer, "ok": ok})
                for item in step["extra_pins"]:
                    ok = migrated.restore(item["peer"], _pin_from_json(item["pin"]))
                    restore_results.append({"peer": item["peer"], "ok": ok})
                tc.assertEqual(restore_results, expect["restore"])

                probe = _recorded(step["probe"], reg)
                outcome = _observe(migrated, step["probe_peer"], probe, reg)
                tc.assertEqual(
                    outcome.verdict.name, expect["verdict"]
                )
                common.check_events(
                    tc,
                    expect["events"],
                    outcome.events,
                )
                tc.assertEqual(_export_pins(migrated), expect["pins"])
                store = migrated
            else:
                tc.fail(f"unknown pin vector op {op!r}")


class PinVectors(unittest.TestCase):
    def test_cases(self) -> None:
        data = common.load("pin.json")
        reg = common.registry_from_json(data["registry"])
        for case in data["cases"]:
            with self.subTest(name=case["name"]):
                _run_case(self, reg, case)

    def test_a_binding_claim_needs_a_suite_that_the_registry_knows(
        self,
    ) -> None:
        reg = common.registry_from_json(common.load("pin.json")["registry"])
        for suite in (None, "0x9999"):
            spec = {
                "time": 0,
                "identity_authenticated": True,
                "suite": suite,
                "binding_verified": True,
            }
            with self.subTest(suite=suite):
                with self.assertRaisesRegex(ValueError, "registry knows"):
                    _recorded(spec, reg)


if __name__ == "__main__":
    unittest.main()
