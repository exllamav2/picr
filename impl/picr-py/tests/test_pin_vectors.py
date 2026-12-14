"""Conformance tests for tests/vectors/pin.json.

The format is described in tests/vectors/README.md: a registry, then
cases with a policy, static pins (possibly empty), and steps of observe,
reset, restore, query, check_pins and export_restore. Event lists are compared
exactly and in order.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common
import picr



def _session(spec) -> picr.Session:
    suite = spec["suite"]
    return picr.Session(
        time=spec["time"],
        identity_authenticated=spec["identity_authenticated"],
        suite=None if suite is None else common.suite_id(suite),
        binding_verified=spec["binding_verified"],
        unobservable=spec.get("unobservable", False),
    )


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
    if isinstance(exc, picr.GlobalMinAboveMax):
        return {"kind": "GlobalMinAboveMax", "level": exc.level}
    if isinstance(exc, picr.StaticPinAboveMax):
        return {"kind": "StaticPinAboveMax", "level": exc.level}
    if isinstance(exc, picr.ZeroMaxAge):
        return {"kind": "ZeroMaxAge"}
    if isinstance(exc, picr.ZeroCapacity):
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
                outcome = store.observe(
                    step["peer"], _session(step["session"]), reg
                )
                tc.assertEqual(
                    outcome.verdict.name, expect["verdict"]
                )
                common.check_events(tc, expect["events"], outcome.events)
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
                ok = store.restore(
                    step["peer"],
                    _pin_from_json(step["pin"]),
                    step["time"],
                )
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
                now = step["time"]
                exported = _export_pins(store)
                tc.assertEqual(exported, expect["exported"])

                migrated = picr.PinStore(_policy(case["policy"]))
                for peer, level in case["static_pins"].items():
                    migrated.set_static_pin(peer, level)

                restore_results = []
                for peer in sorted(exported):
                    ok = migrated.restore(
                        peer, _pin_from_json(exported[peer]), now
                    )
                    restore_results.append({"peer": peer, "ok": ok})
                for item in step["extra_pins"]:
                    ok = migrated.restore(
                        item["peer"], _pin_from_json(item["pin"]), now
                    )
                    restore_results.append({"peer": item["peer"], "ok": ok})
                tc.assertEqual(restore_results, expect["restore"])

                outcome = migrated.observe(
                    step["probe_peer"], _session(step["probe"]), reg
                )
                tc.assertEqual(
                    outcome.verdict.name, expect["verdict"]
                )
                common.check_events(tc, expect["events"], outcome.events)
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


if __name__ == "__main__":
    unittest.main()
