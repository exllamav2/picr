"""Conformance tests for tests/vectors/pin.json.

The format is described in tests/vectors/README.md: a registry, then
cases with a policy, static pins (possibly empty), and steps of observe,
reset, restore, query and check_pins. Event lists are compared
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
    )


def _policy(spec) -> picr.PinPolicy:
    return picr.PinPolicy(
        global_min_pq_level=spec["global_min_pq_level"],
        on_weakened=picr.Action(spec["on_weakened"]),
        on_binding_lost=picr.Action(spec["on_binding_lost"]),
        on_unknown_suite=picr.Action(spec["on_unknown_suite"]),
        max_age=spec["max_age"],
        capacity=spec["capacity"],
    )


def _run_case(tc: unittest.TestCase, reg: picr.SuiteRegistry, case) -> None:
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
                p = step["pin"]
                ok = store.restore(
                    step["peer"],
                    picr.Pin(
                        level=p["level"],
                        binding=p["binding"],
                        last_refreshed=p["last_refreshed"],
                        last_suite=(
                            None
                            if p.get("last_suite") is None
                            else common.suite_id(p["last_suite"])
                        ),
                    ),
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
                got = {
                    peer: {
                        "level": p.level,
                        "binding": p.binding,
                        "last_refreshed": p.last_refreshed,
                        "last_suite": (
                            None
                            if p.last_suite is None
                            else f"0x{p.last_suite:04x}"
                        ),
                    }
                    for peer, p in store.iter()
                }
                tc.assertEqual(got, expect["pins"])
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
