"""Conformance tests for nego.json, registry.json and standard_registry.json.

Every expected and verify case in the shared vector file is run here,
matching impl/picr-core/tests/json_vectors.rs on the Rust side.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common
import picr


class RegistryVector(unittest.TestCase):
    def test_registry_loads(self) -> None:
        reg = common.vector_registry()
        self.assertEqual(reg.pq_level(0x001D), 0)
        self.assertEqual(reg.pq_level(0x11EC), 3)
        self.assertEqual(reg.pq_level(0x0301), 5)
        self.assertEqual(reg.get(0x11EC), picr.SuiteInfo.hybrid(3))
        self.assertEqual(reg.get(0x0301), picr.SuiteInfo.pq_only(5))


class StandardRegistryVector(unittest.TestCase):
    """standard_registry.json must match SuiteRegistry.standard() exactly."""

    def test_standard_registry_matches_vectors(self) -> None:
        data = common.load("standard_registry.json")
        self.assertEqual(data["version"], picr.STANDARD_REGISTRY_VERSION)
        std = picr.SuiteRegistry.standard()
        listed = common.registry_from_json(data["suites"])
        count = 0
        for sid in range(0x10000):
            self.assertEqual(std.get(sid), listed.get(sid), f"suite 0x{sid:04x}")
            if std.get(sid) is not None:
                count += 1
        self.assertEqual(count, len(data["suites"]))


def _run_nego(tc: unittest.TestCase, result, call) -> None:
    try:
        got = call()
    except picr.NegoError as e:
        tc.assertIn("error", result)
        common.check_nego_error(tc, result["error"], e)
    else:
        tc.assertIn("ok", result)
        tc.assertEqual(got, common.suite_id(result["ok"]))


class NegoExpectedVectors(unittest.TestCase):
    def test_expected_cases(self) -> None:
        reg = common.vector_registry()
        for case in common.load("nego.json")["expected"]:
            with self.subTest(name=case["name"]):
                i = common.nego_offer(case["initiator"])
                r = common.nego_offer(case["responder"])
                _run_nego(
                    self, case["result"], lambda: picr.expected(i, r, reg)
                )


class NegoVerifyVectors(unittest.TestCase):
    def test_verify_cases(self) -> None:
        reg = common.vector_registry()
        for case in common.load("nego.json")["verify"]:
            with self.subTest(name=case["name"]):
                i = common.nego_offer(case["initiator"])
                r = common.nego_offer(case["responder"])
                actual = common.suite_id(case["actual"])
                _run_nego(
                    self,
                    case["result"],
                    lambda: picr.verify(i, r, actual, reg),
                )


if __name__ == "__main__":
    unittest.main()
