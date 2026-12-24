"""Shared guard_mapping.json conformance checks for the Python guard."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import DEFAULT_PROTOCOL_SUITES, DowngradeGuard

VECTOR_PATH = ROOT.parent.parent / "tests" / "vectors" / "guard_mapping.json"
T0 = 1_000_000


def suite_number(value: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise AssertionError(f"suite {value!r} does not use 0x hexadecimal")
    suite = int(value[2:], 16)
    if not 0 <= suite <= 0xFFFF:
        raise AssertionError(f"suite {value!r} is outside the u16 range")
    return suite


class GuardMappingConformanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with VECTOR_PATH.open(encoding="utf-8") as handle:
            cls.vector = json.load(handle)
        cls.guard = DowngradeGuard(clock=lambda: T0)

    def test_security_protocol_rows_match_production_mapping(self) -> None:
        vector = self.vector
        self.assertEqual(vector["version"], 1)
        rows_by_id = {}
        for row in vector["securityProtocols"]:
            protocol_id = row["id"]
            self.assertNotIn(protocol_id, rows_by_id, f"duplicate row {protocol_id}")
            rows_by_id[protocol_id] = row
            self.assertIn(row["provenance"], {"observed", "asserted"})

            if row["kind"] == "fixed":
                self.assertIn(protocol_id, DEFAULT_PROTOCOL_SUITES)
                self.assertEqual(
                    DEFAULT_PROTOCOL_SUITES[protocol_id], suite_number(row["suite"]), protocol_id
                )
                self.assertEqual(
                    self.guard.suite_for(protocol_id), suite_number(row["suite"]), protocol_id
                )
            elif row["kind"] == "tls-negotiated-group":
                self.assertIn(protocol_id, DEFAULT_PROTOCOL_SUITES)
                self.assertIsNone(DEFAULT_PROTOCOL_SUITES[protocol_id], protocol_id)
                self.assertEqual(self.guard.suite_for(protocol_id, 0x11EC), 0x11EC, protocol_id)
                self.assertIsNone(self.guard.suite_for(protocol_id), protocol_id)
            elif row["kind"] == "unknown":
                self.assertNotIn(protocol_id, DEFAULT_PROTOCOL_SUITES, protocol_id)
                self.assertIsNone(self.guard.suite_for(protocol_id, 0x11EC), protocol_id)
            else:
                self.fail(f"unknown security row kind {row['kind']!r}")

        transport_ids = {row["id"] for row in vector["transportProtocols"]}
        security_ids = set(rows_by_id)
        for protocol_id, suite in DEFAULT_PROTOCOL_SUITES.items():
            if protocol_id in security_ids:
                continue
            self.assertIn(
                protocol_id,
                transport_ids,
                f"production protocol {protocol_id} missing from guard_mapping.json",
            )
            self.assertIsNone(
                suite,
                f"transport protocol {protocol_id} must use the per-session TLS group",
            )

        for protocol_id in vector["unknownExamples"]["protocols"]:
            self.assertNotIn(protocol_id, rows_by_id)
            self.assertNotIn(protocol_id, DEFAULT_PROTOCOL_SUITES)
            self.assertIsNone(self.guard.suite_for(protocol_id, 0x11EC))

    def test_tls_group_rows_are_unique_and_use_expected_codepoints(self) -> None:
        suites = set()
        aliases = set()
        canonical_suites = {}
        for row in self.vector["tlsGroups"]:
            suite = suite_number(row["suite"])
            self.assertNotIn(suite, suites, f"duplicate TLS group suite {suite:#x}")
            suites.add(suite)
            canonical_suites[row["canonical"]] = suite
            self.assertIn(row["canonical"], row["aliases"])
            for alias in row["aliases"]:
                self.assertNotIn(alias, aliases, f"duplicate TLS alias {alias}")
                aliases.add(alias)

        self.assertEqual(canonical_suites["x25519"], picr.group.X25519)
        self.assertEqual(canonical_suites["MLKEM768"], picr.group.MLKEM768)
        self.assertEqual(canonical_suites["X25519MLKEM768"], picr.group.X25519_MLKEM768)

    def test_transport_rows_match_python_quic_mapping(self) -> None:
        rows = self.vector["transportProtocols"]
        self.assertTrue(rows, "guard mapping vector has no transport rows")
        expected_python_support = {
            "/quic-v1": "observed",
            "/quic": "observed",
            "/webtransport": "observed",
            "/webrtc-direct": "unobservable",
        }
        self.assertLessEqual(
            set(expected_python_support),
            {row["id"] for row in rows},
            "required transport rows are missing",
        )
        for row in rows:
            self.assertEqual(row["kind"], "tls-negotiated-group")
            for implementation in ("rust", "go", "python", "js"):
                self.assertIn(implementation, row["support"])
            self.assertIn(row["id"], expected_python_support)
            self.assertEqual(row["support"]["python"], expected_python_support[row["id"]])
            if row["support"]["python"] == "observed":
                self.assertIn(row["id"], DEFAULT_PROTOCOL_SUITES)
                self.assertIsNone(DEFAULT_PROTOCOL_SUITES[row["id"]])
                self.assertEqual(self.guard.suite_for(row["id"], 0x11EC), 0x11EC)
                self.assertIsNone(self.guard.suite_for(row["id"]))
            else:
                self.assertNotIn(row["id"], DEFAULT_PROTOCOL_SUITES)


if __name__ == "__main__":
    unittest.main()
