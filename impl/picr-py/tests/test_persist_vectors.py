"""Shared PICRPINS v1 snapshot conformance-vector tests."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr

VECTOR_FILE = Path(__file__).resolve().parents[3] / "tests" / "vectors" / "pin_snapshot.json"
VECTORS = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))
EXTRA = {"positive": [], "negative": [], "futures": []}
if generated := os.environ.get("PICR_SNAPSHOT_CASES"):
    EXTRA = json.loads(Path(generated).read_text(encoding="utf-8"))
    if not all(EXTRA[key] for key in ("positive", "negative", "futures")):
        raise ValueError("empty generated snapshot group")


def vector_u64(value: str) -> int:
    return int(value, 10)


def vector_suite(value: str | None) -> int | None:
    return None if value is None else int(value, 16)


def expected_pin(record: dict) -> picr.Pin:
    return picr.Pin(
        level=record["level"],
        binding=record["binding"],
        last_refreshed=vector_u64(record["last_refreshed"]),
        last_suite=vector_suite(record["last_suite"]),
    )


def exported(store: picr.PinStore[str]) -> list[tuple[str, picr.Pin]]:
    return sorted(store.iter(), key=lambda item: item[0].encode("utf-8"))


class PinSnapshotVectorTests(unittest.TestCase):
    def load_vector(self, directory: str, case: dict, now: int, capacity: int):
        path = Path(directory) / "vector.bin"
        path.write_bytes(bytes.fromhex(case["hex"]))
        return picr.load_pin_store_with_report(
            path, picr.PinPolicy(capacity=capacity), now
        ), path

    def test_vector_file_shape_is_complete(self) -> None:
        self.assertEqual(VECTORS["format"], "PICRPINS")
        self.assertEqual(VECTORS["version"], picr.PIN_SNAPSHOT_VERSION)
        self.assertEqual(VECTORS["checksum"], "crc32-ieee-le")
        self.assertEqual(VECTORS["max_file_bytes"], picr.MAX_PIN_SNAPSHOT_BYTES)
        self.assertEqual(VECTORS["max_key_bytes"], picr.MAX_PIN_SNAPSHOT_KEY_BYTES)
        self.assertEqual(len(VECTORS["positive"]), 6)
        self.assertEqual(len(VECTORS["negative"]), 37)
        self.assertIn("unsorted", VECTORS["canonical_error_kinds"])
        self.assertIn("checksum_mismatch", VECTORS["canonical_error_kinds"])

    def test_positive_vectors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for case in VECTORS["positive"] + EXTRA["positive"]:
                with self.subTest(case=case["name"]):
                    now = vector_u64(case["now"])
                    policy = picr.PinPolicy(capacity=case["capacity"])
                    original = picr.PinStore(policy)
                    for record in reversed(case["records"]):
                        self.assertTrue(original.restore(record["peer"], expected_pin(record)))
                    path = Path(directory) / "original.bin"
                    picr.save_pin_store(path, original)
                    self.assertEqual(path.read_bytes(), bytes.fromhex(case["hex"]))
                    report = picr.load_pin_store_with_report(path, policy, now)
                    self.assertEqual(report.future_records, 0)
                    actual = exported(report.store)
                    expected = [
                        (record["peer"], expected_pin(record))
                        for record in case["records"]
                    ]
                    self.assertEqual(actual, expected)

                    # Loading and saving the valid vector is canonicalizing:
                    # the byte stream must reproduce exactly.
                    rewritten = Path(directory) / "rewritten.bin"
                    picr.save_pin_store(rewritten, report.store)
                    self.assertEqual(rewritten.read_bytes(), path.read_bytes())

    def test_negative_vectors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vector.bin"
            for case in VECTORS["negative"] + EXTRA["negative"]:
                with self.subTest(case=case["name"]):
                    path.write_bytes(bytes.fromhex(case["hex"]))
                    policy = picr.PinPolicy(capacity=case.get("capacity", 16))
                    if case["error"] == "unsupported_version":
                        with self.assertRaises(
                            picr.PinSnapshotUnsupportedVersionError
                        ) as caught:
                            picr.load_pin_store(path, policy)
                        self.assertEqual(caught.exception.reason, case["error"])
                    else:
                        with self.assertRaises(picr.PinSnapshotCorruptError) as caught:
                            picr.load_pin_store(path, policy)
                        self.assertEqual(caught.exception.reason, case["error"])

    def test_future_vector(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for case in [VECTORS["future"], *EXTRA["futures"]]:
                with self.subTest(case=case["name"]):
                    report, path = self.load_vector(
                        directory, case, vector_u64(case["now"]), case["capacity"]
                    )
                    self.assertEqual(report.future_records, case["future_records"])
                    expected = [
                        (record["peer"], expected_pin(record))
                        for record in case["records"]
                    ]
                    self.assertEqual(exported(report.store), expected)

                    # A host that loads and saves while its clock is behind
                    # changes nothing.
                    picr.save_pin_store(path, report.store)
                    self.assertEqual(path.read_bytes(), bytes.fromhex(case["hex"]))

    def test_every_vector_case_is_consumed_by_this_file(self) -> None:
        # The explicit length assertions above pin fixture coverage. This
        # assertion guards against accidentally adding cases without adding
        # the corresponding execution path here.
        self.assertEqual(
            sorted(case["name"] for case in VECTORS["positive"]),
            sorted(
                [
                    "seven-record-mixed",
                    "old-72-byte-reference",
                    "empty-store",
                    "maximum-length-key",
                    "byte-order-mark-key",
                    "at-capacity-prefix-keys",
                ]
            ),
        )
        self.assertEqual(
            sorted(case["name"] for case in VECTORS["negative"]),
            sorted(
                [
                    "bad-magic",
                    "unknown-version",
                    "crc-flip-in-level-byte",
                    "crc-flip-in-timestamp",
                    "truncated-trailer",
                    "trailing-byte",
                    "unsorted",
                    "duplicate",
                    "duplicate-empty-key",
                    "non-boolean-binding",
                    "unknown-suite-tag",
                    "excessive-level",
                    "missing-evidence",
                    "truncated-suite",
                    "invalid-utf8",
                    "oversize-key",
                    "count-over-remaining-bytes",
                    "count-includes-header",
                    "valid-over-capacity",
                    "invalid-binding",
                    "unknown-tag",
                    "incomplete-suite",
                    "invalid-level",
                    "empty-evidence",
                    "bad-final-record",
                    "overlong-utf8",
                    "surrogate-utf8",
                    "reversed-unicode-keys",
                    "wide-key-length",
                    "no-second-record",
                    "half-key-length",
                    "half-key",
                    "no-level",
                    "no-binding",
                    "half-timestamp",
                    "no-suite-tag",
                    "no-suite",
                ]
            ),
        )
        self.assertEqual(VECTORS["future"]["name"], "future-timestamps-kept")


if __name__ == "__main__":
    unittest.main()
