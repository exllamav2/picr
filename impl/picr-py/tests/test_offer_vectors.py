"""Conformance tests for tests/vectors/offer.json.

Every encode and decode_reject case in the shared vector file is run
here, matching impl/picr-core/tests/json_vectors.rs on the Rust side.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common
import picr


class OfferEncodeVectors(unittest.TestCase):
    def test_encode_cases(self) -> None:
        for case in common.load("offer.json")["encode"]:
            with self.subTest(name=case["name"]):
                offer = picr.Offer(
                    picr_version=case["version"],
                    min_pq_level=case["min_pq_level"],
                    suites=common.suite_list(case["suites"]),
                )
                if "hex" in case:
                    want = common.hex_bytes(case["hex"])
                    self.assertEqual(offer.encode(), want)
                    self.assertEqual(picr.Offer.decode(want), offer)
                if "error" in case:
                    with self.assertRaises(picr.OfferError) as cm:
                        offer.encode()
                    common.check_offer_error(self, case["error"], cm.exception)


class OfferDecodeVectors(unittest.TestCase):
    def test_decode_reject_cases(self) -> None:
        for case in common.load("offer.json")["decode_reject"]:
            with self.subTest(name=case["name"]):
                buf = common.hex_bytes(case["hex"])
                with self.assertRaises(picr.OfferError) as cm:
                    picr.Offer.decode(buf)
                common.check_offer_error(self, case["error"], cm.exception)


if __name__ == "__main__":
    unittest.main()
