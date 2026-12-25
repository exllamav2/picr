"""Edge cases for offer encoding, decoding and validation.

Complements tests/test_offer_vectors.py and tests/test_validation.py by
covering boundaries the shared vectors do not spell out: every strict
prefix of an encoding, non-adjacent and zero-valued duplicates, order
preservation at the suite count limit, and post-construction mutation.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr
from picr.offer import OfferDuplicateSuiteError as OfferDuplicateSuiteError

U16_MAX = 0xFFFF

CLASSICAL = 0x001D
HYBRID = 0x11EC
UNKNOWN = 0xFEFF


class OfferEdgeTests(unittest.TestCase):
    def test_every_strict_prefix_of_an_encoding_is_truncated(self) -> None:
        encoded = picr.Offer.new(3, [HYBRID, CLASSICAL]).encode()
        for end in range(len(encoded)):
            with self.subTest(length=end):
                with self.assertRaises(picr.OfferTruncatedError):
                    picr.Offer.decode(encoded[:end])

    def test_bytes_after_a_complete_encoding_are_trailing(self) -> None:
        encoded = picr.Offer.new(0, [CLASSICAL]).encode()
        for extra in (b"\x00", b"\xff", encoded):
            with self.subTest(extra=extra.hex()):
                with self.assertRaises(picr.OfferTrailingBytesError):
                    picr.Offer.decode(encoded + extra)

    def test_non_adjacent_duplicate_is_rejected_on_decode(self) -> None:
        buf = bytes.fromhex("00020003" "11ec001d11ec")
        with self.assertRaises(OfferDuplicateSuiteError) as cm:
            picr.Offer.decode(buf)
        self.assertEqual(cm.exception.suite, HYBRID)

    def test_zero_suite_id_duplicate_is_detected(self) -> None:
        offer = picr.Offer.new(0, [0, 0])
        with self.assertRaises(OfferDuplicateSuiteError) as cm:
            offer.validate()
        self.assertEqual(cm.exception.suite, 0)

    def test_zero_and_u16_max_suite_ids_round_trip(self) -> None:
        offer = picr.Offer.new(0, [0, U16_MAX])
        self.assertEqual(picr.Offer.decode(offer.encode()), offer)

    def test_unknown_suite_ids_are_structurally_valid(self) -> None:
        offer = picr.Offer.new(0, [UNKNOWN, 0x0001])
        offer.validate()
        self.assertEqual(picr.Offer.decode(offer.encode()), offer)

    def test_suite_order_is_preserved_at_the_count_limit(self) -> None:
        suites = list(reversed(range(picr.MAX_SUITES)))
        offer = picr.Offer.new(picr.MAX_PQ_LEVEL, suites)
        decoded = picr.Offer.decode(offer.encode())
        self.assertEqual(decoded.suites, suites)
        self.assertEqual(len(decoded.suites), picr.MAX_SUITES)

    def test_decode_reports_too_many_suites_for_full_length_body(self) -> None:
        count = picr.MAX_SUITES + 1
        body = b"".join(i.to_bytes(2, "big") for i in range(count))
        buf = bytes([0x00, 0x02, 0x00, count]) + body
        with self.assertRaises(picr.OfferTooManySuitesError) as cm:
            picr.Offer.decode(buf)
        self.assertEqual(cm.exception.count, count)

    def test_empty_list_after_construction_fails_validation(self) -> None:
        offer = picr.Offer.new(0, [CLASSICAL])
        offer.suites.clear()
        with self.assertRaises(picr.OfferNoSuitesError):
            offer.validate()
        with self.assertRaises(picr.OfferNoSuitesError):
            offer.encode()

    def test_new_copies_the_suite_list(self) -> None:
        suites = [CLASSICAL]
        offer = picr.Offer.new(0, suites)
        suites.append(HYBRID)
        self.assertEqual(offer.suites, [CLASSICAL])

    def test_min_pq_level_boundaries_round_trip(self) -> None:
        for level in (0, picr.MAX_PQ_LEVEL):
            with self.subTest(level=level):
                offer = picr.Offer.new(level, [HYBRID])
                self.assertEqual(picr.Offer.decode(offer.encode()), offer)

    def test_unsupported_version_at_u16_max_is_reported_exactly(self) -> None:
        buf = bytes.fromhex("ffff" "00" "01" "001d")
        with self.assertRaises(picr.OfferUnsupportedVersionError) as cm:
            picr.Offer.decode(buf)
        self.assertEqual(cm.exception.version, U16_MAX)


if __name__ == "__main__":
    unittest.main()
