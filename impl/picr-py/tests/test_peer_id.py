"""The one text form of a peer ID, against tests/vectors/peer_ids.json."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from picr.peer_id import canonical_peer_id

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "tests"
        / "vectors"
        / "peer_ids.json"
    ).read_text(encoding="utf-8")
)


class PeerIdTest(unittest.TestCase):
    def test_vector_peers(self) -> None:
        for peer in VECTORS["peers"]:
            with self.subTest(peer["keyType"]):
                name = peer["peerId"]
                self.assertEqual(canonical_peer_id(name), name)
                for cid in peer["cids"]:
                    self.assertEqual(canonical_peer_id(cid), name)

    def test_vector_invalid_texts(self) -> None:
        for case in VECTORS["invalid"]:
            with self.subTest(case["why"]):
                with self.assertRaises(ValueError):
                    canonical_peer_id(case["text"])

    def test_a_value_that_is_not_text_is_a_type_error(self) -> None:
        for value in (None, 7, VECTORS["peers"][0]["peerId"].encode()):
            with self.assertRaises(TypeError):
                canonical_peer_id(value)


if __name__ == "__main__":
    unittest.main()
