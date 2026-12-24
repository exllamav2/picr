"""The one text form of a peer ID, against tests/vectors/peer_ids.json."""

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
from picr_libp2p import DowngradeGuard, canonical_peer_id

VECTORS = json.loads(
    (ROOT.parents[1] / "tests" / "vectors" / "peer_ids.json").read_text()
)
HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
T0 = 1_000_000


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

    def test_py_libp2p_writes_the_same_text(self) -> None:
        try:
            from libp2p.crypto.serialization import deserialize_public_key
            from libp2p.peer.id import ID
        except ImportError:
            self.skipTest("py-libp2p is not installed")
        for peer in VECTORS["peers"]:
            # py-libp2p 0.8.3 cannot read an ECDSA public key.
            if peer["keyType"] == "ECDSA":
                continue
            with self.subTest(peer["keyType"]):
                key = deserialize_public_key(bytes.fromhex(peer["publicKey"]))
                self.assertEqual(str(ID.from_pubkey(key)), peer["peerId"])


class GuardPeerIdTest(unittest.TestCase):
    def test_a_static_pin_in_cid_form_applies(self) -> None:
        for peer in VECTORS["peers"]:
            for cid in peer["cids"]:
                with self.subTest(cid):
                    guard = DowngradeGuard(clock=lambda: T0)
                    guard.set_static_pin(cid, 3)
                    outcome = guard.after_handshake(
                        peer["peerId"], NOISE, authenticated=True, binding=None
                    )
                    self.assertIs(outcome.verdict, picr.Verdict.Refuse)

    def test_every_method_keys_the_base58_form(self) -> None:
        peer = VECTORS["peers"][0]
        name, cid = peer["peerId"], peer["cids"][0]
        guard = DowngradeGuard(clock=lambda: T0)
        guard.after_handshake(cid, HYBRID, authenticated=True, binding=None)
        self.assertEqual([key for key, _ in guard.export_pins()], [name])
        self.assertEqual(guard.pin(cid).level, 3)
        self.assertEqual(guard.before_dial(cid).required_pq_level, 3)
        self.assertIsNotNone(guard.reset(cid))
        self.assertIsNone(guard.pin(name))
        self.assertTrue(
            guard.restore_pin(
                cid, picr.Pin(level=3, binding=False, last_refreshed=T0)
            )
        )
        self.assertEqual(guard.pin(name).level, 3)

    def test_other_text_is_refused_everywhere(self) -> None:
        guard = DowngradeGuard(clock=lambda: T0)
        pin = picr.Pin(level=3, binding=False, last_refreshed=T0)
        calls = (
            lambda text: guard.set_static_pin(text, 1),
            lambda text: guard.pin(text),
            lambda text: guard.reset(text),
            lambda text: guard.before_dial(text),
            lambda text: guard.restore_pin(text, pin),
            lambda text: guard.after_handshake(
                text, NOISE, authenticated=True, binding=None
            ),
            lambda text: guard.after_unobservable_handshake(text, authenticated=True),
        )
        for call in calls:
            with self.assertRaises(ValueError):
                call("not a peer id")
        self.assertEqual(guard.export_pins(), ())

    def test_a_session_without_identity_may_have_any_name(self) -> None:
        guard = DowngradeGuard(clock=lambda: T0)
        outcome = guard.after_unobservable_handshake("unknown", authenticated=False)
        self.assertIs(outcome.verdict, picr.Verdict.Accept)
        self.assertEqual(guard.export_pins(), ())


if __name__ == "__main__":
    unittest.main()
