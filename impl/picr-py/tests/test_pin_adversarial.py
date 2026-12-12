"""Adversarial pin-store vectors for tests/vectors/pin_adversarial.json.

Same format and runner as test_pin_vectors.py; see
docs/research/018-pin-import-adversarial.md.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common
import test_pin_vectors


class PinAdversarialVectors(unittest.TestCase):
    def test_cases(self) -> None:
        data = common.load("pin_adversarial.json")
        reg = common.registry_from_json(data["registry"])
        for case in data["cases"]:
            with self.subTest(name=case["name"]):
                test_pin_vectors._run_case(self, reg, case)


if __name__ == "__main__":
    unittest.main()
