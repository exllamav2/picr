"""Rules for the public names of this package.

Every exception ends with Error, and nothing else does, so a finding or an
event cannot be taken for an exception.
"""

import inspect
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr_libp2p


class PublicNamesTest(unittest.TestCase):
    def test_only_exceptions_end_with_error(self) -> None:
        for name in picr_libp2p.__all__:
            value = getattr(picr_libp2p, name)
            if inspect.isclass(value):
                self.assertEqual(
                    name.endswith("Error"), issubclass(value, Exception), name
                )


if __name__ == "__main__":
    unittest.main()
