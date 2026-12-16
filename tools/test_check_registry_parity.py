"""Tests for tools/check_registry_parity.py.

Run with: python3 -m unittest discover -s tools -p 'test_*.py'
"""

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

import check_registry_parity

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCES = [
    Path("tests/vectors/standard_registry.json"),
    Path("impl/picr-core/src/suite.rs"),
    Path("impl/picr-py/picr/suite.py"),
    Path("impl/picr-go/suite.go"),
    Path("impl/picr-js/src/suite.ts"),
]


def quiet_check(root: Path) -> int:
    with contextlib.redirect_stderr(io.StringIO()):
        return check_registry_parity.check(root)


class RegistryParityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="registry-parity-"))
        for source in SOURCES:
            destination = self.scratch / source
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / source, destination)

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch, ignore_errors=True)

    def edit(self, path: str, old: str, new: str) -> None:
        target = self.scratch / path
        text = target.read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, f"{old!r} must occur once in {path}")
        target.write_text(text.replace(old, new), encoding="utf-8")

    def test_current_tree_agrees(self) -> None:
        self.assertEqual(quiet_check(REPO_ROOT), 0)

    def test_changed_level_in_one_core_fails(self) -> None:
        self.edit(
            "impl/picr-core/src/suite.rs",
            "(X25519_MLKEM768, SuiteInfo::hybrid(3))",
            "(X25519_MLKEM768, SuiteInfo::hybrid(1))",
        )
        self.assertEqual(quiet_check(self.scratch), 1)

    def test_changed_version_in_one_core_fails(self) -> None:
        self.edit(
            "impl/picr-go/suite.go",
            "const StandardRegistryVersion uint16 = 2",
            "const StandardRegistryVersion uint16 = 3",
        )
        self.assertEqual(quiet_check(self.scratch), 1)


if __name__ == "__main__":
    unittest.main()
