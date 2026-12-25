"""Rules for the public names of this package.

Every exception ends with Error, and nothing else does, so a finding or an
event cannot be taken for an exception. No name repeats the name of the package.
Every class, function and method has a docstring.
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


def _public(cls):
    """The public functions of a class."""
    for name, member in vars(cls).items():
        if isinstance(member, (classmethod, staticmethod)):
            member = member.__func__
        elif isinstance(member, property):
            member = member.fget
        if not name.startswith("_") and inspect.isfunction(member):
            yield f"{cls.__name__}.{name}", member


class PublicNamesTest(unittest.TestCase):
    def test_only_exceptions_end_with_error(self) -> None:
        for name in picr_libp2p.__all__:
            value = getattr(picr_libp2p, name)
            if inspect.isclass(value):
                self.assertEqual(
                    name.endswith("Error"), issubclass(value, Exception), name
                )

    def test_no_name_repeats_the_package(self) -> None:
        for name in picr_libp2p.__all__:
            self.assertFalse(name.lower().startswith("picr"), name)

    def test_everything_has_a_docstring(self) -> None:
        for name in picr_libp2p.__all__:
            value = getattr(picr_libp2p, name)
            if inspect.isclass(value):
                # A dataclass without a docstring gets its signature as one.
                text = value.__doc__ or ""
                self.assertFalse(text.startswith(f"{name}("), name)
                self.assertTrue(text, name)
                for method, function in _public(value):
                    self.assertTrue(function.__doc__, method)
            elif inspect.isfunction(value):
                self.assertTrue(value.__doc__, name)


if __name__ == "__main__":
    unittest.main()
