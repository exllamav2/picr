"""Rules for the public names of this package.

Every exception ends with Error, and nothing else does, so a finding or an
event cannot be taken for an exception.
"""

import inspect
import unittest

import picr


class PublicNamesTest(unittest.TestCase):
    def test_only_exceptions_end_with_error(self) -> None:
        for name in picr.__all__:
            value = getattr(picr, name)
            if inspect.isclass(value):
                self.assertEqual(
                    name.endswith("Error"), issubclass(value, Exception), name
                )


if __name__ == "__main__":
    unittest.main()
