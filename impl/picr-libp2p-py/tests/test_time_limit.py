"""The time limit that tests/common.py puts on every test."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

import common  # noqa: F401

TESTS = Path(__file__).resolve().parent

SCRIPT = """
import sys, threading, time, unittest
sys.path.insert(0, {tests!r})
import common


class Test(unittest.TestCase):
    def test_it(self):
        {body}


unittest.main()
"""


def run(body: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", "-c", SCRIPT.format(tests=str(TESTS), body=body)],
        env={**os.environ, "PICR_TEST_TIME_LIMIT": "2"},
        capture_output=True,
        text=True,
        timeout=50,
    )


class TimeLimitTest(unittest.TestCase):
    def test_a_test_that_passes_is_not_touched(self) -> None:
        done = run("pass")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_test_that_hangs_ends_the_run(self) -> None:
        done = run("time.sleep(40)")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Timeout (0:00:02)!", done.stderr)
        self.assertIn("in test_it", done.stderr)

    def test_a_thread_left_behind_ends_the_run(self) -> None:
        done = run("threading.Thread(target=time.sleep, args=(40,)).start()")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Timeout (0:00:02)!", done.stderr)

    def test_every_test_module_has_the_limit(self) -> None:
        modules = sorted(TESTS.glob("test_*.py"))
        self.assertGreater(len(modules), 8)
        for module in modules:
            with self.subTest(module.name):
                lines = module.read_text().splitlines()
                self.assertIn("import common  # noqa: F401", lines)


if __name__ == "__main__":
    unittest.main()
