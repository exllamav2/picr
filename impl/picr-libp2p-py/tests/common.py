"""Every test module imports this, so that a hang ends the run.

faulthandler prints the stack of each thread and ends the process when one
test, with its setUp, tearDown and cleanups, takes longer than the limit.
The timer is started again after each test, so it also ends a run that
hangs between two tests or does not exit after the last one.

The limit is 60 seconds, or PICR_TEST_TIME_LIMIT.
"""

import faulthandler
import os
import sys
import unittest

TIME_LIMIT_SECONDS = float(os.environ.get("PICR_TEST_TIME_LIMIT", "60"))

_run = unittest.TestCase.run


def _start_timer() -> None:
    faulthandler.dump_traceback_later(
        TIME_LIMIT_SECONDS, exit=True, file=sys.__stderr__
    )


def _run_with_limit(self, result=None):
    _start_timer()
    try:
        return _run(self, result)
    finally:
        _start_timer()


unittest.TestCase.run = _run_with_limit
