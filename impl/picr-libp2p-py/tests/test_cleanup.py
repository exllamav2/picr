"""The best-effort close of a refused connection."""

import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
from picr_libp2p import _cleanup
from picr_libp2p._cleanup import close_best_effort

try:
    import trio
except ImportError:
    trio = None

LOGGER = "picr_libp2p._cleanup"


class Connection:
    def __init__(self, close) -> None:
        self.close = close


def drive(coroutine) -> None:
    """Run a coroutine outside every event loop. It must not wait."""
    try:
        coroutine.send(None)
    except StopIteration:
        return
    coroutine.close()
    raise AssertionError("the coroutine waited")


def messages(logs) -> list:
    return [record.getMessage() for record in logs.records]


FAILED = (
    "best-effort connection close failed with OSError; preserving the "
    "original guard error"
)


class CloseTest(unittest.TestCase):
    def test_a_connection_without_a_close_is_left_alone(self) -> None:
        for connection in (object(), Connection("closed")):
            with self.assertNoLogs(LOGGER):
                asyncio.run(close_best_effort(connection))

    def test_a_close_that_does_not_wait(self) -> None:
        closed = []
        with self.assertNoLogs(LOGGER):
            asyncio.run(close_best_effort(Connection(lambda: closed.append(1))))
        self.assertEqual(closed, [1])

        def broken():
            raise OSError("already disconnected")

        with self.assertLogs(LOGGER, "WARNING") as logs:
            asyncio.run(close_best_effort(Connection(broken)))
        self.assertEqual(messages(logs), [FAILED])

    def test_a_close_that_is_cancelled_is_logged(self) -> None:
        async def close():
            raise asyncio.CancelledError

        with self.assertLogs(LOGGER, "WARNING") as logs:
            asyncio.run(close_best_effort(Connection(close)))
        self.assertEqual(
            messages(logs), ["best-effort connection close did not complete"]
        )

    def test_a_close_that_takes_too_long_is_cancelled(self) -> None:
        cancelled = []

        async def close():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.append(1)
                raise

        async def scenario():
            await asyncio.wait_for(close_best_effort(Connection(close)), 10)
            await asyncio.sleep(0)
            # Seen here, and not when the end of the loop cancels every task.
            self.assertEqual(cancelled, [1])

        with (
            patch.object(_cleanup, "_CLOSE_TIMEOUT_SECONDS", 0.01),
            self.assertLogs(LOGGER, "WARNING"),
        ):
            asyncio.run(scenario())

    def test_a_close_that_goes_on_after_the_time_limit(self) -> None:
        timed_out = "best-effort connection close timed out"
        for error, expected in (
            (OSError("late"), [timed_out, FAILED]),
            (None, [timed_out]),
        ):

            async def scenario():
                release = asyncio.Event()
                task = None

                async def close():
                    nonlocal task
                    task = asyncio.current_task()
                    try:
                        await release.wait()
                    except asyncio.CancelledError:
                        await release.wait()
                    if error is not None:
                        raise error

                await close_best_effort(Connection(close))
                release.set()
                await asyncio.wait({task})

            with (
                self.subTest(error=error),
                patch.object(_cleanup, "_CLOSE_TIMEOUT_SECONDS", 0.01),
                self.assertLogs(LOGGER, "WARNING") as logs,
            ):
                asyncio.run(scenario())
                self.assertEqual(messages(logs), expected)

    @unittest.skipIf(trio is None, "trio not installed")
    def test_a_trio_close_that_works_writes_nothing(self) -> None:
        async def close():
            await trio.lowlevel.checkpoint()

        with self.assertNoLogs(LOGGER):
            trio.run(close_best_effort, Connection(close))

    @unittest.skipIf(trio is None, "trio not installed")
    def test_the_library_is_found_without_sniffio(self) -> None:
        async def ask():
            return _cleanup._current_async_library()

        with patch.dict(sys.modules, {"sniffio": None}):
            self.assertEqual(_cleanup._current_async_library(), "unknown")
            self.assertEqual(asyncio.run(ask()), "asyncio")
            self.assertEqual(trio.run(ask), "trio")

    def test_a_close_outside_every_library_still_runs(self) -> None:
        closed = []

        async def close():
            closed.append(1)

        async def broken():
            raise OSError("already disconnected")

        with patch.dict(sys.modules, {"sniffio": None}):
            drive(close_best_effort(Connection(close)))
            with self.assertLogs(LOGGER, "WARNING") as logs:
                drive(close_best_effort(Connection(broken)))
        self.assertEqual(closed, [1])
        self.assertEqual(messages(logs), [FAILED])


if __name__ == "__main__":
    unittest.main()
