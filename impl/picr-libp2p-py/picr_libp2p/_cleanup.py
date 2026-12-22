"""Cancellation-aware best-effort connection cleanup."""

from __future__ import annotations

import asyncio
import inspect
import logging
from typing import Any

logger = logging.getLogger(__name__)

_CLOSE_TIMEOUT_SECONDS = 1.0


def _current_async_library() -> str:
    try:
        import sniffio

        try:
            return sniffio.current_async_library()
        except Exception:
            pass
    except ImportError:
        pass
    try:
        asyncio.get_running_loop()
        return "asyncio"
    except RuntimeError:
        pass
    try:
        import trio

        trio.lowlevel.current_task()
        return "trio"
    except Exception:
        return "unknown"


def _log_close_failure(error: BaseException) -> None:
    logger.warning(
        "best-effort connection close failed with %s; preserving the "
        "original guard error",
        type(error).__name__,
    )


def _consume_abandoned_close(task: asyncio.Task) -> None:
    try:
        error = task.exception()
    except asyncio.CancelledError:
        return
    if error is not None:
        _log_close_failure(error)


async def _await_trio_close(close_awaitable: Any) -> None:
    import trio

    try:
        with trio.CancelScope(shield=True):
            with trio.move_on_after(
                _CLOSE_TIMEOUT_SECONDS
            ) as timeout_scope:
                await close_awaitable
            if timeout_scope.cancelled_caught:
                logger.warning("best-effort connection close timed out")
    except trio.Cancelled:
        raise
    except BaseException as error:
        _log_close_failure(error)


async def _await_asyncio_close(close_awaitable: Any) -> None:
    close_task = asyncio.ensure_future(close_awaitable)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _CLOSE_TIMEOUT_SECONDS
    cancellation = None

    while not close_task.done():
        remaining = deadline - loop.time()
        if remaining <= 0:
            close_task.cancel()
            break
        try:
            await asyncio.wait({close_task}, timeout=remaining)
        except asyncio.CancelledError as error:
            if cancellation is None:
                cancellation = error

    if close_task.done():
        try:
            close_task.result()
        except asyncio.CancelledError:
            logger.warning("best-effort connection close did not complete")
        except BaseException as error:
            _log_close_failure(error)
    else:
        logger.warning("best-effort connection close timed out")
        close_task.add_done_callback(_consume_abandoned_close)

    if cancellation is not None:
        raise cancellation


async def close_best_effort(connection: Any) -> None:
    """Close a refused connection without hiding the refusal.

    Cleanup is shielded from cancellation where the running async library
    supports that, bounded so a stuck close cannot hang the upgrade path,
    and ordinary close errors are logged instead of replacing the guard's
    refusal. A cancellation delivered while cleanup is running is raised
    again after the bounded cleanup attempt.
    """
    close = getattr(connection, "close", None)
    if not callable(close):
        return
    try:
        result = close()
    except Exception as error:
        _log_close_failure(error)
        return
    if not inspect.isawaitable(result):
        return

    library = _current_async_library()
    if library == "trio":
        await _await_trio_close(result)
    elif library == "asyncio":
        await _await_asyncio_close(result)
    else:
        try:
            await result
        except Exception as error:
            _log_close_failure(error)
