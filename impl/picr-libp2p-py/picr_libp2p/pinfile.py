"""The learned pins of a guard in a file.

The rules are in docs/design/pin-files.md. They are the same in all four
languages. DowngradeGuard.open() loads the file, and the guard saves every
change of its pins by itself.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Optional, Tuple, Union

import picr

from .peer_id import canonical_peer_id
from .refusal import log_field

if TYPE_CHECKING:
    from .guard import DowngradeGuard

logger = logging.getLogger(__name__)

PINS_AHEAD = "picr: stored pins are ahead of the clock"
SAVE_FAILED = "picr: saving the pins failed"
SAVE_WORKS = "picr: saving the pins works again"

# A slow save makes the next one wait this many times as long as it took, so
# that saving takes about 1 % of the time or less.
_SLOW_SAVE_SHARE = 100

# The error of a failed save and the one of the save before it, for the log.
_Failure = Tuple[Exception, Optional[Exception]]


@dataclass
class _Delays:
    """How long a change waits for its save, in seconds."""

    # A change of what a pin protects. It collects the changes that follow
    # the first one.
    save: float = 1.0
    # Pins that only got newer.
    refresh: float = 3600.0
    # After a save that failed.
    retry: float = 10.0
    # The longest pause after a slow save.
    slow: float = 60.0


@dataclass(frozen=True)
class PinFileStatus:
    """The pins of a guard and the state of its file."""

    # The real path of the file, empty without a pin file.
    path: str
    # Records in memory, and how many fit. New peers get no pin when it is
    # full, and GuardStats.store_full counts their sessions.
    pins: int
    capacity: int
    # Records that are too old to protect.
    expired: int
    # Records with a refresh time ahead of the clock, which means that this
    # clock is or was wrong.
    future: int
    # The file lacks a change.
    unsaved: bool
    # Seconds since the epoch of the last save by this guard, if any.
    last_saved: Optional[float]
    failed_saves: int
    # None again after a save that worked.
    last_error: Optional[Exception]


def create_pin_file(path: Union[str, os.PathLike[str]]) -> None:
    """Create an empty pin file for DowngradeGuard.open().

    Call it once, in the step that creates the identity key of the node, and
    not at every start: a node whose file got lost must not go on as if it
    had never met a peer. It fails when the path exists, also as a link that
    leads nowhere, and never replaces anything.
    """
    target = _text_path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    os.close(os.open(target, flags, 0o600))
    try:
        # The path is ours now. save_pins() replaces the file as a whole and
        # syncs the directory.
        picr.save_pins(target, {})
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise


def _text_path(path: Union[str, os.PathLike[str]]) -> str:
    target = os.fspath(path)
    if not isinstance(target, str):
        raise TypeError("path must be str or os.PathLike[str]")
    return target


def _log(level: int, message: str, fields: str, *values: object) -> None:
    try:
        logger.log(level, f"{message} {fields}", *values)
    except Exception:
        # A broken logging setup must not stop a save.
        pass


def _is_peer_key(key: str) -> bool:
    try:
        return canonical_peer_id(key) == key
    except ValueError:
        return False


class PinFile:
    """Keeps the pins of one guard in its file. The guard uses it."""

    def __init__(
        self, guard: DowngradeGuard, path: str, stamp: picr.PinSnapshotStamp
    ) -> None:
        self.path = path
        self.delays = _Delays()
        self._guard = guard
        # Held for a whole save, so that only one runs at a time. It is always
        # taken before the lock of the guard.
        self._saving = threading.Lock()
        # The content that was last read or written. It belongs to _saving.
        self._stamp = stamp
        # The fields below belong to the lock of the guard.
        self._timer: Optional[threading.Timer] = None
        self._due = 0.0
        # All changes of the pins, and those that are in the file.
        self._changes = 0
        self._saved = 0
        # An unsaved change must not wait for delays.refresh.
        self._urgent = False
        # A save is writing. It plans the next one when it ends.
        self._running = False
        # No more automatic saves.
        self._stopped = False
        # Something else has changed the file. This never goes back.
        self._changed = False
        self._took = 0.0
        self._last_saved: Optional[float] = None
        self._failed_saves = 0
        self._last_error: Optional[Exception] = None

    @classmethod
    def load(
        cls, guard: DowngradeGuard, path: Union[str, os.PathLike[str]]
    ) -> PinFile:
        """Read the file at path into the store of guard, which nothing else
        uses yet."""
        target = _text_path(path)
        try:
            # A save replaces the path itself. Follow links now, so that it
            # replaces the file and not the link, and make the path absolute.
            real = os.path.realpath(target, strict=True)
        except FileNotFoundError as error:
            raise FileNotFoundError(
                error.errno,
                "picr cannot open the pin file. Create it once with "
                "create_pin_file, or restore a backup if this node had one",
                target,
            ) from error
        pins, stamp = picr.load_pins(real, guard.store.policy().capacity)
        now = guard._clock()
        future = 0
        for key, pin in pins.items():
            if not _is_peer_key(key):
                raise picr.PinSnapshotCorruptError(
                    real, f"{json.dumps(key)} is not a peer ID in base58"
                )
            if not guard.store.restore(key, pin):
                raise picr.PinSnapshotCorruptError(
                    real, "validated snapshot record was rejected"
                )
            future += pin.last_refreshed > now
        if future:
            _log(
                logging.WARNING,
                PINS_AHEAD,
                "path=%s pins=%d",
                log_field(real),
                future,
            )
        return cls(guard, real, stamp)

    def note_session_locked(
        self,
        peer_id: str,
        before: Optional[picr.Pin],
        outcome: picr.Outcome[str],
        now: int,
    ) -> Optional[threading.Timer]:
        """Find out whether a session changed the pins. before is the live pin
        of the peer ahead of the session. The result is for start()."""
        if outcome.verdict is not picr.Verdict.Accept:
            return None  # A refused session changes nothing.
        stronger = (picr.Raised, picr.BindingPinned, picr.Expired)
        if any(isinstance(event.kind, stronger) for event in outcome.events):
            return self.note_locked(urgent=True)
        # A newer time or another suite.
        if self._guard.store.pin(peer_id, now) != before:
            return self.note_locked(urgent=False)
        return None

    def note_locked(self, *, urgent: bool) -> Optional[threading.Timer]:
        """Note a change of the pins that is not in the file. The caller holds
        the lock of the guard, and passes the result to start() after it has
        released it."""
        self._changes += 1
        self._urgent = self._urgent or urgent
        return self._plan_locked()

    def _plan_locked(self) -> Optional[threading.Timer]:
        """The timer for the next save, when a new one is needed."""
        if self._changes == self._saved or self._running or self._stopped:
            return None
        delays = self.delays
        delay = delays.refresh
        if self._urgent:
            delay = delays.save if self._last_error is None else delays.retry
            delay = max(delay, min(_SLOW_SAVE_SHARE * self._took, delays.slow))
        due = time.monotonic() + delay
        if self._timer is not None:
            if due >= self._due:
                return None  # A planned save is never moved back.
            self._timer.cancel()
        timer = threading.Timer(delay, self.save, kwargs={"automatic": True})
        # The save of a change of what a pin protects keeps the process
        # running until it is done. A retry and a save of newer times do not.
        timer.daemon = not self._urgent or self._last_error is not None
        self._timer, self._due = timer, due
        return timer

    def start(self, timer: Optional[threading.Timer]) -> None:
        """Start a timer that note_locked() returned. Call it without the
        lock of the guard."""
        failed = self._start(timer)
        if failed is not None:
            self._log_save(*failed)

    def _start(self, timer: Optional[threading.Timer]) -> Optional[_Failure]:
        """Start timer. When there is no thread to be had, that is a failed
        save, whose errors this returns for _log_save()."""
        if timer is None:
            return None
        try:
            timer.start()
        except RuntimeError as error:
            # The change stays unsaved, and the next one, flush() or close()
            # tries again.
            with self._guard._lock:
                if self._timer is timer:
                    self._timer = None
                previous = self._last_error
                self._failed_saves += 1
                self._last_error = error
            return error, previous
        return None

    def save(self, *, automatic: bool) -> None:
        """Write the pins if the file lacks a change. A manual save raises
        when that fails, and always once something else has changed the
        file."""
        with self._saving:
            written = self._write(automatic)
        if written is None:
            return
        error, previous, unstarted = written
        # The lines are written after the locks have been released.
        self._log_save(error, previous)
        if unstarted is not None:
            self._log_save(*unstarted)
        if error is not None and not automatic:
            raise error

    def _write(
        self, automatic: bool
    ) -> Optional[
        Tuple[Optional[Exception], Optional[Exception], Optional[_Failure]]
    ]:
        """One save, under _saving. Returns None when there was nothing to
        write, and otherwise the errors of this save and of the one before,
        and what _start() said about the next one."""
        guard = self._guard
        with guard._lock:
            # A timer that was waiting for _saving while another save ran.
            if automatic and self._timer is not threading.current_thread():
                return None
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if self._changed:
                if automatic:
                    return None
                # Only a restart can help, because it reads the other content.
                raise picr.PinSnapshotChangedError(self.path)
            if self._changes == self._saved:
                return None
            records = guard.store.pins()
            changes = self._changes
            self._running, self._urgent = True, False
        started = time.monotonic()
        done = False
        error: Optional[Exception] = None
        previous: Optional[Exception] = None
        try:
            # Handshakes go on while this writes.
            self._stamp = picr.save_pins(self.path, records, self._stamp)
            done = True
        except Exception as failed:
            error = failed
        finally:
            # Also after an interrupt, or no save would be planned again.
            with guard._lock:
                previous = self._last_error
                self._running = False
                self._took = time.monotonic() - started
                if done:
                    self._saved = changes
                    self._last_saved = time.time()
                    self._last_error = None
                else:
                    self._urgent = True
                if error is not None:
                    self._failed_saves += 1
                    self._last_error = error
                if isinstance(error, picr.PinSnapshotChangedError):
                    self._changed = self._stopped = True
                timer = self._plan_locked()
            unstarted = self._start(timer)
        return error, previous, unstarted

    def _log_save(
        self, error: Optional[Exception], previous: Optional[Exception]
    ) -> None:
        """One line for the first failure of a series and one for its end. A
        changed file ends the saves, so it always gets a line."""
        path = log_field(self.path)
        if error is None:
            if previous is not None:
                _log(logging.WARNING, SAVE_WORKS, "path=%s", path)
        elif previous is None or isinstance(
            error, picr.PinSnapshotChangedError
        ):
            _log(
                logging.ERROR,
                SAVE_FAILED,
                "path=%s error=%s",
                path,
                json.dumps(str(error) or type(error).__name__),
            )

    def close(self) -> None:
        with self._guard._lock:
            self._stopped = True
        self.save(automatic=False)

    def status_locked(self, status: PinFileStatus) -> PinFileStatus:
        """status with the fields about this file."""
        return replace(
            status,
            path=self.path,
            unsaved=self._changes != self._saved,
            last_saved=self._last_saved,
            failed_saves=self._failed_saves,
            last_error=self._last_error,
        )
