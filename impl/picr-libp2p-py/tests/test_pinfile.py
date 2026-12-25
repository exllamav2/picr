"""The guard with a pin file, by the rules of docs/design/pin-files.md.

The first seven tests of PinFileTest are the seven that every guard has.
"""

import json
import logging
import os
import random
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
import picr
from picr_libp2p import Guard, PinFileStatus, create_pin_file
from picr_libp2p.pinfile import _Delays
from peer_ids import pid
from proofs import HYBRID_PROOF

HYBRID = "/noise-mlkem768-hfs/0.1.0"
NOISE = "/noise"
TLS = "/tls/1.0.0"
X25519_MLKEM768 = 0x11EC
SECP256R1_MLKEM768 = 0x11EB

T0 = 1_798_100_000
DAY = 86_400
LOGGER = "picr_libp2p.pinfile"

# The saves of the tests that must not wait for the real delays. No pause
# after a slow save: a disk can need more than 10 ms to sync a file.
FAST = _Delays(save=0.01, refresh=3600.0, retry=10.0, slow=0.0)

CHILD_PATH = os.pathsep.join(
    str(path) for path in (ROOT, ROOT.parent / "picr-py", ROOT / "tests")
)


def wait_until(condition, what: str, seconds: float = 30.0) -> None:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            raise AssertionError(f"timed out: {what}")
        time.sleep(0.005)


def pins_in(path: str) -> dict:
    return picr.load_pins(path, 100_000)[0]


def in_the_log(path: str) -> str:
    """The path as a log line has it: quoted if it has a backslash."""
    return json.dumps(path) if "\\" in path else path


@contextmanager
def saves_fail(path: str) -> Iterator[None]:
    """Every save to path fails: on Unix its directory is read-only, and on
    Windows another program has the file open."""
    if os.name == "nt":
        with open(path, "rb"):
            yield
        return
    directory = os.path.dirname(path)
    os.chmod(directory, 0o500)
    try:
        yield
    finally:
        os.chmod(directory, 0o700)


def learn(guard: Guard, name: str) -> picr.Verdict:
    """A hybrid session with a bound offer."""
    return guard.after_handshake(
        pid(name), HYBRID, authenticated=True, binding=HYBRID_PROOF
    ).verdict


def weaker(guard: Guard, name: str) -> picr.Verdict:
    """A classical session without a binding."""
    return guard.after_handshake(
        pid(name), NOISE, authenticated=True, binding=None
    ).verdict


def child(code: str, *arguments: str, stderr=None) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-B", "-c", code, *arguments],
        env={**os.environ, "PYTHONPATH": CHILD_PATH},
        stdout=subprocess.PIPE,
        stderr=stderr,
        text=True,
    )


class PinFileCase(unittest.TestCase):
    def setUp(self) -> None:
        self.now = T0

    def directory(self, parent=None) -> str:
        directory = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(directory.cleanup)
        return os.path.realpath(directory.name)

    def new_pin_file(self) -> str:
        path = os.path.join(self.directory(), "pins")
        create_pin_file(path)
        return path

    def open(self, path, delays=FAST, **arguments) -> Guard:
        arguments.setdefault("clock", lambda: self.now)
        guard = Guard.open(path, **arguments)
        if delays is not None:
            guard._file.delays = delays
        # End the timers before the directory goes.
        self.addCleanup(self.close_quietly, guard)
        return guard

    @staticmethod
    def close_quietly(guard: Guard) -> None:
        try:
            guard.close()
        except (OSError, picr.PinSnapshotError):
            pass

    @staticmethod
    def unsaved(guard: Guard) -> bool:
        return guard.pin_file_status().unsaved


class PinFileTest(PinFileCase):
    def test_a_pin_and_a_reset_survive_a_restart(self) -> None:
        path = self.new_pin_file()
        # The delays of a real guard, and neither flush() nor close().
        first = self.open(path, delays=None)
        self.assertEqual(learn(first, "a"), picr.Verdict.Accept)
        wait_until(lambda: not self.unsaved(first), "the automatic save")
        self.assertEqual(list(pins_in(path)), [pid("a")])

        second = self.open(path)
        self.assertFalse(self.unsaved(second))
        self.assertEqual(weaker(second, "a"), picr.Verdict.Refuse)
        self.assertIsNotNone(second.reset(pid("a")))
        second.close()
        self.assertEqual(pins_in(path), {})

        third = self.open(path)
        self.assertEqual(weaker(third, "a"), picr.Verdict.Accept)

    def test_a_killed_process_keeps_every_confirmed_pin(self) -> None:
        writer = """if True:
            import sys
            from picr_libp2p import Guard
            from peer_ids import pid
            from proofs import HYBRID_PROOF
            guard = Guard.open(sys.argv[1])
            number = 0
            while True:
                name = f"peer-{number}"
                guard.after_handshake(
                    pid(name), sys.argv[2], authenticated=True, binding=HYBRID_PROOF
                )
                guard.flush()
                print(name, flush=True)
                number += 1
            """
        for _ in range(20):
            path = self.new_pin_file()
            process = child(writer, path, HYBRID)
            try:
                first = process.stdout.readline()
                time.sleep(random.uniform(0, 0.06))
            finally:
                process.kill()
            rest, _ = process.communicate(timeout=30)
            if os.name == "posix":
                self.assertEqual(process.returncode, -signal.SIGKILL)
            confirmed = (first + rest).split("\n")[:-1]
            self.assertTrue(confirmed)
            stored = pins_in(path)
            for name in confirmed:
                self.assertEqual(stored[pid(name)].level, 3, name)
            self.open(path, clock=None)

    @unittest.skipUnless(
        "PICR_SMALL_DIR" in os.environ, "run it with tools/small_disk.sh"
    )
    def test_a_full_disk_stops_neither_protection_nor_later_saves(
        self,
    ) -> None:
        directory = self.directory(os.environ["PICR_SMALL_DIR"])
        path = os.path.join(directory, "pins")
        create_pin_file(path)
        guard = self.open(path, delays=_Delays(save=3600.0, retry=3600.0))
        learn(guard, "a")
        guard.flush()
        saved = Path(path).read_bytes()

        # At most 1 MiB, so that a normal disk is never filled.
        filler = os.path.join(directory, "filler")
        with self.assertRaises(OSError):
            with open(filler, "wb", buffering=0) as file:
                for _ in range(256):
                    file.write(bytes(4096))
        learn(guard, "b")
        with self.assertLogs(LOGGER) as logs:
            with self.assertRaises(OSError):
                guard.flush()
            self.assertEqual(Path(path).read_bytes(), saved)
            self.assertEqual(
                sorted(os.listdir(directory)), ["filler", "pins"]
            )
            self.assertEqual(weaker(guard, "b"), picr.Verdict.Refuse)

            os.unlink(filler)
            guard.close()
        self.assertEqual(len(pins_in(path)), 2)
        self.assertEqual(
            [record.levelname for record in logs.records],
            ["ERROR", "WARNING"],
        )

    def test_a_path_in_bytes_is_refused_also_for_a_missing_file(self) -> None:
        missing = os.fsencode(os.path.join(self.directory(), "missing"))
        for call in (Guard.open, create_pin_file):
            with self.subTest(call=call.__name__):
                with self.assertRaisesRegex(TypeError, "path must be str"):
                    call(missing)
                self.assertFalse(os.path.lexists(missing))

    def test_open_and_create_refuse_and_change_nothing(self) -> None:
        directory = self.directory()
        missing = os.path.join(directory, "missing")
        with self.assertRaisesRegex(
            FileNotFoundError, "create_pin_file.*restore a backup"
        ):
            Guard.open(missing)
        self.assertFalse(os.path.lexists(missing))

        path = self.new_pin_file()
        guard = self.open(path)
        learn(guard, "a")
        learn(guard, "b")
        guard.close()
        saved = Path(path).read_bytes()
        with self.assertRaises(picr.PinSnapshotCorruptError) as raised:
            Guard.open(path, policy=picr.PinPolicy(capacity=1))
        self.assertEqual(raised.exception.reason, "count_over_capacity")

        damaged = bytearray(saved)
        damaged[40] ^= 1
        Path(path).write_bytes(damaged)
        with self.assertRaises(picr.PinSnapshotCorruptError) as raised:
            Guard.open(path)
        self.assertEqual(raised.exception.reason, "checksum_mismatch")
        self.assertEqual(Path(path).read_bytes(), damaged)

        Path(path).write_bytes(saved)
        with self.assertRaises(FileExistsError):
            create_pin_file(path)
        self.assertEqual(Path(path).read_bytes(), saved)

        link = os.path.join(os.path.dirname(path), "link")
        os.symlink("nowhere", link)
        with self.assertRaises(FileExistsError):
            create_pin_file(link)
        self.assertEqual(
            sorted(os.listdir(os.path.dirname(path))), ["link", "pins"]
        )

    def test_a_second_guard_cannot_undo_the_pins_of_the_first(self) -> None:
        path = self.new_pin_file()
        first = self.open(path)
        second = self.open(path, delays=_Delays(save=3600.0))
        learn(first, "a")
        learn(second, "b")
        first.flush()
        with self.assertLogs(LOGGER, "ERROR") as logs:
            with self.assertRaises(picr.PinSnapshotChangedError):
                second.flush()
        self.assertEqual(list(pins_in(path)), [pid("a")])
        self.assertEqual(len(logs.records), 1)
        self.assertIn(f"path={in_the_log(path)} ", logs.output[0])

        # It stays like this until a restart, also when pins change.
        learn(second, "c")
        status = second.pin_file_status()
        self.assertTrue(status.unsaved)
        self.assertEqual(status.failed_saves, 1)
        self.assertIsInstance(status.last_error, picr.PinSnapshotChangedError)
        with self.assertNoLogs(LOGGER):
            with self.assertRaises(picr.PinSnapshotChangedError):
                second.flush()
            with self.assertRaises(picr.PinSnapshotChangedError):
                second.close()
        self.assertEqual(second.pin_file_status().failed_saves, 1)
        self.assertEqual(weaker(second, "b"), picr.Verdict.Refuse)
        self.assertEqual(list(pins_in(path)), [pid("a")])

    def test_pins_survive_a_start_with_the_clock_in_1970(self) -> None:
        path = self.new_pin_file()
        first = self.open(path)
        learn(first, "a")
        first.close()

        self.now = 60
        with self.assertLogs(LOGGER) as logs:
            second = self.open(path)
        self.assertEqual(
            logs.output,
            [
                f"WARNING:{LOGGER}:picr: stored pins are ahead of the clock "
                f"path={in_the_log(path)} pins=1"
            ],
        )
        self.assertEqual(second.pin_file_status().future, 1)
        self.assertEqual(weaker(second, "a"), picr.Verdict.Refuse)
        learn(second, "b")
        second.flush()
        self.now = T0 + 60
        self.assertEqual(weaker(second, "a"), picr.Verdict.Refuse)
        status = second.pin_file_status()
        self.assertEqual((status.future, status.expired), (0, 1))
        second.close()

        self.now = T0 + 120
        third = self.open(path)
        self.assertEqual(weaker(third, "a"), picr.Verdict.Refuse)

    def test_the_file_has_the_pins_of_memory_after_parallel_use(self) -> None:
        path = self.new_pin_file()
        guard = self.open(
            path,
            delays=_Delays(save=0.001, refresh=0.002, retry=0.01, slow=0.0),
        )
        errors = []

        def work(worker: int) -> None:
            try:
                for step in range(40):
                    self.now = T0 + step
                    name = f"peer-{(worker * 7 + step) % 50}"
                    if (worker + step) % 5 == 0:
                        guard.reset(pid(name))
                    else:
                        learn(guard, name)
                    if (worker + step) % 3 == 0:
                        guard.flush()
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        guard.close()
        self.assertEqual(errors, [])
        self.assertGreater(len(guard.export_pins()), 10)
        self.assertEqual(pins_in(path), dict(guard.export_pins()))
        status = guard.pin_file_status()
        self.assertFalse(status.unsaved)
        self.assertEqual(status.failed_saves, 0)


class PinFileSaveTest(PinFileCase):
    """When the guard saves."""

    def test_a_busy_guard_saves_after_the_first_change(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.2, slow=0.0))
        end = time.monotonic() + 5
        number = 0
        while guard.pin_file_status().last_saved is None:
            self.assertLess(time.monotonic(), end, "each change postponed it")
            learn(guard, f"peer-{number}")
            number += 1
            time.sleep(0.02)
        self.assertNotEqual(pins_in(path), {})

    def test_a_slow_save_makes_the_next_one_wait(self) -> None:
        path = self.new_pin_file()
        save_pins = picr.save_pins

        def slow(*arguments):
            time.sleep(0.05)
            return save_pins(*arguments)

        guard = self.open(path, delays=_Delays(save=0.01, slow=60.0))
        with patch.object(picr, "save_pins", slow):
            learn(guard, "a")
            wait_until(lambda: not self.unsaved(guard), "the first save")
            learn(guard, "b")
            # A hundred times the 50 ms are 5 s.
            time.sleep(0.5)
            self.assertTrue(self.unsaved(guard))
        self.assertEqual(list(pins_in(path)), [pid("a")])

    def test_the_pause_after_a_slow_save_is_bounded(self) -> None:
        path = self.new_pin_file()
        save_pins = picr.save_pins

        def slow(*arguments):
            time.sleep(0.1)
            return save_pins(*arguments)

        guard = self.open(path, delays=_Delays(save=0.01, slow=0.2))
        with patch.object(picr, "save_pins", slow):
            learn(guard, "a")
            wait_until(lambda: not self.unsaved(guard), "the first save")
            # Without the bound the pause is a hundred times the 100 ms.
            learn(guard, "b")
            wait_until(lambda: not self.unsaved(guard), "the second save")

    def test_a_fast_save_makes_no_long_pause(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.01, slow=1000.0))
        begin = time.monotonic()
        learn(guard, "a")
        wait_until(lambda: not self.unsaved(guard), "the first save")
        # The save took less than this, which has its timer in it, too.
        took = time.monotonic() - begin
        before = time.monotonic()
        learn(guard, "b")
        self.assertLessEqual(guard._file._due - before, 100 * took)

    def test_a_first_pin_and_a_first_binding_are_saved_soon(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        # TLS and QUIC bind no offer, so this is how most pins start.
        guard.after_handshake(pid("a"), HYBRID, authenticated=True, binding=None)
        wait_until(lambda: not self.unsaved(guard), "the first pin")
        self.assertFalse(pins_in(path)[pid("a")].binding)
        # A first binding at the same level protects more, too.
        learn(guard, "a")
        wait_until(lambda: not self.unsaved(guard), "the first binding")
        self.assertTrue(pins_in(path)[pid("a")].binding)

    def test_a_reset_is_saved_soon(self) -> None:
        # Without flush() or close(): a process that is killed later must not
        # bring the pin back.
        path = self.new_pin_file()
        guard = self.open(path)
        self.assertEqual(learn(guard, "a"), picr.Verdict.Accept)
        wait_until(lambda: not self.unsaved(guard), "the pin")
        self.assertEqual(list(pins_in(path)), [pid("a")])
        self.assertIsNotNone(guard.reset(pid("a")))
        wait_until(lambda: not self.unsaved(guard), "the reset")
        self.assertEqual(pins_in(path), {})

    def test_a_newer_time_does_not_hold_back_a_new_pin(self) -> None:
        path = self.new_pin_file()
        save_pins = picr.save_pins
        running = threading.Event()
        go_on = threading.Event()

        def blocked(*arguments):
            running.set()
            go_on.wait(5)
            return save_pins(*arguments)

        guard = self.open(path)
        with patch.object(picr, "save_pins", blocked):
            learn(guard, "a")
            self.assertTrue(running.wait(5))
            # Both arrive while a save runs, which plans the next one.
            learn(guard, "b")
            self.now += 5
            learn(guard, "a")
            go_on.set()
            wait_until(lambda: not self.unsaved(guard), "the new pin")
        self.assertEqual(len(pins_in(path)), 2)

    def test_no_save_is_planned_while_one_runs(self) -> None:
        path = self.new_pin_file()
        save_pins = picr.save_pins
        running = threading.Event()
        go_on = threading.Event()
        calls = []

        def blocked(*arguments):
            calls.append(len(arguments[1]))
            running.set()
            go_on.wait(5)
            return save_pins(*arguments)

        guard = self.open(path, delays=_Delays(save=0.01, slow=60.0))
        with patch.object(picr, "save_pins", blocked):
            learn(guard, "a")
            self.assertTrue(running.wait(5))
            # Handshakes go on while the disk is busy.
            self.assertEqual(learn(guard, "b"), picr.Verdict.Accept)
            time.sleep(0.1)
            go_on.set()
            # The next save is planned now, after a save of 100 ms. A plan
            # from before would have saved at once.
            time.sleep(0.3)
            self.assertEqual(calls, [1])
            self.assertTrue(self.unsaved(guard))
        guard.flush()
        self.assertEqual(len(pins_in(path)), 2)

    def test_a_newer_time_waits_for_an_hour_or_the_next_change(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        learn(guard, "a")
        guard.flush()

        self.now += 5
        learn(guard, "a")
        time.sleep(0.1)
        self.assertTrue(self.unsaved(guard))
        self.assertEqual(pins_in(path)[pid("a")].last_refreshed, T0)

        learn(guard, "b")
        wait_until(lambda: not self.unsaved(guard), "the save with the new pin")
        self.assertEqual(
            [pin.last_refreshed for pin in pins_in(path).values()],
            [T0 + 5, T0 + 5],
        )

        guard._file.delays = _Delays(save=3600.0, refresh=0.01, slow=0.0)
        self.now += 5
        learn(guard, "a")
        wait_until(lambda: not self.unsaved(guard), "the save of the time")
        self.assertEqual(pins_in(path)[pid("a")].last_refreshed, T0 + 10)

    def test_another_suite_and_a_restored_pin_are_changes(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        report = lambda suite: guard.after_handshake(
            pid("a"), TLS, authenticated=True, binding=None, tls_group=suite
        )
        report(X25519_MLKEM768)
        guard.flush()
        report(SECP256R1_MLKEM768)
        time.sleep(0.1)
        self.assertTrue(self.unsaved(guard), "it waits like a newer time")
        guard.flush()
        self.assertEqual(
            pins_in(path)[pid("a")].last_suite, SECP256R1_MLKEM768
        )

        self.assertTrue(guard.restore_pin(pid("b"), picr.Pin(3, False, T0)))
        wait_until(lambda: not self.unsaved(guard), "the restored pin")
        self.assertEqual(len(pins_in(path)), 2)

    def test_a_session_that_teaches_nothing_needs_no_save(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        learn(guard, "a")
        guard.flush()

        def version() -> tuple[int, ...]:
            # Without the time of the last access, which on some systems
            # changes when a program only looks.
            status = os.stat(path)
            return (
                status.st_ino, status.st_mode, status.st_size,
                status.st_mtime_ns, status.st_ctime_ns,
            )

        before = version()

        self.assertEqual(learn(guard, "a"), picr.Verdict.Accept)
        self.assertEqual(weaker(guard, "a"), picr.Verdict.Refuse)
        self.assertEqual(weaker(guard, "b"), picr.Verdict.Accept)
        guard.after_unobservable_handshake(pid("a"), authenticated=True)
        guard.after_handshake(
            pid("c"), HYBRID, authenticated=False, binding=HYBRID_PROOF
        )
        self.assertIsNone(guard.reset(pid("nobody")))
        guard.set_static_pin(pid("c"), 3)
        self.assertFalse(guard.restore_pin(pid("d"), picr.Pin(0, False, T0)))
        self.assertFalse(self.unsaved(guard))
        guard.close()
        self.assertEqual(version(), before)

    def test_removing_an_expired_pin_is_a_change(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        learn(guard, "a")
        guard.flush()
        self.now += 180 * DAY
        self.assertEqual(guard.pin_file_status().expired, 1)

        # A refused session removes nothing.
        guard.set_static_pin(pid("a"), 3)
        self.assertEqual(weaker(guard, "a"), picr.Verdict.Refuse)
        self.assertFalse(self.unsaved(guard))
        guard.set_static_pin(pid("a"), 0)
        self.assertEqual(weaker(guard, "a"), picr.Verdict.Accept)
        wait_until(lambda: not self.unsaved(guard), "the removal")
        self.assertEqual(pins_in(path), {})

    def test_a_failed_save_is_tried_again_and_logged_once(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.01, retry=1.0, slow=0.0))
        full = OSError(28, "No space left on device")
        with self.assertLogs(LOGGER) as logs:
            with patch.object(picr, "save_pins", side_effect=full) as write:
                learn(guard, "a")
                wait_until(lambda: write.call_count == 1, "the first save")
                for number in range(10):
                    learn(guard, f"peer-{number}")
                    time.sleep(0.01)
                # The new pins do not move the next try to 10 ms.
                self.assertEqual(write.call_count, 1)
                status = guard.pin_file_status()
                self.assertIs(status.last_error, full)
                self.assertIsNone(status.last_saved)
                wait_until(lambda: write.call_count == 2, "the second try")
                with self.assertRaises(OSError):
                    guard.flush()
                self.assertEqual(guard.pin_file_status().failed_saves, 3)
            wait_until(lambda: not self.unsaved(guard), "the save that works")
        self.assertEqual(len(pins_in(path)), 11)
        status = guard.pin_file_status()
        self.assertIsNone(status.last_error)
        self.assertEqual(status.failed_saves, 3)
        self.assertEqual(
            logs.output,
            [
                f"ERROR:{LOGGER}:picr: saving the pins failed "
                f'path={in_the_log(path)} error="[Errno 28] No space left on device"',
                f"WARNING:{LOGGER}:picr: saving the pins works again "
                f"path={in_the_log(path)}",
            ],
        )

    def test_a_save_that_works_logs_nothing(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=3600.0))
        learn(guard, "a")
        with self.assertNoLogs(LOGGER):
            guard.flush()
        self.assertEqual(list(pins_in(path)), [pid("a")])

    @unittest.skipIf(
        hasattr(os, "geteuid") and os.geteuid() == 0, "root writes anywhere"
    )
    def test_a_file_that_cannot_be_replaced_loses_no_pin(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.01, retry=0.05, slow=0.0))
        with self.assertLogs(LOGGER) as logs:
            with saves_fail(path):
                learn(guard, "a")
                wait_until(
                    lambda: guard.pin_file_status().failed_saves >= 3,
                    "three failed saves",
                )
                with self.assertRaises(PermissionError):
                    guard.flush()
                self.assertEqual(pins_in(path), {})
                self.assertEqual(weaker(guard, "a"), picr.Verdict.Refuse)
            wait_until(lambda: not self.unsaved(guard), "the save that works")
        self.assertEqual(list(pins_in(path)), [pid("a")])
        self.assertEqual(os.listdir(os.path.dirname(path)), ["pins"])
        self.assertEqual(
            [record.levelname for record in logs.records], ["ERROR", "WARNING"]
        )

    def test_a_changed_file_gets_a_line_after_another_failure(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=3600.0, retry=3600.0))
        learn(guard, "a")
        with self.assertLogs(LOGGER, "ERROR") as logs:
            with patch.object(picr, "save_pins", side_effect=OSError(5, "x")):
                with self.assertRaises(OSError):
                    guard.flush()
            picr.save_pins(path, {pid("z"): picr.Pin(3, False, T0)})
            with self.assertRaises(picr.PinSnapshotChangedError):
                guard.flush()
        self.assertEqual(len(logs.records), 2)

    def test_after_a_changed_file_nothing_brings_the_saves_back(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        old = Path(path).read_bytes()
        picr.save_pins(path, {pid("z"): picr.Pin(3, False, T0)})
        with self.assertLogs(LOGGER, "ERROR"):
            learn(guard, "a")
            wait_until(
                lambda: guard.pin_file_status().failed_saves == 1,
                "the automatic save",
            )
        for content in (old, None):
            if content is None:
                os.unlink(path)
            else:
                Path(path).write_bytes(content)
            with self.assertRaises(picr.PinSnapshotChangedError):
                guard.flush()
            learn(guard, f"peer after {content}")
            time.sleep(0.05)
        self.assertFalse(os.path.exists(path))

    def test_a_removed_file_is_written_again(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        learn(guard, "a")
        guard.flush()
        os.unlink(path)
        learn(guard, "b")
        guard.flush()
        self.assertEqual(len(pins_in(path)), 2)

    def test_close_ends_the_automatic_saves(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path)
        guard.close()
        self.assertEqual(learn(guard, "a"), picr.Verdict.Accept)
        time.sleep(0.1)
        self.assertEqual(pins_in(path), {})
        self.assertEqual(weaker(guard, "a"), picr.Verdict.Refuse)
        guard.flush()
        self.assertEqual(list(pins_in(path)), [pid("a")])

    def test_a_closed_guard_plans_no_save(self) -> None:
        # The test above sees only a save that is written in time.
        guard = self.open(self.new_pin_file(), delays=_Delays(save=3600.0))
        guard.close()
        self.assertEqual(learn(guard, "a"), picr.Verdict.Accept)
        self.assertIsNone(guard._file._timer)
        self.assertTrue(self.unsaved(guard))

    def test_close_leaves_no_timer_that_holds_up_the_exit(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=60.0, slow=0.0))
        learn(guard, "a")
        timer = guard._file._timer
        self.addCleanup(timer.cancel)
        self.assertFalse(timer.daemon)
        guard.close()
        # Even a timer that would write nothing keeps the process for its
        # minute.
        timer.join(5)
        self.assertFalse(timer.is_alive())
        self.assertEqual(list(pins_in(path)), [pid("a")])

    def test_a_missing_thread_is_a_failed_save(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.01, retry=0.05, slow=0.0))
        none = RuntimeError("can't start new thread")
        with self.assertLogs(LOGGER) as logs:
            with patch.object(threading.Timer, "start", side_effect=none):
                for name in ("a", "b", "c"):
                    self.assertEqual(learn(guard, name), picr.Verdict.Accept)
            status = guard.pin_file_status()
            self.assertEqual((status.failed_saves, status.unsaved), (3, True))
            self.assertIs(status.last_error, none)
            # The next change tries again.
            learn(guard, "d")
            wait_until(lambda: not self.unsaved(guard), "the next save")
        self.assertEqual(len(pins_in(path)), 4)
        self.assertEqual(
            logs.output,
            [
                f"ERROR:{LOGGER}:picr: saving the pins failed "
                f'path={in_the_log(path)} error="can\'t start new thread"',
                f"WARNING:{LOGGER}:picr: saving the pins works again "
                f"path={in_the_log(path)}",
            ],
        )

    def test_a_missing_thread_after_a_save_gets_a_line(self) -> None:
        path = self.new_pin_file()
        save_pins = picr.save_pins
        running = threading.Event()
        go_on = threading.Event()

        def blocked(*arguments):
            running.set()
            go_on.wait(5)
            return save_pins(*arguments)

        guard = self.open(path)
        with self.assertLogs(LOGGER, "ERROR"):
            with patch.object(picr, "save_pins", blocked):
                learn(guard, "a")
                self.assertTrue(running.wait(5))
                learn(guard, "b")
                with patch.object(
                    threading.Timer,
                    "start",
                    side_effect=RuntimeError("can't start new thread"),
                ):
                    go_on.set()
                    wait_until(
                        lambda: guard.pin_file_status().failed_saves == 1,
                        "the plan of the next save",
                    )
        self.assertTrue(self.unsaved(guard))

    def test_a_broken_log_handler_stops_no_save(self) -> None:
        class Broken(logging.Handler):
            def emit(self, record):
                raise RuntimeError("the log is gone")

        handler = Broken()
        logger = logging.getLogger(LOGGER)
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)

        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=3600.0, retry=3600.0))
        learn(guard, "a")
        full = OSError(28, "No space left on device")
        with patch.object(picr, "save_pins", side_effect=full):
            with self.assertRaises(OSError) as raised:
                guard.flush()
        self.assertIs(raised.exception, full)
        guard.flush()
        self.assertFalse(self.unsaved(guard))

    def test_a_failed_automatic_save_raises_nowhere(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.2, retry=3600.0))
        raised = []
        full = OSError(28, "No space left on device")
        with patch.object(threading, "excepthook", raised.append):
            with patch.object(picr, "save_pins", side_effect=full):
                with self.assertLogs(LOGGER, "ERROR"):
                    learn(guard, "a")
                    guard._file._timer.join(5)
        self.assertEqual(raised, [])

    def test_a_timer_that_waited_for_a_save_writes_nothing(self) -> None:
        path = self.new_pin_file()
        guard = self.open(path, delays=_Delays(save=0.3, slow=0.0))
        save_pins = picr.save_pins
        calls = []

        def busy(*arguments):
            calls.append(len(arguments[1]))
            if len(calls) == 1:
                # A change during the save, whose own save is far away.
                guard._file.delays = _Delays(save=3600.0)
                learn(guard, "b")
            return save_pins(*arguments)

        with patch.object(picr, "save_pins", busy):
            learn(guard, "a")
            due = guard._file._timer
            manual = threading.Thread(target=guard.flush)
            with guard._lock:
                # flush() holds the right to write and waits for the guard,
                # so the timer that fires now waits behind it.
                manual.start()
                wait_until(guard._file._saving.locked, "the manual save")
                time.sleep(0.6)
            manual.join(5)
            due.join(5)
        self.assertEqual(calls, [1])
        self.assertTrue(self.unsaved(guard))

    def test_a_sooner_save_ends_the_timer_it_replaces(self) -> None:
        # Else each save could leave a thread that sleeps for an hour.
        guard = self.open(self.new_pin_file(), delays=_Delays(save=60.0))
        learn(guard, "a")
        guard.flush()
        self.now += 5
        learn(guard, "a")
        later = guard._file._timer
        self.addCleanup(later.cancel)
        self.assertEqual(later.interval, 3600.0)
        learn(guard, "b")
        self.assertIsNot(guard._file._timer, later)
        later.join(5)
        self.assertFalse(later.is_alive())

    def test_a_process_that_ends_without_close_saves_first(self) -> None:
        program = """if True:
            import sys
            from picr_libp2p import Guard
            from peer_ids import pid
            from proofs import HYBRID_PROOF
            guard = Guard.open(sys.argv[1], clock=lambda: int(sys.argv[2]))
            guard.after_handshake(
                pid("a"), sys.argv[3], authenticated=True, binding=HYBRID_PROOF
            )
            """
        path = self.new_pin_file()
        for now in (T0, T0 + 5):
            # The second run has only a newer time to save, which waits for
            # an hour and must not keep the process.
            process = child(program, path, str(now), HYBRID)
            self.addCleanup(process.kill)
            process.communicate(timeout=30)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(pins_in(path)[pid("a")].last_refreshed, T0)

    def test_a_retry_does_not_keep_the_process_running(self) -> None:
        program = """if True:
            import sys
            import picr
            from picr_libp2p import Guard
            from peer_ids import pid
            from proofs import HYBRID_PROOF
            guard = Guard.open(sys.argv[1])
            def full(*arguments):
                raise OSError(28, "No space left on device")
            picr.save_pins = full
            guard.after_handshake(
                pid("a"), sys.argv[2], authenticated=True, binding=HYBRID_PROOF
            )
            """
        process = child(
            program, self.new_pin_file(), HYBRID, stderr=subprocess.PIPE
        )
        self.addCleanup(process.kill)
        _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0)
        # Without any setup of logging the line is on stderr.
        self.assertIn("picr: saving the pins failed", errors)

    def test_only_the_save_of_a_stronger_pin_holds_the_process(self) -> None:
        # The rule of the two tests above, seen in this process.
        path = self.new_pin_file()
        first = self.open(path)
        learn(first, "a")
        first.close()
        delays = _Delays(save=60.0, refresh=3600.0, retry=600.0, slow=0.0)
        guard = self.open(path, delays=delays)
        self.now += 5
        # The first change after the start is only a newer time.
        learn(guard, "a")
        timer = guard._file._timer
        self.assertEqual((timer.interval, timer.daemon), (3600.0, True))
        learn(guard, "b")
        timer = guard._file._timer
        self.assertEqual((timer.interval, timer.daemon), (60.0, False))
        with self.assertLogs(LOGGER, "ERROR"):
            with patch.object(picr, "save_pins", side_effect=OSError(5, "x")):
                with self.assertRaises(OSError):
                    guard.flush()
        timer = guard._file._timer
        self.assertEqual((timer.interval, timer.daemon), (600.0, True))
        with self.assertLogs(LOGGER, "WARNING"):
            guard.flush()


class PinFileRecordTest(PinFileCase):
    """What is in the file and in the status."""

    def test_the_status_describes_pins_and_file(self) -> None:
        plain = Guard(clock=lambda: T0)
        learn(plain, "a")
        self.assertEqual(
            plain.pin_file_status(),
            PinFileStatus("", 1, 100_000, 0, 0, False, None, 0, None),
        )
        plain.flush()
        plain.close()

        path = self.new_pin_file()
        guard = self.open(path, policy=picr.PinPolicy(capacity=5))
        self.assertEqual(
            guard.pin_file_status(),
            PinFileStatus(path, 0, 5, 0, 0, False, None, 0, None),
        )
        guard.restore_pin(pid("old"), picr.Pin(3, False, T0 - 180 * DAY))
        guard.restore_pin(pid("new"), picr.Pin(3, False, T0 + 1))
        status = guard.pin_file_status()
        self.assertEqual((status.pins, status.expired, status.future), (2, 1, 1))
        self.assertTrue(status.unsaved)
        before = time.time()
        guard.flush()
        status = guard.pin_file_status()
        self.assertFalse(status.unsaved)
        self.assertTrue(before <= status.last_saved <= time.time())

    def test_the_status_is_a_frozen_value(self) -> None:
        guard = self.open(self.new_pin_file())
        status = guard.pin_file_status()
        self.assertEqual(hash(status), hash(guard.pin_file_status()))
        with self.assertRaises(FrozenInstanceError):
            status.pins = 1

    def test_a_normal_start_writes_no_line(self) -> None:
        path = self.new_pin_file()
        first = self.open(path)
        learn(first, "a")
        first.close()
        # The pin was refreshed in this very second.
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.open(path)

    def test_a_key_that_is_not_base58_is_an_error(self) -> None:
        vectors = json.loads(
            (ROOT.parents[1] / "tests" / "vectors" / "peer_ids.json")
            .read_text(encoding="utf-8")
        )
        pin = picr.Pin(3, False, T0)
        cids = [cid for peer in vectors["peers"] for cid in peer["cids"]]
        for key in cids + [case["text"] for case in vectors["invalid"]]:
            with self.subTest(key):
                path = self.new_pin_file()
                picr.save_pins(path, {key: pin})
                saved = Path(path).read_bytes()
                with self.assertRaisesRegex(
                    picr.PinSnapshotCorruptError, "is not a peer ID in base58"
                ):
                    Guard.open(path)
                self.assertEqual(Path(path).read_bytes(), saved)

    @unittest.skipUnless(os.name == "posix", "file modes are for Unix")
    def test_the_file_is_private(self) -> None:
        previous = os.umask(0)
        self.addCleanup(os.umask, previous)
        path = self.new_pin_file()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        guard = self.open(path)
        learn(guard, "a")
        guard.flush()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_a_link_is_followed_once(self) -> None:
        path = self.new_pin_file()
        link = os.path.join(self.directory(), "link")
        os.symlink(path, link)
        guard = self.open(Path(link))
        self.assertEqual(guard.pin_file_status().path, path)
        learn(guard, "a")
        guard.flush()
        self.assertTrue(os.path.islink(link))
        self.assertEqual(list(pins_in(path)), [pid("a")])

    @unittest.skipIf(os.name == "nt", "Windows removes '..' from the text")
    def test_a_path_through_a_file_is_refused(self) -> None:
        path = self.new_pin_file()
        create_pin_file(os.path.join(os.path.dirname(path), "other"))
        for bad in (f"{path}/", f"{path}/.", f"{path}/../other"):
            with self.subTest(path=bad):
                with self.assertRaisesRegex(NotADirectoryError, "pins/"):
                    Guard.open(bad)

    def test_create_and_open_mean_the_same_file(self) -> None:
        # "link/.." is the parent of the link's target, except on Windows. The
        # link can also be in the name of the working directory.
        root = self.directory()
        os.makedirs(os.path.join(root, "releases", "5"))
        os.mkdir(os.path.join(root, "app"))
        os.symlink(
            os.path.join(root, "releases", "5"),
            os.path.join(root, "app", "current"),
            target_is_directory=True,
        )
        self.addCleanup(os.chdir, os.getcwd())
        for directory, path in (
            ("app/current", "../pins-1"),
            ("app", "current/../pins-2"),
            ("", f"{root}/app/current/../pins-3"),
        ):
            with self.subTest(path=path):
                os.chdir(os.path.join(root, directory))
                create_pin_file(path)
                guard = self.open(path)
                learn(guard, "a")
                guard.close()
                self.assertEqual(list(pins_in(path)), [pid("a")])
                real = guard.pin_file_status().path
                self.assertEqual(real, os.path.realpath(real))

    def test_a_create_that_fails_leaves_nothing(self) -> None:
        directory = self.directory()
        path = os.path.join(directory, "pins")
        with patch.object(os, "replace", side_effect=OSError(5, "x")):
            with self.assertRaises(OSError):
                create_pin_file(path)
        self.assertEqual(os.listdir(directory), [])


if __name__ == "__main__":
    unittest.main()
