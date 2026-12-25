"""Atomic file-backed pin snapshot tests."""

import errno
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import picr
from common import saves_fail

VECTOR_FILE = Path(__file__).resolve().parents[3] / "tests" / "vectors" / "pin_snapshot.json"
VECTORS = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))
REFERENCE_SNAPSHOT = bytes.fromhex(
    next(
        entry["hex"]
        for entry in VECTORS["positive"]
        if entry["name"] == "old-72-byte-reference"
    )
)


def with_checksum(body: bytes) -> bytes:
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def body_without_checksum(snapshot: bytes) -> bytes:
    return snapshot[:-4]


def rewrite_checksum(snapshot: bytes) -> bytes:
    return with_checksum(body_without_checksum(snapshot))


def snapshot_policy(capacity: int) -> picr.PinPolicy:
    return picr.PinPolicy(capacity=capacity)


def seed_store(refreshed_a: int, refreshed_b: int) -> picr.PinStore[str]:
    store = picr.PinStore(snapshot_policy(10))
    if not store.restore(
        "peer-a",
        picr.Pin(
            level=3,
            binding=True,
            last_refreshed=refreshed_a,
            last_suite=picr.group.X25519_MLKEM768,
        ),
    ):
        raise AssertionError("seed restore failed for peer-a")
    if not store.restore(
        "peer-b",
        picr.Pin(
            level=1,
            binding=False,
            last_refreshed=refreshed_b,
            last_suite=None,
        ),
    ):
        raise AssertionError("seed restore failed for peer-b")
    return store


def require_no_temp_files(testcase: unittest.TestCase, directory: str) -> None:
    for entry in os.listdir(directory):
        testcase.assertNotIn(".tmp-", entry, f"leftover temporary file {entry}")


def write_snapshot(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, 0o600)


def record_bytes(
    key: bytes,
    level: int,
    binding: int,
    refreshed: int,
    suite_tag: int | None = None,
    suite: int | None = None,
) -> bytes:
    if suite_tag is None:
        suite_tag = 0 if suite is None else 1
    out = struct.pack("<Q", len(key))
    out += key
    out += struct.pack("<BBQ", level, binding, refreshed)
    out += struct.pack("<B", suite_tag)
    if suite_tag == 1:
        out += struct.pack("<H", suite or 0)
    return out


def snapshot_bytes(records: list[bytes], count: int | None = None) -> bytes:
    return with_checksum(
        b"PICRPINS"
        + struct.pack("<I", picr.PIN_SNAPSHOT_VERSION)
        + struct.pack("<Q", len(records) if count is None else count)
        + b"".join(records)
    )


def valid_record_a() -> bytes:
    return record_bytes(
        b"peer-a",
        3,
        1,
        100,
        suite=picr.group.X25519_MLKEM768,
    )


def valid_record_b() -> bytes:
    return record_bytes(b"peer-b", 1, 0, 90)


def exported(store: picr.PinStore[str]) -> list[tuple[str, picr.Pin]]:
    return sorted(store.iter(), key=lambda item: item[0].encode("utf-8"))


class _AsOnWindows:
    """The os module as tempfile sees it on Windows."""

    name = "nt"

    def __getattr__(self, attribute: str) -> object:
        return getattr(os, attribute)


class PinSnapshotTests(unittest.TestCase):
    def test_reload_enforces_future_pin_under_current_policy(self) -> None:
        path = Path(self.tempdir()) / "pins"
        original = seed_store(100, 90)
        original.set_static_pin("peer-a", 5)
        self.assertEqual(original.required_pq_level("peer-a", 100), 5)
        picr.save_pin_store(path, original)

        policy = picr.PinPolicy(max_age=10, capacity=10)
        report = picr.load_pin_store_with_report(path, policy, 50)
        self.assertEqual(report.future_records, 2)
        store = report.store
        before = store.pin("peer-a", 50)
        self.assertEqual(before.last_refreshed, 100)
        # The policy's max_age of 10 counts from the stored time, not from 50.
        for now in (50, 109):
            with self.subTest(now=now):
                self.assertEqual(store.required_pq_level("peer-a", now), 3)
                self.assertTrue(store.binding_expected("peer-a", now))
                session = picr.Session.unbound(now, picr.group.X25519)
                out = store.observe("peer-a", session, picr.SuiteRegistry.standard())
                self.assertEqual(out.verdict, picr.Verdict.Refuse)
                self.assertEqual(store.pin("peer-a", now), before)
        self.assertEqual(store.required_pq_level("peer-a", 110), 0)
        self.assertFalse(store.binding_expected("peer-a", 110))

    def test_report_rejects_a_clock_that_is_not_u64(self) -> None:
        path = Path(self.tempdir()) / "pins"
        policy = picr.PinPolicy(capacity=10)
        picr.save_pin_store(path, picr.PinStore(policy))
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad), self.assertRaises(TypeError):
                picr.load_pin_store_with_report(path, policy, bad)
        for bad in (-1, 1 << 64):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                picr.load_pin_store_with_report(path, policy, bad)

    def test_pins_survive_a_start_in_1970(self) -> None:
        """A board without a battery clock can start in 1970 and get the
        right time later. Its pins must work before and after, and a save in
        between must not damage them."""
        right = 1_798_100_000
        path = Path(self.tempdir()) / "pins"
        policy = picr.PinPolicy(capacity=10)
        registry = picr.SuiteRegistry.standard()

        def verdict(store: picr.PinStore[str], suite: int, now: int) -> picr.Verdict:
            session = picr.Session.unbound(now, suite)
            return store.observe("peer-a", session, registry).verdict

        store: picr.PinStore[str] = picr.PinStore(policy)
        self.assertEqual(
            verdict(store, picr.group.X25519_MLKEM768, right), picr.Verdict.Accept
        )
        picr.save_pin_store(path, store)

        store = picr.load_pin_store(path, policy)
        self.assertEqual(verdict(store, picr.group.X25519, 60), picr.Verdict.Refuse)
        self.assertEqual(
            verdict(store, picr.group.X25519_MLKEM768, 61), picr.Verdict.Accept
        )
        picr.save_pin_store(path, store)
        self.assertEqual(
            verdict(store, picr.group.X25519, right + 300), picr.Verdict.Refuse
        )

        store = picr.load_pin_store(path, policy)
        self.assertEqual(
            verdict(store, picr.group.X25519, right + 400), picr.Verdict.Refuse
        )

    def test_peer_keys_use_str_contents(self) -> None:
        class Peer(str):
            def encode(self, encoding="utf-8", errors="strict"):
                return self.lower().encode(encoding, errors)

        path = Path(self.tempdir()) / "pins"
        store = picr.PinStore(snapshot_policy(2))
        self.assertTrue(store.restore(Peer("Peer"), picr.Pin(3, False, 7)))
        self.assertTrue(store.restore("peer", picr.Pin(1, False, 7)))
        picr.save_pin_store(path, store)
        loaded = picr.load_pin_store(path, snapshot_policy(2))
        self.assertEqual(loaded.pin("Peer", 7).level, 3)
        self.assertEqual(loaded.pin("peer", 7).level, 1)

    def test_duplicate_wire_keys_do_not_replace_prior_file(self) -> None:
        class IdentityKey(str):
            __hash__ = str.__hash__

            def __eq__(self, other):
                return self is other

        path = Path(self.tempdir()) / "pins"
        path.write_bytes(REFERENCE_SNAPSHOT)
        store = picr.PinStore(snapshot_policy(2))
        for level in (3, 1):
            self.assertTrue(store.restore(IdentityKey("peer"), picr.Pin(level, False, 7)))
        self.assertEqual(len(store), 2)
        with self.assertRaises(picr.PinSnapshotEncodeError):
            picr.save_pin_store(path, store)
        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

    def tempdir(self) -> str:
        directory = tempfile.mkdtemp(prefix="picr-py-persist-")

        def cleanup() -> None:
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass
            shutil.rmtree(directory, ignore_errors=True)

        self.addCleanup(cleanup)
        return directory

    def corrupt_error(self, path: Path, capacity: int = 10) -> Exception:
        with self.assertRaises(picr.PinSnapshotCorruptError) as caught:
            picr.load_pin_store(path, snapshot_policy(capacity))
        return caught.exception

    def test_load_uses_one_policy_even_if_caller_changes_it_during_read(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        policy = snapshot_policy(1)

        def read(_target):
            policy.capacity = 2
            return REFERENCE_SNAPSHOT

        with patch("picr.persist._read_capped_regular_file", read):
            with self.assertRaises(picr.PinSnapshotCorruptError) as caught:
                picr.load_pin_store(path, policy)
        self.assertEqual(caught.exception.reason, "count_over_capacity")

    def test_round_trip_matches_shared_binary_schema(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        store = seed_store(100, 90)

        picr.save_pin_store(path, store)
        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

        loaded = picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(exported(loaded), exported(store))
        require_no_temp_files(self, directory)

    @unittest.skipUnless(os.name == "posix", "file modes are for Unix")
    def test_snapshot_file_is_restrictive_mode_0600_and_overwrite_replaces_mode(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        os.chmod(path, 0o644)
        picr.save_pin_store(path, seed_store(150, 140))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "Windows needs a privilege for links")
    def test_save_replaces_symlink_target_itself(self) -> None:
        directory = self.tempdir()
        elsewhere = Path(directory) / "elsewhere.bin"
        path = Path(directory) / "pins.bin"
        elsewhere.write_bytes(b"keep")
        os.symlink(elsewhere, path)

        picr.save_pin_store(path, seed_store(100, 90))
        self.assertFalse(path.is_symlink())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(elsewhere.read_bytes(), b"keep")

    def test_non_regular_snapshot_is_rejected_before_reading(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        path.mkdir()
        with self.assertRaises(picr.PinSnapshotNotRegularFileError) as caught:
            picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(caught.exception.reason, "not_regular_file")
        self.assertEqual(caught.exception.path, str(path))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_snapshot_path_is_rejected_without_blocking(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        os.mkfifo(path)
        errors = []

        def load() -> None:
            try:
                picr.load_pin_store(path, snapshot_policy(10))
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        thread = threading.Thread(target=load, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "loading a FIFO blocked")
        self.assertEqual(
            [type(error) for error in errors],
            [picr.PinSnapshotNotRegularFileError],
        )

    def test_oversize_snapshot_is_rejected_from_open_handle_metadata(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        with path.open("wb") as file:
            file.truncate(picr.MAX_PIN_SNAPSHOT_BYTES + 1)
        with self.assertRaises(picr.PinSnapshotTooLargeError) as caught:
            picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(caught.exception.reason, "too_large")
        self.assertEqual(caught.exception.path, str(path))

    def test_snapshot_size_limit_includes_checksum_and_allows_exact_fit(self) -> None:
        # PICRPINS v1 has a 20-byte header, 4-byte CRC and 19 bytes per
        # record before the key and optional suite. Fill the last key to fit.
        width = picr.MAX_PIN_SNAPSHOT_KEY_BYTES
        full, remainder = divmod(picr.MAX_PIN_SNAPSHOT_BYTES - 24, width + 19)
        tail = "z" * (remainder - 19)
        path = Path(self.tempdir()) / "pins.bin"
        policy = snapshot_policy(full + 1)
        store = picr.PinStore(policy)
        pin = picr.Pin(level=3, binding=False, last_refreshed=100)
        for i in range(full):
            self.assertTrue(store.restore(str(i).zfill(width), pin))
        self.assertTrue(store.restore(tail, pin))
        picr.save_pin_store(path, store)
        self.assertEqual(path.stat().st_size, picr.MAX_PIN_SNAPSHOT_BYTES)

        # Adding the suite fits the body, but puts the CRC two bytes over.
        larger = replace(pin, last_suite=picr.group.X25519_MLKEM768)
        self.assertTrue(store.restore(tail, larger))
        with self.assertRaises(picr.PinSnapshotEncodeError) as caught:
            picr.save_pin_store(path, store)
        self.assertEqual(caught.exception.reason, "too_large")
        del store
        loaded = picr.load_pin_store(path, policy)
        self.assertEqual(len(loaded), full + 1)
        self.assertEqual(loaded.pin(tail, 100), pin)

    def test_overlong_peer_key_is_rejected_on_encode_without_creating_file(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        store = picr.PinStore(snapshot_policy(10))
        self.assertTrue(
            store.restore(
                "x" * (picr.MAX_PIN_SNAPSHOT_KEY_BYTES + 1),
                picr.Pin(level=1, binding=False, last_refreshed=100),
            )
        )
        with self.assertRaises(picr.PinSnapshotEncodeError) as caught:
            picr.save_pin_store(path, store)
        self.assertEqual(caught.exception.reason, "key_too_long")
        self.assertEqual(caught.exception.path, str(path))
        self.assertFalse(path.exists())

    def test_missing_snapshot_is_file_not_found(self) -> None:
        path = Path(self.tempdir()) / "missing.bin"
        with self.assertRaises(FileNotFoundError):
            picr.load_pin_store(path, snapshot_policy(10))

    def test_corrupt_truncated_malformed_and_adversarial_rejected(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        valid = bytes(REFERENCE_SNAPSHOT)

        write_snapshot(path, b"not a pin snapshot")
        self.corrupt_error(path)

        for length in range(len(valid)):
            write_snapshot(path, valid[:length])
            with self.subTest(truncated_length=length):
                self.corrupt_error(path)

        bad_magic = bytearray(valid)
        bad_magic[0] ^= 1
        write_snapshot(path, rewrite_checksum(bytes(bad_magic)))
        self.assertIn("bad_magic", self.corrupt_error(path).reason)

        write_snapshot(path, with_checksum(body_without_checksum(valid) + b"\0"))
        self.assertIn("trailing", self.corrupt_error(path).reason)

        write_snapshot(path, valid)
        self.assertIn("capacity", self.corrupt_error(path, capacity=1).reason)

        cases = [
            (
                "invalid utf8 key",
                snapshot_bytes([record_bytes(b"\xff", 1, 0, 90)]),
                "invalid_utf8",
            ),
            (
                "nonboolean binding",
                snapshot_bytes([record_bytes(b"peer-a", 1, 2, 90)]),
                "binding_not_boolean",
            ),
            (
                "invalid suite tag",
                snapshot_bytes(
                    [record_bytes(b"peer-a", 1, 0, 90, suite_tag=9)]
                ),
                "invalid_suite_tag",
            ),
            (
                "level above maximum",
                snapshot_bytes([record_bytes(b"peer-a", 6, 0, 90)]),
                "level_above_maximum",
            ),
            (
                "pin without evidence",
                snapshot_bytes([record_bytes(b"peer-a", 0, 0, 90)]),
                "no_evidence",
            ),
            (
                "duplicate peer key",
                snapshot_bytes([valid_record_a(), valid_record_a()]),
                "unsorted",
            ),
            (
                "count above input size",
                snapshot_bytes([valid_record_a(), valid_record_b()], 1_000_000),
                "count",
            ),
        ]
        for name, data, reason in cases:
            with self.subTest(name=name):
                write_snapshot(path, data)
                self.assertIn(reason, self.corrupt_error(path).reason)

        long_key = bytearray(valid)
        long_key[20:28] = struct.pack("<Q", 999)
        write_snapshot(path, rewrite_checksum(bytes(long_key)))
        self.assertIn("truncated", self.corrupt_error(path).reason)

    def test_wrong_snapshot_version_is_distinct(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        invalid = bytearray(REFERENCE_SNAPSHOT)
        invalid[8:12] = struct.pack("<I", 99)
        write_snapshot(path, rewrite_checksum(bytes(invalid)))

        with self.assertRaises(picr.PinSnapshotUnsupportedVersionError) as caught:
            picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(caught.exception.version, 99)
        self.assertEqual(caught.exception.path, str(path))

    def test_invalid_unicode_peer_key_rejected_without_touching_old_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        before = path.read_bytes()

        invalid = seed_store(100, 90)
        self.assertTrue(
            invalid.restore(
                "\ud800",
                picr.Pin(level=1, binding=False, last_refreshed=95),
            )
        )
        with self.assertRaises(picr.PinSnapshotEncodeError) as caught:
            picr.save_pin_store(path, invalid)
        self.assertEqual(caught.exception.reason, "peer key is not valid UTF-8")
        self.assertEqual(path.read_bytes(), before)
        require_no_temp_files(self, directory)

    def test_failed_save_preserves_existing_snapshot_and_cleans_temp(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write in a read-only directory")
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        before = path.read_bytes()

        with saves_fail(path):
            with self.assertRaises(PermissionError):
                picr.save_pin_store(path, seed_store(150, 140))
        self.assertEqual(path.read_bytes(), before)
        require_no_temp_files(self, directory)
        picr.save_pin_store(path, seed_store(150, 140))
        self.assertNotEqual(path.read_bytes(), before)

    def test_failed_file_sync_preserves_previous_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))

        with patch.object(os, "fsync", side_effect=OSError("sync failed")):
            with self.assertRaisesRegex(OSError, "sync failed"):
                picr.save_pin_store(path, seed_store(150, 140))

        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)
        require_no_temp_files(self, directory)

    @unittest.skipUnless(os.name == "posix", "requires directory descriptors")
    def test_directory_close_is_best_effort_after_commit(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        close = os.close

        def close_directory(fd):
            is_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
            close(fd)
            if is_directory:
                raise OSError(errno.EIO, "directory close")

        with patch("picr.persist.os.close", close_directory):
            picr.save_pin_store(path, seed_store(100, 90))
        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

    def test_process_exit_on_either_side_of_replace(self) -> None:
        # Exit without unwinding finally blocks, like a process crash.
        program = """
import os, sys
import picr

replace = os.replace
def stop(source, target):
    if sys.argv[2] == "after":
        replace(source, target)
    os._exit(42)

os.replace = stop
picr.save_pin_store(sys.argv[1], picr.PinStore(picr.PinPolicy()))
"""
        for when in ("before", "after"):
            with self.subTest(when=when):
                directory = Path(self.tempdir())
                path = directory / "pins.bin"
                write_snapshot(path, REFERENCE_SNAPSHOT)
                child = subprocess.run(
                    [sys.executable, "-c", program, str(path), when],
                    cwd=Path(__file__).resolve().parents[1], timeout=60,
                )
                self.assertEqual(child.returncode, 42)
                loaded = picr.load_pin_store(path, snapshot_policy(10))
                self.assertEqual(len(loaded), 2 if when == "before" else 0)
                temps = list(directory.glob(".pins.bin.tmp-*"))
                self.assertEqual(len(temps), 1 if when == "before" else 0)
                if temps:
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(temps[0].stat().st_mode), 0o600)
                    self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

    def test_file_sync_errors_preserve_old_snapshot_and_errno(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        write_snapshot(path, REFERENCE_SNAPSHOT)
        for code in (errno.ENOSPC, errno.EIO):
            with self.subTest(code=code):
                failure = OSError(code, os.strerror(code))
                with patch("picr.persist.os.fsync", side_effect=failure):
                    with self.assertRaises(OSError) as caught:
                        picr.save_pin_store(path, seed_store(150, 140))
                self.assertEqual(caught.exception.errno, code)
                self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)
                require_no_temp_files(self, directory)

    def test_failed_rename_cleans_temp_file_and_leaves_target(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        path.mkdir()
        (path / "occupied").write_bytes(b"keep")

        with self.assertRaises(OSError):
            picr.save_pin_store(path, seed_store(100, 90))
        self.assertTrue(path.is_dir())
        self.assertEqual((path / "occupied").read_bytes(), b"keep")
        require_no_temp_files(self, directory)

    def test_a_folder_that_takes_no_new_file_ends_the_save_at_once(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        write_snapshot(path, REFERENCE_SNAPSHOT)
        tried = []
        real_open = os.open

        def refuse_new_files(name, flags, *args, **kwargs):
            if flags & os.O_CREAT:
                tried.append(name)
                raise PermissionError(errno.EACCES, "no new files here")
            return real_open(name, flags, *args, **kwargs)

        # tempfile takes such an error for a taken name on Windows, and before
        # Python 3.13.13 and 3.14.4 it then tries about two billion names.
        with patch.object(tempfile, "_os", _AsOnWindows()):
            with patch.object(os, "open", refuse_new_files):
                with self.assertRaises(PermissionError):
                    picr.save_pin_store(path, seed_store(150, 140))
        self.assertEqual(len(tried), 1)
        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

    def test_a_taken_temporary_name_is_passed_over(self) -> None:
        directory = Path(self.tempdir())
        path = directory / "pins.bin"
        taken = directory / ".pins.bin.tmp-00000000"
        taken.write_bytes(b"not ours")

        with patch("secrets.token_hex", side_effect=["00000000", "11111111"]):
            picr.save_pin_store(path, seed_store(100, 90))

        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)
        self.assertEqual(taken.read_bytes(), b"not ours")

    def test_successful_overwrite_replaces_old_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        newer = seed_store(150, 140)
        picr.save_pin_store(path, newer)

        loaded = picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(exported(loaded), exported(newer))
        require_no_temp_files(self, directory)

    def test_utf8_byte_lexicographic_order(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        store = picr.PinStore(snapshot_policy(10))
        for peer in ("😀", "\uffff"):
            self.assertTrue(
                store.restore(
                    peer,
                    picr.Pin(level=1, binding=False, last_refreshed=90),
                )
            )
        picr.save_pin_store(path, store)
        data = path.read_bytes()
        self.assertLess(data.index("\uffff".encode()), data.index("😀".encode()))
        loaded = picr.load_pin_store(path, snapshot_policy(10))
        self.assertEqual(exported(loaded), exported(store))

    def test_serialized_observe_and_save_share_one_capacity_slot(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        policy = picr.PinPolicy(capacity=2, max_age=10)
        store = picr.PinStore(policy)
        seed = seed_store(9, 0)
        for peer, pin in seed.iter():
            self.assertTrue(store.restore(peer, pin))
        ready = threading.Barrier(2, timeout=10)
        lock = threading.Lock()
        registry = picr.SuiteRegistry.standard()

        def observe(peer):
            ready.wait()
            # The host holds one lock across both the purge and the save.
            with lock:
                session = picr.Session.unbound(10, picr.group.MLKEM1024)
                out = store.observe(peer, session, registry)
                self.assertEqual(out.verdict, picr.Verdict.Accept)
                picr.save_pin_store(path, store)
                return out.events

        with ThreadPoolExecutor(max_workers=2) as pool:
            won, lost = sorted(pool.map(observe, ["left", "right"]), key=len, reverse=True)
        self.assertEqual(won[0].peer, "peer-b")
        self.assertEqual([ev.kind for ev in won], [picr.Expired(1, False), picr.Raised(0, 5)])
        self.assertEqual([ev.kind for ev in lost], [picr.StoreFull()])
        saved = picr.load_pin_store(path, policy)
        self.assertEqual(exported(saved), exported(store))
        self.assertEqual(len(saved), 2)
        self.assertEqual(saved.pin("peer-a", 10), seed.pin("peer-a", 10))
        self.assertEqual(saved.pin(won[1].peer, 10).level, 5)

    def test_concurrent_save_and_load_never_observes_torn_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        first = seed_store(100, 90)
        second = seed_store(150, 140)
        picr.save_pin_store(path, first)
        first_export = exported(first)
        second_export = exported(second)
        errors: list[BaseException] = []

        def patiently(call, *arguments):
            # Windows does not let anybody replace a file that is open, or open
            # a file that is being replaced.
            end = time.monotonic() + 30
            while True:
                try:
                    return call(*arguments)
                except PermissionError:
                    if os.name == "posix" or time.monotonic() > end:
                        raise
                    time.sleep(0.001)

        def writer(store: picr.PinStore[str]) -> None:
            try:
                for _ in range(100):
                    patiently(picr.save_pin_store, path, store)
            except BaseException as exc:
                errors.append(exc)

        writers = [
            threading.Thread(target=writer, args=(store,))
            for store in (first, second, first, second)
        ]
        for thread in writers:
            thread.start()

        iterations = 0
        try:
            while any(thread.is_alive() for thread in writers) or iterations == 0:
                loaded = patiently(picr.load_pin_store, path, snapshot_policy(10))
                self.assertIn(exported(loaded), (first_export, second_export))
                iterations += 1
                if os.name == "nt":
                    time.sleep(0.002)  # Let the writers have the file.
        finally:
            for thread in writers:
                thread.join()
        if errors:
            raise AssertionError(f"writer failed: {errors[0]!r}")
        require_no_temp_files(self, directory)

    def test_bare_file_name_stages_in_working_directory(self) -> None:
        directory = Path(self.tempdir())
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(directory)
        with patch.object(tempfile, "tempdir", str(directory / "missing")):
            picr.save_pin_store("pins.bin", seed_store(100, 90))
        self.assertTrue((directory / "pins.bin").is_file())
        require_no_temp_files(self, directory)


def records(refreshed: int = 100) -> dict[str, picr.Pin]:
    return dict(seed_store(refreshed, 90).iter())


class PinRecordTests(unittest.TestCase):
    """load_pins() and save_pins(), for hosts that have records but no
    store."""

    def path(self) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name) / "pins"

    def test_records_round_trip_in_the_shared_format(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        data = path.read_bytes()
        self.assertEqual(stamp.size, len(data))
        self.assertEqual(struct.pack("<I", stamp.checksum), data[-4:])

        loaded, again = picr.load_pins(path, 2)
        self.assertEqual(loaded, records())
        self.assertEqual(again, stamp)
        self.assertEqual(
            exported(picr.load_pin_store(path, snapshot_policy(2))),
            sorted(records().items()),
        )

    def test_a_failed_create_leaves_nothing_behind(self) -> None:
        directory = self.path().parent
        with self.assertRaises(FileNotFoundError):
            picr.create_pin_file(directory / "missing" / "pins")
        # A name can have 255 bytes. That is enough for the file, but not for
        # the temporary file next to it, so the create fails half way.
        with self.assertRaises(OSError):
            picr.create_pin_file(directory / ("p" * 250))
        self.assertEqual(os.listdir(directory), [])

        # Some file systems report an error only when a file is closed.
        close = os.close

        def failing_close(fd: int) -> None:
            close(fd)
            raise OSError(errno.EIO, os.strerror(errno.EIO))

        with patch("os.close", failing_close), self.assertRaises(OSError):
            picr.create_pin_file(directory / "pins")
        self.assertEqual(os.listdir(directory), [])

    def test_load_refuses_more_records_than_the_capacity(self) -> None:
        path = self.path()
        picr.save_pins(path, records())
        with self.assertRaises(picr.PinSnapshotCorruptError) as raised:
            picr.load_pins(path, 1)
        self.assertEqual(raised.exception.reason, "count_over_capacity")
        with self.assertRaises(picr.ZeroCapacityError):
            picr.load_pins(path, 0)

    def test_a_missing_file_is_not_an_empty_set_of_records(self) -> None:
        with self.assertRaises(FileNotFoundError):
            picr.load_pins(self.path(), 10)

    def test_save_keeps_a_file_that_has_grown(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        # The checksum is still where it was.
        with path.open("ab") as file:
            file.write(b"\0")
        grown = path.read_bytes()
        with self.assertRaises(picr.PinSnapshotChangedError):
            picr.save_pins(path, records(200), stamp)
        self.assertEqual(path.read_bytes(), grown)

    def test_save_keeps_the_content_of_another_writer(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        picr.save_pins(path, records(200))
        other = path.read_bytes()
        # The other content has the same length, so only the checksum
        # tells them apart.
        self.assertEqual(len(other), stamp.size)
        # It is noticed before anything is written.
        with patch.object(tempfile, "mkstemp", side_effect=AssertionError):
            with self.assertRaises(picr.PinSnapshotChangedError) as raised:
                picr.save_pins(path, records(300), stamp)
        self.assertEqual(raised.exception.reason, "changed")
        self.assertEqual(raised.exception.path, str(path))
        self.assertEqual(
            str(raised.exception),
            f"pin snapshot {path} was changed by another program, so it was "
            "not overwritten",
        )
        self.assertEqual(path.read_bytes(), other)

        path.write_bytes(other + b"x")
        with self.assertRaises(picr.PinSnapshotChangedError):
            picr.save_pins(path, records(300), stamp)
        require_no_temp_files(self, str(path.parent))

        # Without a stamp the caller takes over whatever is there.
        picr.save_pins(path, records(300))
        self.assertEqual(picr.load_pins(path, 10)[0], records(300))

    def test_save_accepts_the_same_content_and_a_missing_file(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        copy = path.read_bytes()
        path.unlink()
        path.write_bytes(copy)
        stamp = picr.save_pins(path, records(200), stamp)
        path.unlink()
        picr.save_pins(path, records(300), stamp)
        self.assertEqual(picr.load_pins(path, 10)[0], records(300))

    def test_save_compares_again_right_before_the_rename(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        picr.save_pins(self.path(), records(200))
        other = path.read_bytes()[:-4] + b"\x00\x00\x00\x00"
        real_fsync = os.fsync

        def change_the_file_during_the_write(descriptor: int) -> None:
            path.write_bytes(other)
            real_fsync(descriptor)

        with patch.object(os, "fsync", change_the_file_during_the_write):
            with self.assertRaises(picr.PinSnapshotChangedError):
                picr.save_pins(path, records(300), stamp)
        self.assertEqual(path.read_bytes(), other)
        require_no_temp_files(self, str(path.parent))

    def test_a_save_waits_for_a_virus_scanner(self) -> None:
        # It may open every new file for a moment. Windows does not let
        # anybody rename or replace the file then.
        path = self.path()
        picr.save_pins(path, records())
        data = path.read_bytes()
        for scanned in ("pins", ".pins.tmp-*"):
            checks = 0

            def check() -> None:
                nonlocal checks
                checks += 1
                if checks == 2:  # The rename comes next.
                    (found,) = path.parent.glob(scanned)
                    timer = threading.Timer(0.1, found.open("rb").close)
                    self.addCleanup(timer.join)
                    timer.start()

            with self.subTest(scanned=scanned):
                path.write_bytes(b"previous")
                picr.persist._write_atomic(str(path), data, check)
                self.assertEqual(path.read_bytes(), data)
                if os.name == "nt":
                    # One before the write, and one before every try.
                    self.assertGreater(checks, 2)
        require_no_temp_files(self, str(path.parent))

    def test_a_save_tries_again_only_on_windows_and_not_for_ever(self) -> None:
        path = str(self.path())
        picr.save_pins(path, records())
        before = Path(path).read_bytes()
        pauses = [0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64]
        for name, expected in (("nt", pauses), ("posix", [])):
            in_use = PermissionError(errno.EACCES, "in use")
            with (
                self.subTest(name=name),
                patch("time.sleep") as sleep,
                patch("os.replace", side_effect=in_use),
                patch("os.name", name),
                self.assertRaises(PermissionError) as raised,
            ):
                picr.save_pins(path, records(200))
            self.assertIs(raised.exception, in_use)
            self.assertEqual([call.args[0] for call in sleep.call_args_list], expected)
        self.assertEqual(Path(path).read_bytes(), before)
        require_no_temp_files(self, os.path.dirname(path))

    def test_a_file_that_changes_while_a_save_waits_is_not_replaced(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())

        def in_use(*_paths: str) -> None:
            path.write_bytes(path.read_bytes() + b"other")
            raise PermissionError(errno.EACCES, "in use")

        # Without a stamp too, because the other content can be newer.
        for last, expected in (
            (stamp, picr.PinSnapshotChangedError),
            (None, PermissionError),
        ):
            before = path.read_bytes()
            with (
                self.subTest(last=last),
                patch("os.replace", in_use),
                patch("os.name", "nt"),
                self.assertRaises(expected),
            ):
                picr.save_pins(str(path), records(200), last)
            self.assertEqual(path.read_bytes(), before + b"other")
        require_no_temp_files(self, str(path.parent))

    def test_a_save_waits_for_a_file_that_nobody_may_read(self) -> None:
        # Another program can have it open like that on Windows. The stamp
        # cannot be compared then.
        path = str(self.path())
        stamp = picr.save_pins(path, records())
        open_file = os.open
        for name, waits in (("posix", False), ("nt", True)):
            in_use = [PermissionError(errno.EACCES, "in use") for _ in range(4)]

            def open_or_fail(target: str, *args: int) -> int:
                if target == path and in_use:
                    raise in_use.pop()
                return open_file(target, *args)

            with (
                self.subTest(name=name),
                patch("os.open", open_or_fail),
                patch("os.name", name),
            ):
                if waits:
                    picr.save_pins(path, records(200), stamp)
                else:
                    with self.assertRaises(PermissionError):
                        picr.save_pins(path, records(200), stamp)
                    # The first check decides nothing here, and the second one all.
                    self.assertEqual(len(in_use), 2)
        self.assertEqual(picr.load_pins(path, 10)[0], records(200))
        require_no_temp_files(self, os.path.dirname(path))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_save_does_not_open_a_fifo(self) -> None:
        path = self.path()
        stamp = picr.save_pins(path, records())
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(picr.PinSnapshotChangedError):
            picr.save_pins(path, records(), stamp)
        self.assertTrue(stat.S_ISFIFO(os.stat(path).st_mode))

    def test_wrong_arguments_say_what_is_wrong(self) -> None:
        path = self.path()
        store = picr.PinStore(picr.PinPolicy())
        for call, error, text in (
            (lambda: picr.save_pins(os.fsencode(path), {}), TypeError, "path must be str or os.PathLike[str]"),
            (lambda: picr.save_pins(f"{path}/", {}), ValueError, "pin snapshot path has no file name"),
            (lambda: picr.save_pin_store(path, {}), TypeError, "store must be a PinStore, got dict"),
            (lambda: picr.load_pin_store(path, {}), TypeError, "policy must be a PinPolicy, got dict"),
            # The policy is checked first, so a missing file does not hide this.
            (lambda: picr.load_pin_store(path, picr.PinPolicy(max_age=0)), picr.ZeroMaxAgeError, "max_age must be above zero"),
        ):
            with self.subTest(text=text):
                with self.assertRaises(error) as raised:
                    call()
                self.assertEqual(str(raised.exception), text)
        self.assertTrue(store.restore(5, picr.Pin(3, True, 1)))
        with self.assertRaises(picr.PinSnapshotEncodeError) as raised:
            picr.save_pin_store(path, store)
        self.assertEqual(raised.exception.reason, "peer key is not a string")
        self.assertFalse(path.exists())

    def test_the_file_and_then_its_directory_reach_the_disk(self) -> None:
        # Without this, a power loss can leave an empty file or the old one.
        path = self.path()
        steps = []
        rename, sync = os.replace, os.fsync

        def fsync(fd: int) -> None:
            sync(fd)
            status = os.fstat(fd)
            steps.append("directory" if stat.S_ISDIR(status.st_mode) else status.st_size)

        with (
            patch("os.fsync", fsync),
            patch("os.replace", lambda *paths: (rename(*paths), steps.append("rename"))),
        ):
            stamp = picr.save_pins(path, records())
        expected = [stamp.size, "rename"]
        self.assertEqual(steps, expected if os.name == "nt" else [*expected, "directory"])

    @unittest.skipUnless(os.name == "posix", "Windows has no fcntl")
    def test_on_macos_a_save_empties_the_cache_of_the_drive(self) -> None:
        import fcntl

        path = str(self.path())
        for failure in (None, OSError(errno.ENOTSUP, "not supported")):
            with (
                self.subTest(failure=failure),
                patch("sys.platform", "darwin"),
                patch.object(fcntl, "F_FULLFSYNC", 51, create=True),
                patch.object(fcntl, "fcntl", side_effect=failure) as flush,
            ):
                picr.save_pins(path, records())
                # The file, and then its directory.
                self.assertEqual([call.args[1] for call in flush.call_args_list], [51, 51])
        before = Path(path).read_bytes()
        broken = OSError(errno.EIO, "the drive has failed")
        with (
            patch("sys.platform", "darwin"),
            patch.object(fcntl, "F_FULLFSYNC", 51, create=True),
            patch.object(fcntl, "fcntl", side_effect=broken),
            self.assertRaises(OSError) as raised,
        ):
            picr.save_pins(path, records(200))
        self.assertIs(raised.exception, broken)
        self.assertEqual(Path(path).read_bytes(), before)
        require_no_temp_files(self, os.path.dirname(path))

    @unittest.skipUnless(
        os.name == "posix" and os.path.isdir("/proc/self/fd"), "needs a list of open files"
    )
    def test_no_file_stays_open(self) -> None:
        path = self.path()
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(3):
            stamp = picr.save_pins(path, records())
            picr.save_pins(path, records(), stamp)
            picr.load_pins(path, 10)
            with self.assertRaises(picr.PinSnapshotChangedError):
                picr.save_pins(path, records(), replace(stamp, checksum=stamp.checksum ^ 1))
            with patch.object(os, "fchmod", side_effect=OSError("no modes")):
                with self.assertRaisesRegex(OSError, "no modes"):
                    picr.save_pins(path, records())
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        self.assertEqual(os.listdir(os.path.dirname(path)), ["pins"])

    def test_the_checks_of_the_open_file_decide(self) -> None:
        # The path can lead to something else after the first look at it,
        # and a file can grow while it is read.
        path = self.path()
        picr.save_pins(path, records())
        regular = os.stat(path)
        if os.name != "nt":
            with patch("os.stat", return_value=regular):
                with self.assertRaises(picr.PinSnapshotNotRegularFileError):
                    picr.load_pins(path.parent, 10)
        with patch("picr.persist.MAX_PIN_SNAPSHOT_BYTES", regular.st_size - 1):
            with self.assertRaises(picr.PinSnapshotTooLargeError):
                picr.load_pins(path, 10)
            short = os.stat_result((*regular[:6], 0, *regular[7:]))
            with patch("os.fstat", return_value=short):
                with self.assertRaises(picr.PinSnapshotTooLargeError):
                    picr.load_pins(path, 10)

    def test_save_refuses_records_that_no_store_could_have(self) -> None:
        path = self.path()
        picr.save_pins(path, records())
        before = path.read_bytes()
        for pin, reason in (
            (picr.Pin(picr.MAX_PQ_LEVEL + 1, True, 1), "level_above_maximum"),
            (picr.Pin(0, False, 1), "no_evidence"),
        ):
            with self.assertRaises(picr.PinSnapshotEncodeError) as raised:
                picr.save_pins(path, {"peer-a": pin})
            self.assertEqual(raised.exception.reason, reason)
        for pin, error, text in (
            (object(), TypeError, "^pin must be a Pin, got object$"),
            (picr.Pin(True, True, 1), TypeError, "^pin.level must be"),
            (picr.Pin(3, 1, 1), TypeError, "^pin.binding must be"),
            (picr.Pin(3, True, -1), ValueError, "^pin.last_refreshed must be"),
            (picr.Pin(3, True, 1, "1"), TypeError, "^pin.last_suite must be"),
            (picr.Pin(3, True, 1, -1), ValueError, "^pin.last_suite must be"),
        ):
            with self.subTest(text=text):
                with self.assertRaisesRegex(error, text):
                    picr.save_pins(path, {"peer-a": pin})
        self.assertEqual(path.read_bytes(), before)

    def test_store_pins_is_a_copy_of_the_records(self) -> None:
        store = seed_store(100, 90)
        pins = store.pins()
        self.assertEqual(pins, dict(store.iter()))
        self.assertIs(type(pins), dict)
        pins.clear()
        self.assertEqual(len(store), 2)
        store.reset("peer-a", 100)
        self.assertEqual(len(store.pins()), 1)


if __name__ == "__main__":
    unittest.main()
