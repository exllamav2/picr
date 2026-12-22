"""Atomic file-backed pin snapshot tests."""

import os
import json
import shutil
import stat
import struct
import sys
import tempfile
import threading
import unittest
import zlib
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr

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
    assert store.restore(
        "peer-a",
        picr.Pin(
            level=3,
            binding=True,
            last_refreshed=refreshed_a,
            last_suite=picr.group.X25519_MLKEM768,
        ),
        200,
    )
    assert store.restore(
        "peer-b",
        picr.Pin(
            level=1,
            binding=False,
            last_refreshed=refreshed_b,
            last_suite=None,
        ),
        200,
    )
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


class PinSnapshotTests(unittest.TestCase):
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
            picr.load_pin_store(path, snapshot_policy(capacity), 200)
        return caught.exception

    def test_round_trip_matches_shared_binary_schema(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        store = seed_store(100, 90)

        picr.save_pin_store(path, store)
        self.assertEqual(path.read_bytes(), REFERENCE_SNAPSHOT)

        loaded = picr.load_pin_store(path, snapshot_policy(10), 200)
        self.assertEqual(exported(loaded), exported(store))
        require_no_temp_files(self, directory)

    def test_snapshot_file_is_restrictive_mode_0600_and_overwrite_replaces_mode(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        os.chmod(path, 0o644)
        picr.save_pin_store(path, seed_store(150, 140))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_save_replaces_symlink_target_itself(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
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
            picr.load_pin_store(path, snapshot_policy(10), 200)
        self.assertEqual(caught.exception.reason, "not_regular_file")
        self.assertEqual(caught.exception.path, str(path))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_snapshot_path_is_rejected_without_blocking(self) -> None:
        path = Path(self.tempdir()) / "pins.bin"
        os.mkfifo(path)
        errors = []

        def load() -> None:
            try:
                picr.load_pin_store(path, snapshot_policy(10), 200)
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
            file.truncate(picr.MAX_SNAPSHOT_BYTES + 1)
        with self.assertRaises(picr.PinSnapshotTooLargeError) as caught:
            picr.load_pin_store(path, snapshot_policy(10), 200)
        self.assertEqual(caught.exception.reason, "too_large")
        self.assertEqual(caught.exception.path, str(path))

    def test_snapshot_size_limit_includes_checksum_and_allows_exact_fit(self) -> None:
        # PICRPINS v1 has a 20-byte header, 4-byte CRC and 19 bytes per
        # record before the key and optional suite. Fill the last key to fit.
        width = picr.MAX_KEY_BYTES
        full, remainder = divmod(picr.MAX_SNAPSHOT_BYTES - 24, width + 19)
        tail = "z" * (remainder - 19)
        path = Path(self.tempdir()) / "pins.bin"
        policy = snapshot_policy(full + 1)
        store = picr.PinStore(policy)
        pin = picr.Pin(level=3, binding=False, last_refreshed=100)
        for i in range(full):
            self.assertTrue(store.restore(str(i).zfill(width), pin, 100))
        self.assertTrue(store.restore(tail, pin, 100))
        picr.save_pin_store(path, store)
        self.assertEqual(path.stat().st_size, picr.MAX_SNAPSHOT_BYTES)

        # Adding the suite fits the body, but puts the CRC two bytes over.
        larger = replace(pin, last_suite=picr.group.X25519_MLKEM768)
        self.assertTrue(store.restore(tail, larger, 100))
        with self.assertRaises(picr.PinSnapshotEncodeError) as caught:
            picr.save_pin_store(path, store)
        self.assertEqual(caught.exception.reason, "too_large")
        del store
        loaded = picr.load_pin_store(path, policy, 100)
        self.assertEqual(len(loaded), full + 1)
        self.assertEqual(loaded.pin(tail, 100), pin)

    def test_overlong_peer_key_is_rejected_on_encode_without_creating_file(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        store = picr.PinStore(snapshot_policy(10))
        self.assertTrue(
            store.restore(
                "x" * (picr.MAX_KEY_BYTES + 1),
                picr.Pin(level=1, binding=False, last_refreshed=100),
                200,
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
            picr.load_pin_store(path, snapshot_policy(10), 200)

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
            picr.load_pin_store(path, snapshot_policy(10), 200)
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
                200,
            )
        )
        with self.assertRaises(picr.PinSnapshotEncodeError):
            picr.save_pin_store(path, invalid)
        self.assertEqual(path.read_bytes(), before)
        require_no_temp_files(self, directory)

    def test_failed_save_preserves_existing_snapshot_and_cleans_temp(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write in a read-only directory")
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        before = path.read_bytes()

        os.chmod(directory, 0o555)
        try:
            with self.assertRaises(OSError):
                picr.save_pin_store(path, seed_store(150, 140))
        finally:
            os.chmod(directory, 0o700)
        self.assertEqual(path.read_bytes(), before)
        require_no_temp_files(self, directory)

    def test_failed_file_sync_preserves_previous_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))

        with patch.object(os, "fsync", side_effect=OSError("sync failed")):
            with self.assertRaisesRegex(OSError, "sync failed"):
                picr.save_pin_store(path, seed_store(150, 140))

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

    def test_successful_overwrite_replaces_old_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        picr.save_pin_store(path, seed_store(100, 90))
        newer = seed_store(150, 140)
        picr.save_pin_store(path, newer)

        loaded = picr.load_pin_store(path, snapshot_policy(10), 200)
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
                    200,
                )
            )
        picr.save_pin_store(path, store)
        data = path.read_bytes()
        self.assertLess(data.index("\uffff".encode()), data.index("😀".encode()))
        loaded = picr.load_pin_store(path, snapshot_policy(10), 200)
        self.assertEqual(exported(loaded), exported(store))

    def test_concurrent_save_and_load_never_observes_torn_snapshot(self) -> None:
        directory = self.tempdir()
        path = Path(directory) / "pins.bin"
        first = seed_store(100, 90)
        second = seed_store(150, 140)
        picr.save_pin_store(path, first)
        first_export = exported(first)
        second_export = exported(second)
        errors: list[BaseException] = []

        def writer(store: picr.PinStore[str]) -> None:
            try:
                for _ in range(100):
                    picr.save_pin_store(path, store)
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
                loaded = picr.load_pin_store(path, snapshot_policy(10), 200)
                self.assertIn(exported(loaded), (first_export, second_export))
                iterations += 1
        finally:
            for thread in writers:
                thread.join()
        if errors:
            raise AssertionError(f"writer failed: {errors[0]!r}")
        require_no_temp_files(self, directory)


if __name__ == "__main__":
    unittest.main()
