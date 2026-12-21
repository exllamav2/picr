"""Crash-safe file-backed pin-store snapshots.

The snapshot format is the small deterministic binary encoding shared
with the Rust and Go cores::

    magic             8 bytes: b"PICRPINS"
    format version    u32le, currently 1
    record count      u64le
    repeated records:
      peer key length u64le
      peer key bytes  UTF-8
      level           u8
      binding         u8 (0 or 1)
      last_refreshed  u64le
      suite tag       u8 (0 absent, 1 present)
      suite           u16le, only when the tag is 1

Keys are written in lexicographic order of their UTF-8 bytes. Loading
validates the whole snapshot before constructing the returned store, so
a rejected file cannot leave a half-restored store behind.
"""

from __future__ import annotations

import os
import struct
import tempfile
from typing import List, Tuple, Union

from ._validation import require_u64
from .pin import Pin, PinPolicy, PinStore, Time
from .suite import MAX_PQ_LEVEL

Pathish = Union[str, os.PathLike[str]]

MAGIC = b"PICRPINS"
TAG_NO_SUITE = 0
TAG_SUITE = 1
MIN_RECORD_LEN = 8 + 1 + 1 + 8 + 1

# Version of the binary pin-store snapshot format written by this package.
PIN_SNAPSHOT_VERSION = 1


class PinSnapshotError(Exception):
    """Base class for pin snapshot encoding and validation errors."""

    def __init__(self, message: str, path: str) -> None:
        super().__init__(message)
        self.path = path


class PinSnapshotEncodeError(PinSnapshotError, ValueError):
    """A store cannot be represented in the interoperable encoding."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(
            f"pin snapshot {path} cannot be encoded: {reason}", path
        )
        self.reason = reason


class PinSnapshotCorruptError(PinSnapshotError, ValueError):
    """The snapshot is truncated, malformed, or logically impossible."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"pin snapshot {path} is corrupt: {reason}", path)
        self.reason = reason


class PinSnapshotUnsupportedVersionError(PinSnapshotError, ValueError):
    """The snapshot uses a format version this implementation rejects."""

    def __init__(self, path: str, version: int) -> None:
        super().__init__(
            f"pin snapshot {path} uses unsupported format version {version}",
            path,
        )
        self.version = version


def _path_string(path: Pathish) -> str:
    target = os.fspath(path)
    if not isinstance(target, str):
        raise TypeError("path must be str or os.PathLike[str]")
    return target


def _encode_snapshot(path: str, store: PinStore[str]) -> bytes:
    entries: List[Tuple[bytes, Pin]] = []
    for peer, pin in store.iter():
        if not isinstance(peer, str):
            raise PinSnapshotEncodeError(path, "peer key is not a string")
        try:
            key = peer.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PinSnapshotEncodeError(
                path, "peer key is not valid UTF-8"
            ) from exc
        entries.append((key, pin))
    entries.sort(key=lambda entry: entry[0])

    out = bytearray()
    out += MAGIC
    out += struct.pack("<I", PIN_SNAPSHOT_VERSION)
    out += struct.pack("<Q", len(entries))
    for key, pin in entries:
        out += struct.pack("<Q", len(key))
        out += key
        out += struct.pack("<B", pin.level)
        out += struct.pack("<B", 1 if pin.binding else 0)
        out += struct.pack("<Q", pin.last_refreshed)
        if pin.last_suite is None:
            out += struct.pack("<B", TAG_NO_SUITE)
        else:
            out += struct.pack("<BH", TAG_SUITE, pin.last_suite)
    return bytes(out)


class _Reader:
    def __init__(self, path: str, data: bytes) -> None:
        self.path = path
        self.data = data
        self.offset = 0

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, length: int) -> bytes:
        if self.remaining() < length:
            raise PinSnapshotCorruptError(self.path, "snapshot truncated")
        out = self.data[self.offset : self.offset + length]
        self.offset += length
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]


def _decode_snapshot(
    path: str, data: bytes, now: Time, capacity: int
) -> List[Tuple[str, Pin]]:
    reader = _Reader(path, data)
    if reader.take(len(MAGIC)) != MAGIC:
        raise PinSnapshotCorruptError(path, "bad snapshot magic")
    version = reader.u32()
    if version != PIN_SNAPSHOT_VERSION:
        raise PinSnapshotUnsupportedVersionError(path, version)
    count = reader.u64()
    if count > capacity:
        raise PinSnapshotCorruptError(
            path, "record count exceeds pin-store capacity"
        )
    # Every record carries at least its key length, level, binding,
    # timestamp, and suite tag. This bound keeps a corrupt count from
    # driving work disproportionate to the input itself.
    if count > len(data) // MIN_RECORD_LEN:
        raise PinSnapshotCorruptError(path, "record count exceeds snapshot size")

    records: List[Tuple[str, Pin]] = []
    seen = set()
    for _ in range(count):
        key_length = reader.u64()
        if key_length > reader.remaining():
            raise PinSnapshotCorruptError(path, "peer key truncated")
        key_bytes = reader.take(key_length)
        try:
            peer = key_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PinSnapshotCorruptError(
                path, "peer key is not valid UTF-8"
            ) from exc

        level = reader.u8()
        binding_byte = reader.u8()
        if binding_byte == 0:
            binding = False
        elif binding_byte == 1:
            binding = True
        else:
            raise PinSnapshotCorruptError(path, "binding flag is not boolean")
        last_refreshed = reader.u64()
        suite_tag = reader.u8()
        if suite_tag == TAG_NO_SUITE:
            last_suite = None
        elif suite_tag == TAG_SUITE:
            last_suite = reader.u16()
        else:
            raise PinSnapshotCorruptError(path, "suite tag is invalid")

        if level > MAX_PQ_LEVEL:
            raise PinSnapshotCorruptError(path, "pin level is above the maximum")
        if level == 0 and not binding:
            raise PinSnapshotCorruptError(path, "pin carries no evidence")
        if last_refreshed > now:
            raise PinSnapshotCorruptError(path, "pin is refreshed in the future")
        if peer in seen:
            raise PinSnapshotCorruptError(path, "peer key is duplicated")
        seen.add(peer)
        records.append(
            (
                peer,
                Pin(
                    level=level,
                    binding=binding,
                    last_refreshed=last_refreshed,
                    last_suite=last_suite,
                ),
            )
        )
    if reader.remaining() != 0:
        raise PinSnapshotCorruptError(path, "trailing bytes after snapshot")
    return records


def _fsync_directory(directory: str) -> None:
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        try:
            os.fsync(fd)
        except OSError:
            pass
    finally:
        os.close(fd)


def _write_atomic(target: str, data: bytes) -> None:
    directory = os.path.dirname(target) or "."
    base = os.path.basename(target)
    if not base:
        raise ValueError("pin snapshot path has no file name")

    fd, temp = tempfile.mkstemp(dir=directory, prefix=f".{base}.tmp-")
    try:
        os.fchmod(fd, 0o600)
        fileobj = os.fdopen(fd, "wb")
        fd = -1
        with fileobj as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, target)
        # Best-effort directory durability. Opening or syncing a directory
        # is not portable, but where supported it covers the rename itself.
        _fsync_directory(directory)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def save_pin_store(path: Pathish, store: PinStore[str]) -> None:
    """Atomically save all learned records in ``store`` to ``path``.

    Static pins are operator configuration and are not part of the learned
    pin snapshot. The write first goes to a unique mode-0600 temporary file
    in the target directory, is flushed and fsynced, and is then renamed
    over the target with ``os.replace``. A failure before or during the
    rename removes the temporary file and leaves any prior snapshot
    untouched.

    ``PinStore`` itself is not synchronized. If the store can be mutated
    concurrently, the caller must hold the same lock it uses for every
    other ``PinStore`` call while ``save_pin_store`` reads the records.
    """
    target = _path_string(path)
    if not isinstance(store, PinStore):
        raise TypeError(f"store must be a PinStore, got {type(store).__name__}")
    _write_atomic(target, _encode_snapshot(target, store))


def load_pin_store(
    path: Pathish, policy: PinPolicy, now: Time
) -> PinStore[str]:
    """Load a learned-pin snapshot from ``path`` into a fresh store.

    The complete file is validated before the store is constructed, so
    corrupt, truncated, malformed, wrong-version, over-capacity, or
    impossible records reject the load without producing a partially
    restored store. A missing file raises the usual ``FileNotFoundError``.
    ``now`` is the host clock value used by ``PinStore.restore`` validation:
    records refreshed after ``now`` are rejected. Static pins are
    configuration and are not restored.
    """
    target = _path_string(path)
    if not isinstance(policy, PinPolicy):
        raise TypeError(
            f"policy must be a PinPolicy, got {type(policy).__name__}"
        )
    policy.validate()
    require_u64("now", now)
    with open(target, "rb") as file:
        data = file.read()
    records = _decode_snapshot(target, data, now, policy.capacity)
    store: PinStore[str] = PinStore(policy)
    for peer, pin in records:
        if not store.restore(peer, pin, now):
            raise PinSnapshotCorruptError(
                target, "validated snapshot record was rejected"
            )
    return store
