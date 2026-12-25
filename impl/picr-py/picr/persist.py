"""Crash-safe file-backed pin-store snapshots.

The snapshot format is the small deterministic binary encoding shared
with the Rust, Go, and TypeScript cores::

    magic             8 bytes: b"PICRPINS"
    format version    u32le, currently 1
    record count      u64le
    repeated records:
      peer key length u64le
      peer key bytes  UTF-8, at most 1024 bytes
      level           u8
      binding         u8 (0 or 1)
      last_refreshed  u64le
      suite tag       u8 (0 absent, 1 present)
      suite           u16le, only when the tag is 1
    checksum          u32le IEEE CRC-32 over every preceding byte

Keys are written in strictly ascending order of their UTF-8 bytes. Loading
verifies the checksum and validates the whole snapshot before constructing
the returned store, so a rejected file cannot leave a half-restored store
behind.
"""

from __future__ import annotations

import errno
import os
import secrets
import stat
import struct
import sys
import time
import zlib
from dataclasses import dataclass, replace
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from ._validation import require_bool, require_u8, require_u16, require_u64
from .pin import Pin, PinPolicy, PinStore, Time
from .suite import MAX_PQ_LEVEL

Pathish = Union[str, os.PathLike[str]]

MAGIC = b"PICRPINS"
TAG_NO_SUITE = 0
TAG_SUITE = 1
MIN_RECORD_LEN = 8 + 1 + 1 + 8 + 1
CRC_LEN = 4
MIN_SNAPSHOT_LEN = len(MAGIC) + 4 + 8 + CRC_LEN
_TEMP_ATTEMPTS = 1024

# Version of the binary pin-store snapshot format written by this package.
PIN_SNAPSHOT_VERSION = 1

# Maximum complete snapshot size accepted by all four implementations.
MAX_PIN_SNAPSHOT_BYTES = 64 * 1024 * 1024

# Maximum peer-key byte length in the interoperable snapshot format.
MAX_PIN_SNAPSHOT_KEY_BYTES = 1024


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
        self.reason = "unsupported_version"


class PinSnapshotNotRegularFileError(PinSnapshotError, ValueError):
    """The snapshot path is not a regular file."""

    def __init__(self, path: str) -> None:
        super().__init__(f"pin snapshot {path} is not a regular file", path)
        self.reason = "not_regular_file"


class PinSnapshotTooLargeError(PinSnapshotError, ValueError):
    """The snapshot is larger than the shared 64 MiB input cap."""

    def __init__(self, path: str) -> None:
        super().__init__(
            f"pin snapshot {path} exceeds {MAX_PIN_SNAPSHOT_BYTES} bytes", path
        )
        self.reason = "too_large"


class PinSnapshotChangedError(PinSnapshotError):
    """The file no longer has the content that the records are based on,
    because another program has written it. Nothing was overwritten."""

    def __init__(self, path: str) -> None:
        super().__init__(
            f"pin snapshot {path} was changed by another program, so it was "
            "not overwritten",
            path,
        )
        self.reason = "changed"


@dataclass(frozen=True)
class PinSnapshotStamp:
    """The content of a snapshot, by its length and its checksum."""

    size: int
    checksum: int


@dataclass(frozen=True)
class PinStoreLoadReport:
    """Result of loading a snapshot.

    ``future_records`` counts the records with a ``last_refreshed`` after the
    supplied ``now``. They are kept as stored. A count above zero means that
    this clock or the clock of the host that wrote the file was wrong.
    """

    store: PinStore[str]
    future_records: int


def _path_string(path: Pathish) -> str:
    target = os.fspath(path)
    if not isinstance(target, str):
        raise TypeError("path must be str or os.PathLike[str]")
    return target


def _crc32(data: bytes | bytearray) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _encode_snapshot(path: str, records: Iterable[Tuple[str, Pin]]) -> bytes:
    size = MIN_SNAPSHOT_LEN
    entries: List[Tuple[bytes, Pin]] = []
    for peer, pin in records:
        if not isinstance(peer, str):
            raise PinSnapshotEncodeError(path, "peer key is not a string")
        try:
            key = str.encode(peer, "utf-8")
        except UnicodeEncodeError as exc:
            raise PinSnapshotEncodeError(
                path, "peer key is not valid UTF-8"
            ) from exc
        if len(key) > MAX_PIN_SNAPSHOT_KEY_BYTES:
            raise PinSnapshotEncodeError(path, "key_too_long")
        size += MIN_RECORD_LEN + len(key) + (2 if pin.last_suite is not None else 0)
        if size > MAX_PIN_SNAPSHOT_BYTES:
            raise PinSnapshotEncodeError(path, "too_large")
        entries.append((key, pin))
    entries.sort(key=lambda entry: entry[0])
    # Distinct str subclass instances can compare unequal with identical text.
    for i in range(1, len(entries)):
        if entries[i - 1][0] == entries[i][0]:
            raise PinSnapshotEncodeError(path, "duplicate peer key")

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
    out += struct.pack("<I", _crc32(out))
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
            raise PinSnapshotCorruptError(self.path, "truncated")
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
    path: str, data: bytes, capacity: int
) -> List[Tuple[str, Pin]]:
    if len(data) < MIN_SNAPSHOT_LEN:
        raise PinSnapshotCorruptError(path, "truncated")
    body = data[:-CRC_LEN]
    checksum = struct.unpack("<I", data[-CRC_LEN:])[0]
    if _crc32(body) != checksum:
        raise PinSnapshotCorruptError(path, "checksum_mismatch")

    reader = _Reader(path, body)
    if reader.take(len(MAGIC)) != MAGIC:
        raise PinSnapshotCorruptError(path, "bad_magic")
    version = reader.u32()
    if version != PIN_SNAPSHOT_VERSION:
        raise PinSnapshotUnsupportedVersionError(path, version)
    count = reader.u64()
    if count > reader.remaining() // MIN_RECORD_LEN:
        raise PinSnapshotCorruptError(path, "count_over_remaining")
    if count > capacity:
        raise PinSnapshotCorruptError(path, "count_over_capacity")

    records: List[Tuple[str, Pin]] = []
    previous_key: bytes | None = None
    for _ in range(count):
        key_length = reader.u64()
        if key_length > MAX_PIN_SNAPSHOT_KEY_BYTES:
            raise PinSnapshotCorruptError(path, "key_too_long")
        if key_length > reader.remaining():
            raise PinSnapshotCorruptError(path, "truncated")
        key_bytes = reader.take(key_length)
        if previous_key is not None and key_bytes <= previous_key:
            raise PinSnapshotCorruptError(path, "unsorted")
        previous_key = key_bytes
        try:
            peer = key_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PinSnapshotCorruptError(path, "invalid_utf8") from exc

        level = reader.u8()
        binding_byte = reader.u8()
        if binding_byte == 0:
            binding = False
        elif binding_byte == 1:
            binding = True
        else:
            raise PinSnapshotCorruptError(path, "binding_not_boolean")
        last_refreshed = reader.u64()
        suite_tag = reader.u8()
        if suite_tag == TAG_NO_SUITE:
            last_suite = None
        elif suite_tag == TAG_SUITE:
            last_suite = reader.u16()
        else:
            raise PinSnapshotCorruptError(path, "invalid_suite_tag")

        if level > MAX_PQ_LEVEL:
            raise PinSnapshotCorruptError(path, "level_above_maximum")
        if level == 0 and not binding:
            raise PinSnapshotCorruptError(path, "no_evidence")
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
        raise PinSnapshotCorruptError(path, "trailing_bytes")
    return records


def _fsync(fd: int) -> None:
    """Write a file to the drive. On macOS os.fsync() leaves it in the cache of
    the drive. Go, Rust and Node.js empty that cache, so this does it too."""
    os.fsync(fd)
    if sys.platform == "darwin":
        import fcntl

        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
        except OSError as error:
            # Not every file system can do this. But a drive can also fail.
            if error.errno == errno.EIO:
                raise


def _fsync_directory(directory: str) -> None:
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        try:
            _fsync(fd)
        except OSError:
            pass
    finally:
        try:
            os.close(fd)
        except OSError:
            # The rename has committed. As with directory fsync, this
            # cannot be reported as a failure to replace the snapshot.
            pass


def _check_unchanged(target: str, last: PinSnapshotStamp) -> None:
    """Fail when target has another content than last. A missing file is no
    conflict. It reads the length and the checksum, not the whole file."""
    try:
        metadata = os.stat(target)
        # Do not open a FIFO, that can block.
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size != last.size
        ):
            raise PinSnapshotChangedError(target)
        fd = os.open(target, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        return
    try:
        os.lseek(fd, last.size - CRC_LEN, os.SEEK_SET)
        checksum = os.read(fd, CRC_LEN)
    finally:
        os.close(fd)
    if checksum != struct.pack("<I", last.checksum):
        raise PinSnapshotChangedError(target)


def _file_version(path: str) -> Optional[Tuple[int, int]]:
    """Tells the versions of a file apart by their size and time. Unlike the
    stamp, this needs no right to read the file."""
    try:
        metadata = os.stat(path)
    except OSError:
        return None
    return metadata.st_size, metadata.st_mtime_ns


def _rename(temp: str, target: str, check: Callable[[], None]) -> None:
    """Replace target with temp, unless check raises.

    Windows refuses that while another program has one of the two files open,
    and a virus scanner may open every new file for a moment. So there this
    tries again for about a second. It stops when target has changed by then,
    because another save can have put newer pins there.
    """
    before = _file_version(target)
    pause = 0.01
    while True:
        try:
            check()
            os.replace(temp, target)
            return
        except OSError:
            if os.name != "nt" or pause > 1:
                raise
            time.sleep(pause)
            if _file_version(target) != before:
                check()
                raise
        pause *= 2


def _create_temp(directory: str, base: str) -> Tuple[int, str]:
    """A new file beside the snapshot, and its name. Another name is tried only
    when one is taken.

    Not tempfile.mkstemp: before Python 3.13.13 and 3.14.4 it tries two billion
    names on Windows when the folder takes no new files, so that a save never
    returns.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _ in range(_TEMP_ATTEMPTS):
        temp = os.path.join(directory, f".{base}.tmp-{secrets.token_hex(4)}")
        try:
            return os.open(temp, flags, 0o600), temp
        except FileExistsError:
            continue
    raise FileExistsError(errno.EEXIST, "no free name for a temporary file", directory)


def _write_atomic(
    target: str, data: bytes, check: Callable[[], None] = lambda: None
) -> None:
    """Replace target with data, unless check raises. check runs before
    anything is written, and again right before the rename, because writing
    and syncing can take a while."""
    try:
        check()
    except OSError:
        pass  # The second check decides about this. It can be gone by then.
    directory = os.path.dirname(target) or "."
    base = os.path.basename(target)
    if not base:
        raise ValueError("pin snapshot path has no file name")

    # The directory stays as given: the system resolves symlink/.. in it the same
    # way for the new file, the rename and the sync. abspath would not.
    fd, temp = _create_temp(directory, base)
    try:
        # A umask can take rights of the owner away. os.fchmod is missing on
        # Windows before Python 3.13.
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        fileobj = os.fdopen(fd, "wb")
        fd = -1
        with fileobj as file:
            file.write(data)
            file.flush()
            _fsync(file.fileno())
        _rename(temp, target, check)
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

    # The temporary name is no longer ours after replace.
    _fsync_directory(directory)


def create_pin_file(path: Pathish) -> None:
    """Create an empty pin file for a guard to open.

    Call it once, in the step that creates the identity key of the node,
    and not at every start: a node whose file got lost must not go on as
    if it had never met a peer. It fails when the path exists, also as a
    link that leads nowhere, and never replaces anything. When it fails
    half way, it removes what it made. The file has mode 0600.
    """
    target = _path_string(path)
    # On Windows, O_EXCL follows a link that leads nowhere.
    if os.path.islink(target):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), target)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    try:
        # The path is ours now. save_pins() replaces the file as a whole
        # and syncs the directory.
        os.close(fd)
        save_pins(target, {})
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise


def save_pin_store(path: Pathish, store: PinStore[str]) -> None:
    """Atomically save all learned records in ``store`` to ``path``.

    Static pins are operator configuration and are not part of the learned
    pin snapshot. The write first goes to a unique mode-0600 temporary file
    in the target directory, is flushed and fsynced, and is then renamed
    over the target with ``os.replace``. The replacement path is always a
    regular file with mode 0600, replacing any prior mode or symlink. A
    failure before or during the rename removes the temporary file and
    leaves any prior snapshot untouched.

    ``PinStore`` itself is not synchronized. If the store can be mutated
    concurrently, the caller must hold the same lock it uses for every
    other ``PinStore`` call while ``save_pin_store`` reads the records.
    """
    target = _path_string(path)
    if not isinstance(store, PinStore):
        raise TypeError(f"store must be a PinStore, got {type(store).__name__}")
    _write_atomic(target, _encode_snapshot(target, store.iter()))


def _checked(pins: Mapping[str, Pin], target: str) -> Iterable[Tuple[str, Pin]]:
    """The records, refusing those that PinStore.restore() would refuse."""
    for peer, pin in pins.items():
        if not isinstance(pin, Pin):
            raise TypeError(f"pin must be a Pin, got {type(pin).__name__}")
        require_u8("pin.level", pin.level)
        require_bool("pin.binding", pin.binding)
        require_u64("pin.last_refreshed", pin.last_refreshed)
        if pin.last_suite is not None:
            require_u16("pin.last_suite", pin.last_suite)
        if pin.level > MAX_PQ_LEVEL:
            raise PinSnapshotEncodeError(target, "level_above_maximum")
        if pin.level == 0 and not pin.binding:
            raise PinSnapshotEncodeError(target, "no_evidence")
        yield peer, pin


def save_pins(
    path: Pathish,
    pins: Mapping[str, Pin],
    last: Optional[PinSnapshotStamp] = None,
) -> PinSnapshotStamp:
    """Atomically write the records ``pins`` to ``path``, for hosts and
    tools that have the records but no store. It writes as save_pin_store()
    does and refuses records that no store could have.

    ``last`` protects the work of other programs. Pass the stamp of the
    content that ``pins`` are based on, as load_pins() or the previous
    save_pins() returned it. If the file has another content by now, this
    raises PinSnapshotChangedError and writes nothing. A missing file is
    written again. Without a stamp, whatever is there is replaced.

    Returns the stamp of the new content.
    """
    target = _path_string(path)
    data = _encode_snapshot(target, _checked(pins, target))
    if last is None:
        _write_atomic(target, data)
    else:
        stamp = last
        _write_atomic(target, data, lambda: _check_unchanged(target, stamp))
    return _stamp(data)


def _stamp(data: bytes) -> PinSnapshotStamp:
    return PinSnapshotStamp(len(data), struct.unpack("<I", data[-CRC_LEN:])[0])


def _read_capped_regular_file(target: str) -> bytes:
    # Opening a FIFO for reading blocks until a writer appears, so the
    # handle check below would never run. Reject what is already known not to
    # be a regular file first. The check on the open handle stays
    # authoritative.
    if not stat.S_ISREG(os.stat(target).st_mode):
        raise PinSnapshotNotRegularFileError(target)
    # O_BINARY exists only on Windows, where a descriptor is otherwise opened
    # in text mode and would alter the snapshot bytes.
    fd = os.open(target, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise PinSnapshotNotRegularFileError(target)
        if metadata.st_size > MAX_PIN_SNAPSHOT_BYTES:
            raise PinSnapshotTooLargeError(target)
        remaining = MAX_PIN_SNAPSHOT_BYTES + 1
        chunks = []
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_PIN_SNAPSHOT_BYTES:
            raise PinSnapshotTooLargeError(target)
        return data
    finally:
        os.close(fd)


def load_pin_store(path: Pathish, policy: PinPolicy) -> PinStore[str]:
    """Load a learned-pin snapshot from ``path`` into a fresh store.

    The checksum is verified before structural parsing. The complete file
    is then validated before the store is constructed, so corrupt,
    truncated, malformed, wrong-version, unsorted, duplicate-key,
    over-capacity, or impossible records reject the load without producing
    a partially restored store. Every timestamp is kept as stored, also
    when it is ahead of the host's clock. A missing file raises the usual
    ``FileNotFoundError``. Static pins are configuration and are not
    restored.
    """
    target = _path_string(path)
    if not isinstance(policy, PinPolicy):
        raise TypeError(
            f"policy must be a PinPolicy, got {type(policy).__name__}"
        )
    policy = replace(policy)
    policy.validate()
    data = _read_capped_regular_file(target)
    store: PinStore[str] = PinStore(policy)
    for peer, pin in _decode_snapshot(target, data, policy.capacity):
        if not store.restore(peer, pin):
            raise PinSnapshotCorruptError(
                target, "validated snapshot record was rejected"
            )
    return store


def load_pin_store_with_report(
    path: Pathish, policy: PinPolicy, now: Time
) -> PinStoreLoadReport:
    """Load a snapshot like ``load_pin_store`` and count the records dated
    after ``now``, see ``PinStoreLoadReport.future_records``."""
    require_u64("now", now)
    store = load_pin_store(path, policy)
    future_records = sum(pin.last_refreshed > now for _, pin in store.iter())
    return PinStoreLoadReport(store=store, future_records=future_records)


def load_pins(
    path: Pathish, capacity: int
) -> Tuple[Dict[str, Pin], PinSnapshotStamp]:
    """Read the records of the snapshot at ``path`` with the checks of
    load_pin_store(). More than ``capacity`` records are an error. The stamp
    is for save_pins().
    """
    target = _path_string(path)
    PinPolicy(capacity=capacity).validate()
    data = _read_capped_regular_file(target)
    records = _decode_snapshot(target, data, capacity)
    return dict(records), _stamp(data)
