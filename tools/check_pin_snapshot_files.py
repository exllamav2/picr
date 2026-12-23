"""POSIX file tests using the four binaries built by check_pin_snapshot_parity.sh."""

import filecmp
import os
from pathlib import Path
import resource
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib


WORK = Path(sys.argv.pop(1))
COMMANDS = {
    "rust": [WORK / "bin/rust-parity"],
    "go": [WORK / "bin/go-parity"],
    "js": ["node", WORK / "js.mjs"],
    "py": [sys.executable, WORK / "py.py"],
}


def limit_file_size():
    # Force a partial write followed by EFBIG without filling a filesystem.
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (16, 16))


def write_limit_snapshot(path):
    # Distribute the payload over the smallest possible record count.
    # Each record has 19 fixed bytes, no suite and a unique ASCII prefix.
    payload = 64 * 1024 * 1024 - 24
    count = (payload + 1042) // 1043
    width, extra = divmod(payload, count)
    header = struct.pack("<8sIQ", b"PICRPINS", 1, count)
    crc = zlib.crc32(header)
    with path.open("wb") as stream:
        stream.write(header)
        for index in range(count):
            size = width + (index < extra) - 19
            key = str(index).zfill(8).encode().ljust(size, b"x")
            record = struct.pack("<Q", size) + key + struct.pack("<BBQB", 3, 0, 1, 0)
            stream.write(record)
            crc = zlib.crc32(record, crc)
        stream.write(struct.pack("<I", crc))


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / "pins.bin"
        self.reference = (WORK / "out/rust.bin").read_bytes()

    def invoke(self, command, *args, error=None, **kwargs):
        result = subprocess.run(
            [*command, *args], capture_output=True, text=True, timeout=60,
            env=dict(os.environ, NODE_DISABLE_COMPILE_CACHE="1", PYTHONDONTWRITEBYTECODE="1",
                     LC_ALL="C", PYTHONUTF8="1"), **kwargs,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertGreater(result.returncode, 0, result.stderr)
            self.assertRegex(result.stderr, error)

    def test_size_limit(self):
        source = self.root / "exact"
        write_limit_snapshot(source)
        self.assertEqual(source.stat().st_size, 64 * 1024 * 1024)
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                self.invoke(command, "copy", source, self.target)
                self.assertTrue(filecmp.cmp(source, self.target, shallow=False))
                self.target.write_bytes(self.reference)
                self.invoke(command, "extend", source, self.target, error={
                    "go": "67108884 bytes, above the 67108864 byte cap",
                    "rust": "TooLarge.*67108884",
                    "js": "PinSnapshotEncodeError.*too_large",
                    "py": "PinSnapshotEncodeError.*too_large",
                }[name])
                self.assertEqual(self.target.read_bytes(), self.reference)
                self.assertEqual(set(self.root.iterdir()), {self.target, source})
        with source.open("ab") as stream:
            stream.write(b"x")
        for name, command in COMMANDS.items():
            with self.subTest(port=name, over=True):
                self.invoke(command, "copy", source, self.target, error={
                    "go": "67108865 bytes, above the 67108864 byte cap",
                    "rust": "TooLarge.*67108865",
                    "js": "PinSnapshotTooLargeError",
                    "py": "PinSnapshotTooLargeError",
                }[name])
                self.assertEqual(self.target.read_bytes(), self.reference)

    def test_parent_after_symlink(self):
        real = self.root / "real"
        (real / "child").mkdir(parents=True)
        (real / "only").mkdir()
        (self.root / "link").symlink_to(real / "child")
        # Lexically removing link/.. would use the nonexistent root/only.
        target = self.root / "link/../only/pins.bin"
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                self.invoke(command, "write", target)
                self.assertEqual((real / "only/pins.bin").read_bytes(), self.reference)
                target.unlink()

    def test_owner_access_despite_umask(self):
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                self.invoke(command, "write", self.target, umask=0o777)
                self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
                self.assertEqual(self.target.read_bytes(), self.reference)

    def test_interrupted_save_and_symlinks(self):
        prior = self.root / "prior"
        prior.write_bytes(self.reference)
        orphan = self.root / ".pins.bin.tmp-interrupted"
        orphan.write_bytes(self.reference[:15])
        copy = self.root / "copy"
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                self.target.symlink_to(prior)
                self.invoke(command, "copy", self.target, copy)
                self.assertEqual(copy.read_bytes(), self.reference)
                self.invoke(command, "write", self.target)
                self.assertFalse(self.target.is_symlink())
                self.assertEqual(self.target.read_bytes(), self.reference)
                self.assertEqual(prior.read_bytes(), self.reference)
                self.assertEqual(orphan.read_bytes(), self.reference[:15])
                self.target.unlink()
                copy.unlink()

    def test_partial_write_leaves_previous_snapshot(self):
        self.target.write_bytes(self.reference)
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                self.invoke(command, "write", self.target, preexec_fn=limit_file_size,
                            error=r"(?i)file too large|EFBIG")
                self.assertEqual(list(self.root.iterdir()), [self.target])
                self.assertEqual(self.target.read_bytes(), self.reference)

    @unittest.skipIf(os.geteuid() == 0, "root can bypass Unix permission checks")
    def test_permission_errors_are_distinct_from_absence_and_corruption(self):
        self.target.write_bytes(self.reference)
        for name, command in COMMANDS.items():
            with self.subTest(port=name):
                try:
                    self.target.chmod(0)
                    self.invoke(command, "copy", self.target, self.root / "copy",
                                error=r"(?i)permission denied|EACCES")
                    self.root.chmod(0o500)
                    self.invoke(command, "write", self.target,
                                error=r"(?i)permission denied|EACCES")
                finally:
                    self.root.chmod(0o700)
                    self.target.chmod(0o600)
                self.assertEqual(list(self.root.iterdir()), [self.target])
                self.assertEqual(self.target.read_bytes(), self.reference)


if __name__ == "__main__":
    unittest.main()
