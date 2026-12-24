"""The pin file command line tool, python -m picr.pin_file."""

import io
import json
import os
import stat
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr
from picr import pin_file

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[3]
        / "tests"
        / "vectors"
        / "peer_ids.json"
    ).read_text(encoding="utf-8")
)
PEER = VECTORS["peers"][0]["peerId"]
PEER_CID = VECTORS["peers"][0]["cids"][0]
OTHER = VECTORS["peers"][1]["peerId"]
T0 = 1_700_000_000


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = pin_file.main(list(argv))
        except SystemExit as exit_:
            code = exit_.code if isinstance(exit_.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def seed(path: str, pins: dict) -> None:
    picr.save_pins(path, pins)


class CreateTest(unittest.TestCase):
    def test_create_writes_an_empty_private_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            code, out, _ = run("create", path)
            self.assertEqual(code, 0)
            self.assertIn("created", out)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(pins, {})

    def test_create_never_replaces(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            code, _, err = run("create", path)
            self.assertEqual(code, 1)
            self.assertIn("never replaces", err)
            pins, _ = picr.load_pins(path, 10)
            self.assertIn(PEER, pins)

    def test_create_fails_on_a_dead_link(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            os.symlink(os.path.join(directory, "gone"), path)
            code, _, _ = run("create", path)
            self.assertEqual(code, 1)
            self.assertFalse(os.path.exists(os.path.join(directory, "gone")))


class ShowTest(unittest.TestCase):
    def test_show_lists_every_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(
                path,
                {
                    PEER: picr.Pin(
                        level=3,
                        binding=True,
                        last_refreshed=T0,
                        last_suite=0x11EC,
                    ),
                    OTHER: picr.Pin(level=1, binding=False, last_refreshed=T0),
                },
            )
            code, out, _ = run("show", path)
            self.assertEqual(code, 0)
            self.assertIn(PEER, out)
            self.assertIn(OTHER, out)
            self.assertIn("level=3", out)
            self.assertIn("last_suite=0x11ec", out)
            self.assertIn("last_suite=-", out)
            self.assertIn("2 pins", out)

    def test_show_filters_a_peer_in_any_text_form(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            code, out, _ = run("show", path, PEER_CID)
            self.assertEqual(code, 0)
            self.assertIn(PEER, out)

    def test_show_reports_a_missing_peer_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {})
            code, _, err = run("show", path, PEER)
            self.assertEqual(code, 1)
            self.assertIn("no pin", err)
            code, _, err = run("show", os.path.join(directory, "gone"))
            self.assertEqual(code, 1)
            self.assertIn("no pin file", err)


class CheckTest(unittest.TestCase):
    def test_check_accepts_a_valid_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            code, out, _ = run("check", path)
            self.assertEqual(code, 0)
            self.assertIn("ok", out)

    def test_check_refuses_a_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            data = Path(path).read_bytes()
            Path(path).write_bytes(data[:-6] + b"XX" + data[-4:])
            code, _, err = run("check", path)
            self.assertEqual(code, 1)
            self.assertIn("corrupt", err)

    def test_check_refuses_a_key_that_is_not_a_peer_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(
                path,
                {"not-a-peer": picr.Pin(level=3, binding=True, last_refreshed=T0)},
            )
            code, _, err = run("check", path)
            self.assertEqual(code, 1)
            self.assertIn("not peer IDs in base58", err)

    def test_check_warns_about_records_ahead_of_the_clock(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            future = 1 << 62
            seed(
                path,
                {PEER: picr.Pin(level=3, binding=False, last_refreshed=future)},
            )
            code, out, err = run("check", path)
            self.assertEqual(code, 0)
            self.assertIn("ok", out)
            self.assertIn("ahead of the clock", err)


class ResetTest(unittest.TestCase):
    def test_reset_removes_one_peer_by_any_text_form(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(
                path,
                {
                    PEER: picr.Pin(level=3, binding=True, last_refreshed=T0),
                    OTHER: picr.Pin(level=5, binding=True, last_refreshed=T0),
                },
            )
            code, out, err = run("reset", path, PEER_CID)
            self.assertEqual(code, 0)
            self.assertIn("stopped", err)
            self.assertIn(PEER, out)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(set(pins), {OTHER})

    def test_reset_without_a_peer_removes_all_pins(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(
                path,
                {
                    PEER: picr.Pin(level=3, binding=True, last_refreshed=T0),
                    OTHER: picr.Pin(level=5, binding=True, last_refreshed=T0),
                },
            )
            code, _, err = run("reset", path)
            self.assertEqual(code, 0)
            self.assertIn("stopped", err)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(pins, {})

    def test_reset_refuses_bad_or_missing_peers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            code, _, err = run("reset", path, "not a peer id")
            self.assertEqual(code, 1)
            self.assertIn("not a peer ID", err)
            code, _, err = run("reset", path, OTHER)
            self.assertEqual(code, 1)
            self.assertIn("no pin", err)
            pins, _ = picr.load_pins(path, 10)
            self.assertIn(PEER, pins)

    def test_reset_keeps_the_mode_of_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            os.chmod(path, 0o640)
            code, _, _ = run("reset", path, PEER)
            self.assertEqual(code, 0)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)

    def test_reset_detects_a_concurrent_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            real_save = pin_file.save_pins

            def another_writer_saves_first(path_arg, pins_arg, stamp_arg):
                # Another program writes between the load and the save of
                # this reset, like a guard that was left running.
                picr.save_pins(
                    path_arg,
                    {OTHER: picr.Pin(level=1, binding=True, last_refreshed=T0)},
                )
                return real_save(path_arg, pins_arg, stamp_arg)

            with unittest.mock.patch.object(
                pin_file, "save_pins", another_writer_saves_first
            ):
                code, _, err = run("reset", path, PEER)
            self.assertEqual(code, 1)
            self.assertIn("changed while it was being reset", err)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(set(pins), {OTHER})


if __name__ == "__main__":
    unittest.main()
