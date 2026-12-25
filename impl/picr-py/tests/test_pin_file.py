"""The pin file command line tool, python -m picr.pin_file."""

import errno
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import picr
from common import HAS_FILE_MODES, saves_fail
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
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(pins, {})

    @unittest.skipUnless(os.name == "posix", "file modes are for Unix")
    def test_create_keeps_the_file_private_under_any_umask(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            mask = os.umask(0o777)
            try:
                code, _, _ = run("create", path)
            finally:
                os.umask(mask)
            self.assertEqual(code, 0)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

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
            self.assertEqual(os.listdir(directory), ["pins"])

    @unittest.skipUnless(os.name == "posix", "Windows has no root")
    def test_create_as_root_warns_about_the_owner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            with unittest.mock.patch.object(os, "geteuid", lambda: 0):
                code, _, err = run("create", path)
            self.assertEqual(code, 0)
            self.assertIn("as the user of the node", err)
            # The node can be root too, as in many containers. Then it can
            # open the file, so the warning must not say that it cannot.
            self.assertIn("If the node runs as another user, its guard cannot", err)
            self.assertEqual(picr.load_pins(path, 1)[0], {})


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
            self.assertIn("2023-11-14T22:13:20Z", out)
            self.assertEqual(out.splitlines()[-1], f"{path}: 2 pins")

    def test_show_quotes_a_key_that_is_not_a_peer_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            evil = "a\x1b[31mRED\nfake  level=5"
            seed(
                path,
                {evil: picr.Pin(level=1, binding=False, last_refreshed=1)},
            )
            code, out, _ = run("show", path)
            self.assertEqual(code, 0)
            self.assertNotIn("\x1b", out)
            self.assertIn(repr(evil), out)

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
            self.assertIn("python -m picr.pin_file create", err)

    def test_show_reports_what_is_there(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, _, err = run("show", directory)
            self.assertEqual(code, 1)
            self.assertIn("not a regular file", err)
            self.assertNotIn("no pin file", err)


class CheckTest(unittest.TestCase):
    def test_check_accepts_a_valid_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            result = run("check", path)
            self.assertEqual(result, (0, f"{path}: ok, 1 pins\n", ""))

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

    def test_check_and_show_count_records_ahead_of_the_clock(self) -> None:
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
            self.assertIn("1 records are dated ahead of the clock", err)
            _, out, _ = run("show", path)
            self.assertEqual(
                out.splitlines()[-1], f"{path}: 1 pins (1 ahead of the clock)"
            )

    def test_a_record_of_this_second_is_not_ahead_of_the_clock(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            for now, ahead in ((T0, ""), (T0 - 1, " (1 ahead of the clock)")):
                with unittest.mock.patch("time.time", return_value=now):
                    _, out, _ = run("show", path)
                self.assertEqual(out.splitlines()[-1], f"{path}: 1 pins{ahead}")

    def test_check_names_the_needed_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=False, last_refreshed=T0)})
            policy = unittest.mock.Mock()
            policy.return_value.capacity = 0
            with unittest.mock.patch.object(pin_file, "PinPolicy", policy):
                code, out, err = run("check", path)
                policy.return_value.capacity = 1
                _, _, enough = run("check", path)
            self.assertEqual(code, 0)
            self.assertIn("capacity of at least 1", err)
            self.assertEqual(enough, "")


class ResetTest(unittest.TestCase):
    def test_reset_needs_a_peer_or_all(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            for extra in ([], [PEER, "--all"]):
                with self.subTest(extra):
                    code, out, err = run("reset", path, *extra)
                    self.assertEqual((code, out), (2, ""))
                    problem, usage = err.splitlines()
                    self.assertTrue(problem.startswith("picr pin_file: "), problem)
                    self.assertIn("--all", problem)
                    self.assertEqual(
                        usage, "usage: picr pin_file reset FILE (PEER | --all)"
                    )
                    pins, _ = picr.load_pins(path, 10)
                    self.assertIn(PEER, pins)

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
            self.assertIn(f"removed {PEER}", out)
            self.assertIn("level=3", out)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(set(pins), {OTHER})

    def test_reset_all_removes_and_prints_every_pin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(
                path,
                {
                    PEER: picr.Pin(level=3, binding=True, last_refreshed=T0),
                    OTHER: picr.Pin(level=5, binding=True, last_refreshed=T0),
                },
            )
            code, out, err = run("reset", path, "--all")
            self.assertEqual(code, 0)
            self.assertIn("stopped", err)
            self.assertIn(f"removed {PEER}", out)
            self.assertIn(f"removed {OTHER}", out)
            self.assertIn("2 records", out)
            pins, _ = picr.load_pins(path, 10)
            self.assertEqual(pins, {})

    def test_reset_through_a_link_writes_the_real_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            real = os.path.join(directory, "data", "real")
            link = os.path.join(directory, "link")
            os.mkdir(os.path.dirname(real))
            seed(real, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            os.symlink(real, link)
            code, _, _ = run("reset", link, PEER)
            self.assertEqual(code, 0)
            # The link is still a link, and the real file lost the pin.
            self.assertTrue(os.path.islink(link))
            pins, _ = picr.load_pins(real, 10)
            self.assertEqual(pins, {})

    @unittest.skipIf(os.name == "nt", "Windows removes '..' from the text")
    def test_reset_refuses_a_path_through_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            other = os.path.join(directory, "other")
            for file in (path, other):
                seed(file, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            for bad in (f"{path}/", f"{path}/../other"):
                code, _, err = run("reset", bad, "--all")
                self.assertEqual(code, 1, bad)
                self.assertIn(bad, err)
            for file in (path, other):
                self.assertIn(PEER, picr.load_pins(file, 10)[0])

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
            code, _, err = run("reset", path, "")
            self.assertEqual(code, 1)
            pins, _ = picr.load_pins(path, 10)
            self.assertIn(PEER, pins)

    @unittest.skipUnless(os.name == "posix", "file modes are for Unix")
    def test_reset_keeps_the_mode_of_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            os.chmod(path, 0o640)
            code, _, _ = run("reset", path, PEER)
            self.assertEqual(code, 0)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)

    @unittest.skipUnless(os.name == "posix", "Windows has no root")
    def test_reset_as_root_keeps_the_owner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            owner = os.stat(path).st_uid, os.stat(path).st_gid
            calls = []
            with unittest.mock.patch.object(os, "geteuid", lambda: 0):
                with unittest.mock.patch.object(
                    os, "chown", lambda *a: calls.append(a)
                ):
                    code, _, _ = run("reset", path, PEER)
            self.assertEqual(code, 0)
            # On macOS the path to the temporary folder goes through a link.
            self.assertEqual(calls, [(os.path.realpath(path), *owner)])

    @unittest.skipUnless(os.name == "posix", "Windows has no root")
    def test_reset_as_root_says_when_the_owner_is_lost(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            failure = OSError(errno.EINVAL, "Invalid argument")
            with unittest.mock.patch.object(os, "geteuid", lambda: 0):
                with unittest.mock.patch.object(os, "chown", side_effect=failure):
                    code, out, err = run("reset", path, PEER)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("the file now belongs to root", err)
            self.assertIn("Invalid argument", err)
            self.assertEqual(picr.load_pins(path, 10)[0], {})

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


class RobustnessTest(unittest.TestCase):
    """Guard the operator-found fixes so a later change cannot drop them."""

    def test_load_bound_is_not_the_default_policy_capacity(self) -> None:
        # If _CAPACITY were the default policy value again, this file
        # would load as 'corrupt: count_over_capacity' for every command.
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "big")
            pins = {
                f"peer-{i:06d}": picr.Pin(
                    level=1, binding=False, last_refreshed=T0
                )
                for i in range(100_001)
            }
            seed(path, pins)
            code, out, _ = run("show", path)
            self.assertEqual(code, 0)
            self.assertIn("100001 pins", out)

    @unittest.skipUnless(HAS_FILE_MODES, "needs file modes that hold")
    def test_load_reports_permission_denied_not_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            os.chmod(path, 0o000)
            code, _, err = run("show", path)
            self.assertEqual(code, 1)
            self.assertIn("Permission denied", err)
            self.assertNotIn("Traceback", err)

    @unittest.skipIf(
        hasattr(os, "geteuid") and os.geteuid() == 0, "root writes anywhere"
    )
    def test_reset_reports_save_error_not_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            with saves_fail(path):
                code, out, err = run("reset", path, PEER)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("[WinError " if os.name == "nt" else "Permission denied", err)
            self.assertNotIn("Traceback", err)
            self.assertIn(PEER, picr.load_pins(path, 10)[0])
            self.assertEqual(os.listdir(directory), ["pins"])

    def test_create_reports_a_missing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "none", "pins")
            code, _, err = run("create", path)
            self.assertEqual(code, 1)
            self.assertIn("No such file or directory", err)
            self.assertNotIn("Traceback", err)

    def test_an_empty_path_is_refused(self) -> None:
        for arguments in (["create"], ["show"], ["check"], ["reset"]):
            with self.subTest(arguments):
                extra = ["--all"] if arguments == ["reset"] else []
                code, out, err = run(*arguments, "", *extra)
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(err, "picr pin_file: empty file path\n")

    def test_a_call_without_a_command_shows_the_usage(self) -> None:
        code, out, err = run()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("usage: python -m picr.pin_file", err)

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs a device that is full")
    def test_output_that_cannot_be_written_is_an_error(self) -> None:
        # Only a closed pipe ends the program without an error.
        with tempfile.TemporaryDirectory() as directory, open("/dev/full", "w") as full:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            impl = Path(__file__).resolve().parents[1]
            done = subprocess.run(
                [sys.executable, "-m", "picr.pin_file", "show", path],
                stdout=full,
                stderr=subprocess.PIPE,
                text=True,
                env=dict(os.environ, PYTHONPATH=str(impl)),
                timeout=30,
            )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("No space left on device", done.stderr)

    def test_the_module_runs_as_a_program(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            impl = Path(__file__).resolve().parents[1]
            env = dict(os.environ, PYTHONPATH=str(impl))

            def program(*arguments: str) -> tuple[int, str, str]:
                done = subprocess.run(
                    [sys.executable, "-m", "picr.pin_file", *arguments],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=30,
                )
                return done.returncode, done.stdout, done.stderr

            code, _, err = program("show", path)
            self.assertEqual(code, 1)
            self.assertIn("no pin file", err)
            code, out, err = program("create", path)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("created", out)
            self.assertEqual(picr.load_pins(path, 10)[0], {})
            code, _, err = program("reset", path)
            self.assertEqual(code, 2)
            self.assertIn("usage: picr pin_file reset", err)

    def test_show_closing_pipe_exits_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            seed(path, {PEER: picr.Pin(level=3, binding=True, last_refreshed=T0)})
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            impl = Path(__file__).resolve().parents[1]
            env = dict(os.environ, PYTHONPATH=str(impl))
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "picr.pin_file", "show", path],
                    stdout=write_fd,
                    stderr=subprocess.PIPE,
                    cwd=str(impl),
                    env=env,
                    timeout=30,
                )
            finally:
                os.close(write_fd)
            self.assertEqual((proc.returncode, proc.stderr), (0, b""))

    def test_show_bare_number_when_date_overflows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pins")
            huge = (1 << 64) - 1
            seed(
                path,
                {PEER: picr.Pin(level=3, binding=False, last_refreshed=huge)},
            )
            code, out, _ = run("show", path)
            self.assertEqual(code, 0)
            self.assertIn(str(huge), out)


if __name__ == "__main__":
    unittest.main()
