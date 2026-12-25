"""Tests of the parts of try_libp2p_version.py that need no network."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import try_libp2p_version as tool  # noqa: E402

CARGO_TOML = """\
[dependencies]
picr-core = { path = "../picr-core", version = "0.2.0-alpha" }
libp2p = { version = "=0.57.1", default-features = false, features = [
    "tcp",
] }

[dev-dependencies]
libp2p = { version = "=0.57.1", default-features = false, features = [
    "tcp",
    "relay",
] }
libp2p-stub = { version = "1" }
"""

CARGO_LOCK = """\
[[package]]
name = "either"
version = "1.15.0"

[[package]]
name = "libp2p"
version = "0.57.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "libp2p-noise"
version = "0.47.0"

[[package]]
name = "multistream-select"
version = "0.14.0"
"""


class PinTest(unittest.TestCase):
    def test_names_and_versions(self) -> None:
        self.assertEqual(
            tool.parse_pins(["github.com/libp2p/go-libp2p=v0.53.0", "@libp2p/noise=17.0.15", "aioquic=1.10.0"]),
            [("github.com/libp2p/go-libp2p", "v0.53.0"), ("@libp2p/noise", "17.0.15"), ("aioquic", "1.10.0")],
        )

    def test_anything_else_is_refused(self) -> None:
        for text in ["aioquic", "aioquic=", "=1.0", "aioquic==1.10.0", "aioquic=>=1.9", "a b=1"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                tool.parse_pins([text])


class CargoTest(unittest.TestCase):
    def test_every_libp2p_line_gets_the_exact_version(self) -> None:
        changed = tool.set_cargo_libp2p(CARGO_TOML, "0.56.0")
        self.assertEqual(changed.count('libp2p = { version = "=0.56.0"'), 2)
        self.assertNotIn("0.57.1", changed)
        self.assertIn('libp2p-stub = { version = "1" }', changed)
        self.assertIn('version = "0.2.0-alpha"', changed)

    def test_a_manifest_without_libp2p_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            tool.set_cargo_libp2p('[dependencies]\neither = "1"\n', "0.56.0")

    def test_the_lock_names_only_libp2p_crates(self) -> None:
        self.assertEqual(
            tool.cargo_lock_versions(CARGO_LOCK),
            ["libp2p 0.57.1", "libp2p-noise 0.47.0", "multistream-select 0.14.0"],
        )


class NpmTest(unittest.TestCase):
    def test_the_section_of_the_package_is_kept(self) -> None:
        manifest = {"dependencies": {"@libp2p/noise": "17.0.13"}, "devDependencies": {"libp2p": "3.5.6"}}
        self.assertEqual(tool.set_npm_version(manifest, "@libp2p/noise", "17.0.15"), "dependencies")
        self.assertEqual(tool.set_npm_version(manifest, "libp2p", "3.6.1"), "devDependencies")
        self.assertEqual(manifest, {"dependencies": {"@libp2p/noise": "17.0.15"}, "devDependencies": {"libp2p": "3.6.1"}})

    def test_another_package_goes_to_overrides(self) -> None:
        manifest: dict = {"dependencies": {}}
        self.assertEqual(tool.set_npm_version(manifest, "@libp2p/logger", "6.0.0"), "overrides")
        self.assertEqual(manifest["overrides"], {"@libp2p/logger": "6.0.0"})

    def test_the_lock_lists_each_version_once(self) -> None:
        lock = {
            "packages": {
                "": {"name": "picr-libp2p-js"},
                "node_modules/libp2p": {"version": "3.5.6"},
                "node_modules/@libp2p/interface": {"version": "3.5.0"},
                "node_modules/libp2p/node_modules/@libp2p/interface": {"version": "3.4.0"},
                "node_modules/@libp2p/tcp/node_modules/@libp2p/interface": {"version": "3.4.0"},
                "node_modules/typescript": {"version": "7.1.2"},
                "../picr-js": {"version": "0.2.0-alpha"},
            }
        }
        self.assertEqual(
            tool.npm_lock_versions(lock),
            ["@libp2p/interface 3.4.0", "@libp2p/interface 3.5.0", "libp2p 3.5.6"],
        )


class PythonTest(unittest.TestCase):
    EXTRA = ["libp2p==0.8.3", "aioquic>=1.9.3,<1.11"]

    def test_without_pins_the_extra_is_installed(self) -> None:
        self.assertEqual(tool.pip_requirements(self.EXTRA, []), self.EXTRA)

    def test_a_pin_replaces_its_requirement(self) -> None:
        self.assertEqual(
            tool.pip_requirements(self.EXTRA, [("AioQUIC", "1.10.0")]),
            ["libp2p==0.8.3", "AioQUIC==1.10.0"],
        )

    def test_another_package_is_added(self) -> None:
        self.assertEqual(
            tool.pip_requirements(self.EXTRA, [("zeroconf", "0.150.0")]),
            ["libp2p==0.8.3", "aioquic>=1.9.3,<1.11", "zeroconf==0.150.0"],
        )

    def test_only_the_full_disk_skip_is_accepted(self) -> None:
        output = "\n".join(
            [
                "test_a (t.T.test_a) ... ok",
                "test_b (t.T.test_b) ... skipped 'PICR_NEGOTIATION_CASES is not set'",
                "test_c (t.T.test_c) ... skipped 'run it with tools/small_disk.sh'",
                "test_d (t.T.test_d) ... skipped 'aioquic is not installed'",
            ]
        )
        self.assertEqual(
            tool.unexpected_skips(output),
            [
                "test_b (t.T.test_b) ... skipped 'PICR_NEGOTIATION_CASES is not set'",
                "test_d (t.T.test_d) ... skipped 'aioquic is not installed'",
            ],
        )


class NegotiationCasesTest(unittest.TestCase):
    def test_the_file_holds_decode_cases(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cases.json"
            count = tool.write_negotiation_cases(path)
            cases = json.loads(path.read_text(encoding="utf-8"))["decode"]
        self.assertGreater(count, 0)
        self.assertEqual(len(cases), count)
        for case in cases:
            self.assertEqual(set(case), {"name", "frame_hex", "role", "expect"})
            self.assertIn(case["expect"]["result"], {"closed", "refused", "message"})

    def test_the_tests_of_the_guard_see_the_cases(self) -> None:
        seen = []

        def runner(guard: Path, pins: list, options: object) -> tuple[bool, list[str]]:
            path = os.environ.get("PICR_NEGOTIATION_CASES")
            seen.append(json.loads(Path(path).read_text(encoding="utf-8"))["decode"] if path else None)
            return True, ["github.com/libp2p/go-libp2p v0.52.0"]

        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.dict(os.environ),
            mock.patch.dict(tool.RUNNERS, {"go": runner}),
            mock.patch.object(tool, "copy_tracked", return_value=0),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            os.environ.pop("PICR_NEGOTIATION_CASES", None)
            work = Path(folder) / "work"
            self.assertEqual(tool.main(["go", "--work", str(work)]), 0)
            self.assertFalse(work.exists())
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0])


if __name__ == "__main__":
    unittest.main()
