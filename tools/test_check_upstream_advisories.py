#!/usr/bin/env python3
"""Unit tests for tools/check_upstream_advisories.py. No network: the
answers under tools/testdata/advisories/ stand in for api.github.com."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))
import check_upstream_advisories as adv  # noqa: E402

DATA = os.path.join(os.path.dirname(__file__), "testdata", "advisories")
GO_ROW = next(r for r in adv.UPSTREAMS if r["repo"] == "libp2p/go-libp2p")
RUSTLS_ROW = next(r for r in adv.UPSTREAMS if r["repo"] == "rustls/rustls")


def load(repo_dir, page):
    path = os.path.join(DATA, repo_dir, page + ".json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class VersionsTest(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(adv.parse_version("v0.52.0-rc1"), (0, 52, 0))
        self.assertEqual(adv.parse_version("1.9"), (1, 9))
        self.assertIsNone(adv.parse_version("junk"))

    def test_in_range(self):
        v = (0, 52, 0)
        self.assertTrue(adv.in_range(">= v0.23.0, <= v0.52.0", v))
        self.assertTrue(adv.in_range(">= 0.42.0", v))
        self.assertFalse(adv.in_range("<= 0.51.0", v))
        self.assertFalse(adv.in_range("< 0.52.0", v))
        self.assertIsNone(adv.in_range("", v))
        self.assertIsNone(adv.in_range("0.23.44,0.23.45", v))
        self.assertIsNone(adv.in_range("< 0.49.x", v))

    def test_our_versions(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "impl", "picr-libp2p-go"))
            mod = os.path.join(d, "impl", "picr-libp2p-go", "go.mod")
            with open(mod, "w") as f:
                f.write("require (\n"
                        "\tgithub.com/libp2p/go-libp2p v0.52.0\n"
                        "\tgithub.com/quic-go/quic-go v0.64.1\n"
                        "\tgithub.com/quic-go/webtransport-go v0.13.0 // indirect\n"
                        ")\n")
            floor, locked = adv.our_versions(GO_ROW, d)
            self.assertEqual(floor, (0, 52, 0))
            self.assertEqual(locked, floor)


class JudgeTest(unittest.TestCase):
    def test_real_go_libp2p_affected(self):
        """go-libp2p v0.52.0 against today's notices is affected."""
        row = dict(GO_ROW, floor=(0, 52, 0), locked=(0, 52, 0))
        affected, cannot_tell = adv.judge(row, load("libp2p_go-libp2p", "page1"))
        ids = {a["ghsa_id"] for a, _d in affected}
        self.assertIn("GHSA-75jg-4r3c-pwmg", ids)
        self.assertIn("GHSA-3w36-v2mx-qw5j", ids)   # open range >= 0.42.0
        self.assertIn("GHSA-rwqr-wxww-rrx5", ids)   # <= 0.52.0 inclusive
        self.assertNotIn("GHSA-c573-pwr3-hf7h", ids)  # <= 0.51.0, safe
        self.assertNotIn("GHSA-vxmx-9p5g-jgg4", ids)
        # The notice without a package name is a cannot-tell.
        ct = {a["ghsa_id"] for a, _d in cannot_tell}
        self.assertIn("GHSA-rfjw-28mx-5937", ct)

    def test_unparsable_range_is_cannot_tell(self):
        row = dict(RUSTLS_ROW, floor=(0, 23, 48), locked=(0, 23, 48))
        affected, cannot_tell = adv.judge(row, load("rustls_rustls", "page1"))
        self.assertEqual(affected, [])
        ids = {a["ghsa_id"] for a, _d in cannot_tell}
        self.assertIn("GHSA-vp88-798v-h67f", ids)  # "0.23.44,0.23.45"
        # "< 0.23.46" does not cover our 0.23.48: quietly not affected.
        self.assertNotIn("GHSA-h2v8-394m-p7vv", ids)


class FetchTest(unittest.TestCase):
    def test_second_page_is_read(self):
        seen = adv.fetch_advisories("libp2p/go-libp2p", fetcher=self.fake)
        self.assertGreaterEqual(len(seen), 7)  # 6 on page1 + >=1 on page2
        self.assertIn("GHSA-c573-pwr3-hf7h", {a["ghsa_id"] for a in seen})

    def fake(self, url):
        page = "page2" if "page=2" in url else "page1"
        path = os.path.join(DATA, "libp2p_go-libp2p", page + ".json")
        with open(path, encoding="utf-8") as f:
            body = f.read()
        link = ""
        if page == "page1":
            link = '<https://x/next&page=2>; rel="next"'
        return body, link

    def test_bad_page_is_an_error(self):
        with self.assertRaises(adv.FetchError):
            adv.fetch_advisories("test/empty-package",
                                 fetcher=lambda url: ("{not json", ""))


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="adv-test-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))
        go = os.path.join(self.tmp, "impl", "picr-libp2p-go")
        os.makedirs(go)
        with open(os.path.join(go, "go.mod"), "w") as f:
            f.write("require github.com/libp2p/go-libp2p v0.52.0\n")
        self.old = adv.UPSTREAMS
        self.addCleanup(setattr, adv, "UPSTREAMS", self.old)

    def run_main(self, rows, *extra):
        adv.UPSTREAMS = rows
        argv = ["x", "--root", self.tmp, "--fetch", DATA, *extra]
        old, sys.argv = sys.argv, argv
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                code = adv.main()
        finally:
            sys.argv = old
        return code, buf.getvalue()

    def test_affected_exits_1_and_second_page_flows(self):
        code, text = self.run_main([GO_ROW])
        self.assertEqual(code, 1)
        self.assertIn("AFFECTED", text)
        self.assertIn("GHSA-75jg-4r3c-pwmg", text)
        # page2 has 4 more notices than page1's 6.
        self.assertIn("10 notices", text)

    def test_not_affected_exits_0(self):
        row = {"repo": "test/not-affected", "eco": "go",
               "package": "github.com/libp2p/go-libp2p",
               "req": GO_ROW["req"]}
        code, text = self.run_main([row])
        self.assertEqual(code, 0)
        self.assertIn("notices", text)
        self.assertNotIn("AFFECTED", text)

    def test_empty_package_is_cannot_tell_and_strict(self):
        row = {"repo": "test/empty-package", "eco": "go",
               "package": "github.com/libp2p/go-libp2p",
               "req": GO_ROW["req"]}
        code, text = self.run_main([row])
        self.assertEqual(code, 0)
        self.assertIn("cannot tell", text)
        self.assertIn("GHSA-rfjw-28mx-5937", text)
        code, _t = self.run_main([row], "--strict")
        self.assertEqual(code, 1)

    def test_ignored_notice_stays_quiet(self):
        os.makedirs(os.path.join(self.tmp, "tools"))
        with open(os.path.join(self.tmp, adv.IGNORE), "w") as f:
            f.write(json.dumps({"ghsa_id": "GHSA-75jg-4r3c-pwmg",
                                "reason": "judged, mitigated by the floor",
                                "date": "2026-12-25"}) + "\n")
        code, text = self.run_main([GO_ROW])
        self.assertIn("ignored:", text)
        # Other notices of the same page still hit us, so still 1.
        self.assertEqual(code, 1)

    def test_missing_page_is_error_not_pass(self):
        row = {"repo": "test/no-such-repo", "eco": "go",
               "package": "x", "req": GO_ROW["req"]}
        code, text = self.run_main([row])
        self.assertEqual(code, 2)
        self.assertIn("ERROR", text)


if __name__ == "__main__":
    unittest.main()
