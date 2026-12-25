"""Unit tests for tools/check_upstream_advisories.py. No network."""

import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_upstream_advisories as m  # noqa: E402

# All 84 notices that the nine projects had published on 25 December 2026, with
# the fields that the tool reads.
TD = Path(__file__).resolve().parent / "testdata" / "advisories"


def ours(go=None, rust=None, npm=None, pip=None):
    return {
        "go": go or {},
        "rust": rust or {},
        "npm": npm or {},
        "pip": pip or {},
    }


def notice(vulns, ghsa="GHSA-xxxx-yyyy-zzzz"):
    return {
        "ghsa_id": ghsa,
        "html_url": f"https://github.com/advisories/{ghsa}",
        "severity": "high",
        "vulnerabilities": vulns,
    }


def vuln(name, rng, eco="go", patched=""):
    return {
        "package": {"ecosystem": eco, "name": name},
        "vulnerable_version_range": rng,
        "patched_versions": patched,
    }


V520 = (0, 52, 0)


class TestRanges(unittest.TestCase):
    """Every real spelling in the published data, inside + outside."""

    def assert_in_out(self, rng, inside, outside, patched=""):
        p = m.parse_patched(patched)
        self.assertEqual(m.judge_version(rng, p, inside), "affected", rng)
        self.assertEqual(m.judge_version(rng, p, outside), "ok", rng)

    def test_real_spellings(self):
        self.assert_in_out("<=v0.9.0", (0, 9, 0), (0, 9, 1))
        self.assert_in_out("=< 0.56.0", (0, 56, 0), (0, 57, 0))
        self.assert_in_out("≤ 16.2.4", (16, 2, 4), (16, 2, 5))
        self.assert_in_out("v0.3.0 - v0.9.0", (0, 5, 0), (0, 9, 1))
        self.assert_in_out("0.11.0 - 0.11.6", (0, 11, 3), (0, 11, 7))
        self.assert_in_out("0.23.44,0.23.45", (0, 23, 45), (0, 23, 46))
        self.assert_in_out("0.11.17", (0, 11, 17), (0, 11, 18))
        self.assert_in_out("0.20", (0, 20, 7), (0, 21, 0))
        self.assert_in_out("< 0.27.8, < 0.28.2, and < 0.29.1", (0, 28, 1), (0, 30, 0))
        self.assert_in_out("v0.40.0, <= v0.39.3, <= v0.38.1", (0, 38, 0), (0, 40, 1))
        self.assert_in_out("v0.37.0, v0.37.1, v0.37.2", (0, 37, 1), (0, 37, 3))
        self.assert_in_out("< 0.5.16, >= 0.6.0 < 0.6.3", (0, 6, 1), (0, 6, 5))
        self.assert_in_out("< 0.5.16, >= 0.6.0 < 0.6.3", (0, 5, 1), (0, 7, 0))
        self.assert_in_out("< 0.23.46, > 0.24.0-dev.1", (0, 23, 40), (0, 23, 46))
        self.assert_in_out("<1.8.0", (1, 7, 9), (1, 8, 0))
        self.assert_in_out(">= 0.9.10, < 1.5.0", (0, 9, 20), (1, 5, 0))
        self.assert_in_out(">= v0.23.0, <= v0.52.0", V520, (0, 53, 0))
        self.assert_in_out(">v0.3.0", (0, 4, 0), (0, 3, 0))
        self.assert_in_out("= v0.50.0", (0, 50, 0), (0, 50, 1))

    def test_unparsable_is_cannot_tell(self):
        for rng in ("<= 0fa84352fd71ee0a32c0348ef776f4398e336230", "", "> weasel", None):
            self.assertEqual(m.judge_version(rng, [], V520), "cannot tell", repr(rng))

    def test_patched_above(self):
        # GHSA-465w-v9q3-7j98: in the range but >= largest patched = fixed.
        self.assertEqual(m.judge_version("> 0.7.0", m.parse_patched(">= 0.11.18"), (0, 12, 0)), "ok")
        self.assertEqual(m.judge_version("> 0.7.0", m.parse_patched(">= 0.11.18"), (0, 8, 0)), "affected")

    def test_one_of_several_fixes_is_not_enough(self):
        # GHSA-47m2-4cr7-mhcw: three release lines have a fix, 0.50 has none.
        patched = m.parse_patched("v0.49.1, v0.54.1, v0.55.0")
        self.assertEqual(m.judge_version("<= v0.54.0", patched, (0, 50, 0)), "affected")
        self.assertEqual(m.judge_version("<= v0.54.0", patched, (0, 54, 1)), "ok")

    def test_patched_below_cannot_tell(self):
        # outside the range but below the smallest patched = cannot tell.
        self.assertEqual(m.judge_version("< 0.49.4", m.parse_patched("0.49.5"), (0, 49, 4)), "cannot tell")
        self.assertEqual(m.judge_version("< 0.49.4", m.parse_patched("0.49.5"), (0, 49, 5)), "ok")


class TestNamesAndNotices(unittest.TestCase):
    def test_every_entry_seen(self):
        # 4 entries like GHSA-6g7w-8wpp-frhj: only the last one matches.
        n = notice([
            vuln("rustls", "= 0.20.0", eco="rust"),
            vuln("rustls", "= 0.21.0", eco="rust"),
            vuln("rustls", "= 0.22.0", eco="rust"),
            vuln("rustls", "<= 0.23.4", eco="rust"),
        ])
        mark, _ = m.judge_notice(ours(rust={"rustls": {(0, 23, 0)}}), n)
        self.assertEqual(mark, "affected")

    def test_empty_vulnerabilities(self):
        self.assertEqual(m.judge_notice(ours(), notice([]))[0], "cannot tell")
        self.assertEqual(m.judge_notice(ours(), notice(None))[0], "cannot tell")

    def test_empty_name_and_eco(self):
        n = notice([vuln("", "< 1.0", eco=""), vuln("never-heard", "< 1.0", eco="composer")])
        self.assertEqual(m.judge_notice(ours(npm={"libp2p": {(3, 0, 0)}}), n)[0], "cannot tell")

    def test_named_package_with_empty_eco(self):
        # 'aiortc/aioquic' without an ecosystem resolves to pip:aioquic.
        o = ours(pip={"aioquic": {(1, 9, 3)}})
        n = notice([vuln("aiortc/aioquic", "<= 1.9.3", eco="")])
        self.assertEqual(m.judge_notice(o, n)[0], "affected")

    def test_whitelisted_name_with_empty_eco(self):
        n = notice([vuln("libp2p-gossipsub", "< 1.0", eco="")])
        self.assertEqual(m.judge_notice(ours(), n)[0], "not used")

    def test_unknown_name_cannot_tell_but_whitelist_quiet(self):
        o = ours(go={"github.com/libp2p/go-libp2p": {V520}})
        n = notice([vuln("libp2p-webrtc-star", "< 1.0")])
        self.assertEqual(m.judge_notice(o, n)[0], "cannot tell")
        for name in ("go-libp2p-pubsub", "@libp2p/gossipsub", "@libp2p/webrtc"):
            nn = notice([vuln(name, "< 99.0")])
            self.assertEqual(m.judge_notice(o, nn)[0], "not used", name)

    def test_a_name_on_the_list_of_unused_ones_counts_once_we_have_it(self):
        n = notice([vuln("@libp2p/webrtc", "< 6.0.28", eco="npm")])
        self.assertEqual(m.judge_notice(ours(), n)[0], "not used")
        self.assertEqual(m.judge_notice(ours(npm={"@libp2p/webrtc": {(6, 0, 27)}}), n)[0], "affected")
        self.assertEqual(m.judge_notice(ours(npm={"@libp2p/webrtc": {(6, 0, 28)}}), n)[0], "ok")

    def test_aliases_and_url_and_submodule(self):
        o = ours(
            go={
                "github.com/libp2p/go-libp2p": {V520},
                "github.com/quic-go/quic-go": {(0, 60, 0)},
                "github.com/quic-go/webtransport-go": {(0, 10, 0)},
            },
            npm={"libp2p": {(3, 0, 0)}},
            pip={"aioquic": {(1, 9, 3)}},
        )
        cases = [
            (vuln("go-libp2p", "<= 0.52.0"), "affected"),
            (vuln("quic-go", "<= 0.60.0"), "affected"),
            (vuln("github.com/quic-go/quic-go/http3", "<= 0.60.0"), "affected"),
            (vuln("https://github.com/quic-go/webtransport-go", "<= 0.10.0"), "affected"),
            (vuln("js-libp2p", "<= 3.0.0", eco="npm"), "affected"),
            (vuln("aiortc/aioquic", "<= 1.9.3", eco="pip"), "affected"),
            (vuln("quic-go", "> 0.99.0"), "ok"),  # matched name, range above ours
        ]
        for v, want in cases:
            self.assertEqual(m.judge_notice(o, notice([v]))[0], want, v["package"]["name"])

    def test_ecosystems_stay_apart(self):
        # 'libp2p' exists on npm and crates; a rust notice must not hit npm's.
        o = ours(npm={"libp2p": {(1, 0, 0)}}, rust={"libp2p": {(0, 57, 1)}})
        n = notice([vuln("libp2p", "<= 0.57.0", eco="rust")])
        self.assertEqual(m.judge_notice(o, n)[0], "ok")
        n = notice([vuln("libp2p", "<= 0.57.1", eco="rust")])
        self.assertEqual(m.judge_notice(o, n)[0], "affected")

    def test_all_versions_of_a_package(self):
        o = ours(npm={"libp2p": {(3, 0, 0), (3, 1, 0)}})
        n = notice([vuln("libp2p", "= 3.1.0", eco="npm")])
        self.assertEqual(m.judge_notice(o, n)[0], "affected")

    def test_real_quinn_proto(self):
        # The 12 quinn-proto notices must hit our locked quinn-proto, not quinn.
        data = json.loads((TD / "quinn-rs_quinn.json").read_text())
        hits = []
        for a in data:
            mark, detail = m.judge_notice(
                ours(rust={"quinn": {(0, 11, 12)}, "quinn-proto": {(0, 11, 12)}, "quinn-udp": {(0, 5, 16)}}),
                a,
            )
            if mark == "affected":
                hits.append((a["ghsa_id"], detail))
        self.assertTrue(any("quinn-proto" in d for _, d in hits), hits)


class TestJudgedNotices(unittest.TestCase):
    GO = "github.com/libp2p/go-libp2p"

    def rule(self, **fields):
        return {"GHSA-1": {"ghsa_id": "GHSA-1", "date": "2026-12-25", "reason": "r", **fields}}

    def test_fixed_in_ends_with_a_downgrade(self):
        n = notice([vuln(self.GO, ">= 0.42.0")], ghsa="GHSA-1")
        rules = self.rule(fixed_in="0.54.0")
        for version, quiet in (((0, 53, 9), False), ((0, 54, 0), True), ((0, 55, 0), True)):
            self.assertEqual(m.ignored(ours(go={self.GO: {version}}), n, rules), quiet, version)
        # One old version of the package beside a new one is enough.
        self.assertFalse(m.ignored(ours(go={self.GO: {V520, (0, 55, 0)}}), n, rules))

    def test_not_used_ends_when_we_have_the_package(self):
        n = notice([vuln("left-pad", "< 1.0", eco="npm")], ghsa="GHSA-1")
        rules = self.rule(not_used=True)
        self.assertTrue(m.ignored(ours(), n, rules))
        self.assertFalse(m.ignored(ours(npm={"left-pad": {(0, 9, 0)}}), n, rules))

    def test_the_entry_names_the_package_when_the_notice_does_not(self):
        n = notice([vuln("", "<= 0.54.0", eco="")], ghsa="GHSA-1")
        rules = self.rule(fixed_in="0.55.0", name=self.GO, eco="go")
        self.assertTrue(m.ignored(ours(go={self.GO: {(0, 55, 0)}}), n, rules))
        self.assertFalse(m.ignored(ours(go={self.GO: {V520}}), n, rules))

    def test_what_cannot_be_compared_stays_loud(self):
        n = notice([vuln("", "< 1.0", eco="")], ghsa="GHSA-1")
        self.assertFalse(m.ignored(ours(), n, self.rule(fixed_in="1.0.0")))
        self.assertFalse(m.ignored(ours(), n, self.rule(fixed_in="1.0.0", name="nobody-has-this", eco="go")))
        self.assertFalse(m.ignored(ours(), notice([], ghsa="GHSA-2"), self.rule(not_used=True)))

    def test_an_incomplete_line_is_an_error(self):
        full = self.rule(fixed_in="1.0.0")["GHSA-1"]
        wrong = [
            "not json",
            "[]",
            json.dumps({k: v for k, v in full.items() if k != "reason"}),
            json.dumps({k: v for k, v in full.items() if k != "fixed_in"}),
            json.dumps(full | {"not_used": True}),
            json.dumps(full | {"fixed_in": "soon"}),
            json.dumps(full | {"name": "libp2p"}),
            json.dumps(full | {"name": "libp2p", "eco": "cargo"}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ignore"
            path.write_text("# a comment\n\n" + json.dumps(full) + "\n")
            self.assertEqual(m.load_ignore(path), {"GHSA-1": full})
            for line in wrong:
                path.write_text(line + "\n")
                with self.assertRaises(m.ReadError, msg=line):
                    m.load_ignore(path)


class TestOurFiles(unittest.TestCase):
    FILES = (
        "impl/Cargo.lock",
        "impl/picr-js/package-lock.json",
        "impl/picr-libp2p-go/go.mod",
        "impl/picr-libp2p-js/package-lock.json",
        "impl/picr-libp2p-py/pyproject.toml",
        "impl/picr-libp2p-rs/Cargo.lock",
        "tools/interop/browser/package-lock.json",
    )

    def tree(self):
        """A copy of the files that the tool reads."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in self.FILES:
            path = Path(folder.name) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((m.ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
        return Path(folder.name)

    def run_check(self, root, notices=TD, strict=True):
        out = io.StringIO()
        with redirect_stdout(out):
            code = m.check(root, strict, m.IGNORE, notices)
        return code, out.getvalue()

    def test_every_file_is_read(self):
        got = m.load_ours(m.ROOT)
        for eco, name in (
            ("go", "github.com/libp2p/go-libp2p"),
            ("go", "github.com/quic-go/webtransport-go"),
            ("rust", "quinn-proto"),
            ("rust", "libp2p-quic"),
            ("npm", "@libp2p/yamux"),
            ("npm", "@libp2p/webtransport"),
            ("pip", "libp2p"),
            ("pip", "aioquic"),
        ):
            self.assertIn(name, got[eco])

    def test_a_missing_or_empty_file_is_an_error(self):
        for name in self.FILES:
            for text in (None, "", "{}", '{"packages": {}}'):
                root = self.tree()
                if text is None:
                    (root / name).unlink()
                else:
                    (root / name).write_text(text)
                code, out = self.run_check(root)
                self.assertEqual(code, 2, f"{name} with {text!r}")
                self.assertIn(name, out)

    def test_a_notice_for_a_later_allowed_release(self):
        # The extra allows aioquic below 1.11 and pip installs the newest one.
        # A notice for 1.10 alone, with no patched version yet, is about us.
        self.assertEqual(m.load_ours(m.ROOT)["upper"], {
            ("pip", "aioquic"): ("<", (1, 11)),
            ("pip", "setuptools"): ("<", (float("inf"),)),
        })
        with tempfile.TemporaryDirectory() as folder:
            for path in TD.glob("*.json"):
                (Path(folder) / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
            planted = notice([vuln("aioquic", ">= 1.10.0", eco="pip")])
            (Path(folder) / "aiortc_aioquic.json").write_text(json.dumps([planted]))
            code, out = self.run_check(m.ROOT, Path(folder), strict=False)
        self.assertEqual(code, 1, out)
        self.assertIn("AFFECTED     GHSA-xxxx-yyyy-zzzz", out)
        self.assertIn("1.9.3 or a later release that pyproject.toml allows", out)

    def test_the_allowed_range(self):
        ours_193 = (1, 9, 3)
        for rng, patched, mark in (
            (">= 1.10.0", "", "affected"),
            ("= 1.10.0", "", "affected"),
            ("> 1.10.0", "", "affected"),
            (">= 1.10.0, < 1.10.1", "1.10.1", "affected"),
            ("< 1.9.0", "1.9.0", "ok"),
            (">= 1.11", "", "ok"),
            (">= 1.9.0, < 1.9.3", "1.9.3", "ok"),
            ("> 1.9.2, < 1.9.3", "", "ok"),
        ):
            got = m.judge_version(rng, m.parse_patched(patched), ours_193, ("<", (1, 11)))
            self.assertEqual(got, mark, (rng, patched))
        self.assertEqual(m.judge_version("> 1.10.0", [], ours_193, ("<=", (1, 10, 0))), "ok")
        self.assertEqual(m.judge_version(">= 1.10.0", [], ours_193, ("<=", (1, 10, 0))), "affected")

    def test_a_pre_release_of_ours_is_compared(self):
        for text, version in (("0.24.0-dev.1", (0, 24, 0)), ("v2.0.0+incompatible", (2, 0, 0)), ("v0.52.0", V520)):
            self.assertEqual(m.our_version(text), version)

    def test_no_recorded_notice_is_open_for_this_tree(self):
        code, out = self.run_check(m.ROOT)
        self.assertEqual(code, 0, out)

    def test_the_old_go_libp2p_is_affected(self):
        root = self.tree()
        path = root / "impl/picr-libp2p-go/go.mod"
        path.write_text(re.sub(r"(libp2p/go-libp2p) v\S+", r"\1 v0.52.0", path.read_text()))
        code, out = self.run_check(root, strict=False)
        self.assertEqual(code, 1)
        for ghsa in ("GHSA-75jg-4r3c-pwmg", "GHSA-3w36-v2mx-qw5j", "GHSA-rwqr-wxww-rrx5"):
            self.assertIn(f"AFFECTED     {ghsa}", out)

    def test_a_page_that_cannot_be_read_hides_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            for path in TD.glob("*.json"):
                (Path(folder) / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
            (Path(folder) / "libp2p_go-libp2p.json").write_text("<html>")
            (Path(folder) / "rustls_rustls.json").write_text(json.dumps([notice([vuln("rustls", ">= 0.1", eco="rust")])]))
            code, out = self.run_check(m.ROOT, Path(folder))
        self.assertEqual(code, 2)
        self.assertIn("ERROR libp2p/go-libp2p", out)
        self.assertIn("AFFECTED     GHSA-xxxx-yyyy-zzzz", out)


class TestCheckEndToEnd(unittest.TestCase):
    def test_fixture_repo_affected(self):
        o = ours(go={"github.com/libp2p/go-libp2p": {V520}})
        data = json.loads((TD / "libp2p_go-libp2p.json").read_text())
        marks = {a["ghsa_id"]: m.judge_notice(o, a)[0] for a in data}
        self.assertEqual(marks["GHSA-75jg-4r3c-pwmg"], "affected")  # <=v0.52.0
        self.assertEqual(marks["GHSA-3w36-v2mx-qw5j"], "affected")  # >=0.42.0

    def test_empty_list_is_error(self):
        with tempfile.TemporaryDirectory() as td:
            for repo in m.REPOS:
                (Path(td) / f"{repo.replace('/', '_')}.json").write_text("[]")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(m.check(m.ROOT, False, None, Path(td)), 2)

    def test_strict_and_lenient_exit(self):
        with tempfile.TemporaryDirectory() as td:
            for repo in m.REPOS:
                (Path(td) / f"{repo.replace('/', '_')}.json").write_text(
                    json.dumps([notice([vuln("brand-new-name", "< 1.0", eco="go")])])
                )
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.check(m.ROOT, False, None, Path(td)), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.check(m.ROOT, True, None, Path(td)), 1)
            self.assertIn("brand-new-name", buf.getvalue())

    def test_pagination_via_monkeypatched_page(self):
        first = m.API.format(repo="x/y")
        pages = {
            first: ('[{"ghsa_id":"a","vulnerabilities":[]}]',
                    {"Link": '<u2>; rel="next"'}),
            "u2": ('[{"ghsa_id":"b","vulnerabilities":[]}]', {}),
        }
        with mock.patch.object(m, "_page", side_effect=lambda u: pages[u]):
            got = m.fetch("x/y", None)
        self.assertEqual([g["ghsa_id"] for g in got], ["a", "b"])

    def test_an_answer_without_notices_is_an_error(self):
        for body in ("[]", '{"message": "Not Found"}', "<html>"):
            with mock.patch.object(m, "_page", return_value=(body, {})):
                with self.assertRaises(m.ReadError, msg=body):
                    m.fetch("x/y", None)


if __name__ == "__main__":
    unittest.main()
