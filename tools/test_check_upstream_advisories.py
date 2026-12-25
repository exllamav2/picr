"""Unit tests for tools/check_upstream_advisories.py. No network."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_upstream_advisories as m  # noqa: E402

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


class TestIgnoreFile(unittest.TestCase):
    def setUp(self):
        self.n = notice([vuln("github.com/libp2p/go-libp2p", ">= 0.42.0")], ghsa="GHSA-3w36")

    def test_fixed_in_rearmed_by_downgrade(self):
        o = ours(go={"github.com/libp2p/go-libp2p": {V520}})
        rules = {"GHSA-3w36": {"ghsa_id": "GHSA-3w36", "date": "2026-12-25",
                             "reason": "fixed upstream", "fixed_in": "0.54.0"}}
        self.assertFalse(m.ignored(o, self.n, rules))  # 0.52.0 < 0.54.0: still loud
        o2 = ours(go={"github.com/libp2p/go-libp2p": {(0, 55, 0)}})
        self.assertTrue(m.ignored(o2, self.n, rules))

    def test_not_used_quiet(self):
        rules = {"GHSA-3w36": {"ghsa_id": "GHSA-3w36", "date": "2026-12-25",
                             "reason": "test only", "not_used": True}}
        self.assertTrue(m.ignored(ours(), self.n, rules))

    def test_fixed_in_with_name_when_notice_names_nothing(self):
        # GHSA-rfjw style: range '<= 0.54.0' but package name/eco empty.
        n = notice([vuln("", "<= 0.54.0", eco="")], ghsa="GHSA-rfjw")
        rules = {"GHSA-rfjw": {"ghsa_id": "GHSA-rfjw", "fixed_in": "0.55.0",
                               "name": "github.com/libp2p/go-libp2p", "eco": "go"}}
        o55 = ours(go={"github.com/libp2p/go-libp2p": {(0, 55, 0)}})
        self.assertTrue(m.ignored(o55, n, rules))
        o52 = ours(go={"github.com/libp2p/go-libp2p": {V520}})
        self.assertFalse(m.ignored(o52, n, rules))

    def test_uncomparable_fixed_in_stays_loud(self):
        rules = {"GHSA-3w36": {"ghsa_id": "GHSA-3w36", "fixed_in": "1.0.0",
                               "name": "we-do-not-carry-this", "eco": "go"}}
        self.assertFalse(m.ignored(ours(), self.n, rules))
        # and without a name field, when the notice has no matchable entry
        n = notice([vuln("", "< 1.0", eco="")], ghsa="GHSA-3w36")
        rules2 = {"GHSA-3w36": {"ghsa_id": "GHSA-3w36", "fixed_in": "1.0.0"}}
        self.assertFalse(m.ignored(ours(), n, rules2))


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
            self.assertEqual(m.check(Path("/nonexistent"), False, None, Path(td)), 2)

    def test_strict_and_lenient_exit(self):
        with tempfile.TemporaryDirectory() as td:
            for repo in m.REPOS:
                (Path(td) / f"{repo.replace('/', '_')}.json").write_text(
                    json.dumps([notice([vuln("brand-new-name", "< 1.0", eco="go")])])
                )
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.check(Path("/nonexistent"), False, None, Path(td)), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.check(Path("/nonexistent"), True, None, Path(td)), 1)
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


class TestPlantedFaults(unittest.TestCase):
    """One load-bearing rule out at a time: a test must fail each time."""

    def setUp(self):
        self.o = ours(go={"github.com/quic-go/quic-go": {(0, 60, 0)}})

    def test_union_rule_removed_misses_second_alternative(self):
        # '<0.5.16, >=0.6.0 <0.6.3': judging only the FIRST alternative
        # must turn the 0.6.1 hit into a miss.
        self.assertEqual(m.judge_version("< 0.5.16, >= 0.6.0 < 0.6.3", [], (0, 6, 1)), "affected")
        alts = m.parse_range("< 0.5.16, >= 0.6.0 < 0.6.3")
        first_only = all(m._cmp(op, b, (0, 6, 1)) for op, b in alts[0])
        self.assertFalse(first_only)

    def test_alias_table_removed_loses_match(self):
        n = notice([vuln("quic-go", "<= 0.60.0")])
        self.assertEqual(m.judge_notice(self.o, n)[0], "affected")
        with mock.patch.object(m, "ALIASES", {}):
            self.assertEqual(m.judge_notice(self.o, n)[0], "cannot tell")

    def test_fixed_in_removed_hides_downgrade(self):
        n = notice([vuln("github.com/libp2p/go-libp2p", ">= 0.42.0")], ghsa="GHSA-3w36")
        o = ours(go={"github.com/libp2p/go-libp2p": {V520}})
        rules = {"GHSA-3w36": {"fixed_in": "0.54.0", "date": "d", "reason": "r"}}
        self.assertFalse(m.ignored(o, n, rules))
        broken = rules | {"GHSA-3w36": {"ghsa_id": "GHSA-3w36", "not_used": True}}
        self.assertTrue(m.ignored(o, n, broken))


if __name__ == "__main__":
    unittest.main()
