#!/usr/bin/env python3
"""Check published upstream security notices against our dependency versions.

usage: check_upstream_advisories.py [--root REPO] [--strict]
                                   [--ignore FILE] [--fetch DIR]

Reads https://api.github.com/repos/<repo>/security-advisories?state=published
for every repository whose packages this repository depends on, and judges
each notice against every package name and version in our lock files. For
Python it judges every version that pyproject.toml allows, because pip installs
the newest of them. Results: "affected" (exit 1), "not affected", and "cannot
tell" (printed, exit 0;
with --strict exit 1). A page or a lock file that cannot be read is an error
(exit 2), because silence must not look like good news. A notice listed in
the ignore file stays quiet: "fixed_in" only while every version of ours is at
or above it, "not_used" only while none of our files has the package.

Exit codes: 0 all clear, 1 affected (or cannot-tell under --strict), 2 error.
With --fetch DIR the API answers come from <DIR>/<owner>_<repo>.json.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

API = "https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100"
ROOT = Path(__file__).resolve().parent.parent
IGNORE = ROOT / "tools" / "upstream_advisories.ignore"

# The nine repositories whose packages this repository depends on.
REPOS = [
    "libp2p/go-libp2p",
    "quic-go/quic-go",
    "quic-go/webtransport-go",
    "libp2p/rust-libp2p",
    "quinn-rs/quinn",
    "rustls/rustls",
    "libp2p/js-libp2p",
    "libp2p/py-libp2p",
    "aiortc/aioquic",
]

# Advisory package names that mean a package we do not carry: "not used".
# Any other name we cannot find is "cannot tell", so a new name comes up once.
KNOWN_UNUSED = {
    "go-libp2p-pubsub",
    "libp2p-gossipsub",
    "libp2p-rendezvous",
    "@libp2p/gossipsub",
    "@libp2p/floodsub",
    "@libp2p/kad-dht",
    "@libp2p/webrtc",
}

# Other spellings an advisory uses for a name in our files.
ALIASES = {
    ("go", "go-libp2p"): "github.com/libp2p/go-libp2p",
    ("go", "quic-go"): "github.com/quic-go/quic-go",
    ("npm", "js-libp2p"): "libp2p",
    ("pip", "aiortc/aioquic"): "aioquic",
}

# Name-only spellings for notices that carry no ecosystem.
FLAT_ALIASES = {"aiortc/aioquic": "aioquic"}

ECOS = {"go", "rust", "npm", "pip"}
VNUM = r"v?\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"


def parse_version(text):
    """'v0.52.0' or '0.52.0' or '0.20' -> tuple of ints. None if not plain."""
    m = re.fullmatch(rf"{VNUM}", text.strip())
    if not m or "-" in text.strip().lstrip("v"):
        return None
    return tuple(int(p) for p in text.strip().lstrip("v").split("."))


def our_version(text):
    """A version from one of our files. A pre-release, or the pseudo-version
    of a Go module, counts as its release: '0.24.0-dev.1' -> (0, 24, 0)."""
    m = re.match(r"v?(\d+(?:\.\d+){0,3})", text.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _padded(v, n):
    return tuple(v) + (0,) * max(0, n - len(v))


def _cmp(op, bound, v):
    """Compare version v against one comparator. '=' is prefix equality."""
    if op in ("=", "=="):
        return _padded(v, len(bound))[: len(bound)] == tuple(bound)
    n = max(len(bound), len(v))
    a, b = _padded(v, n), _padded(tuple(bound), n)
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    return a >= b


_OP_RE = re.compile(r"\s*(=<|=>|≤|≥|<=|>=|==|<|>|=)\s*")


def parse_range(text):
    """Parse a vulnerable_version_range into a list of alternatives.

    A lower bound followed directly by an upper bound is one interval;
    every other term is its own alternative; a version is in the range
    when one alternative holds. Returns None when any part is unparsable.
    """
    terms = []
    for piece in re.split(r",|\band\b", text or ""):
        piece = piece.strip()
        if not piece:
            continue
        m = re.fullmatch(rf"({VNUM})\s*-\s*({VNUM})", piece)
        if m:
            terms += [
                (">=", parse_version(m.group(1).split("-")[0])),
                ("<=", parse_version(m.group(2).split("-")[0])),
            ]
            continue
        pos = 0
        while pos < len(piece):
            om = _OP_RE.match(piece, pos)
            if om:
                op = {"=<": "<=", "≤": "<=", "≥": ">=", "=>": ">="}.get(om.group(1), om.group(1))
                pos = om.end()
            else:
                op = "="
            vm = re.match(VNUM, piece[pos:])
            if not vm:
                return None
            terms.append((op, parse_version(vm.group(0).split("-")[0])))
            pos += vm.end()
    if not terms:
        return None
    alts, i = [], 0
    while i < len(terms):
        op = terms[i][0]
        if op in (">", ">=") and i + 1 < len(terms) and terms[i + 1][0] in ("<", "<="):
            alts.append([terms[i], terms[i + 1]])
            i += 2
        else:
            alts.append([terms[i]])
            i += 1
    return alts


def parse_patched(text):
    """patched_versions string -> list of version tuples ([] when unusable)."""
    if not text or text.strip().lower() == "none":
        return []
    return [v for v in (parse_version(p) for p in re.split(r"[,\s]+", re.sub(r"[<>=≤≥]", " ", text))) if v]


class ReadError(Exception):
    pass


def _page(url):
    req = urllib.request.Request(url, headers={"User-Agent": "security-notice-check"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise ReadError(f"rate limit or forbidden: HTTP {e.code} for {url}") from e
        raise ReadError(f"HTTP {e.code} for {url}") from e
    except OSError as e:
        raise ReadError(f"cannot reach api.github.com: {e}") from e


def fetch(repo, fetch_dir):
    """All published notices for one repository; every page; errors raise."""
    if fetch_dir:
        p = Path(fetch_dir) / f"{repo.replace('/', '_')}.json"
        try:
            data = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError) as e:
            raise ReadError(f"{p}: {e}") from e
        if not data:
            raise ReadError("no notice at all, which is not likely")
        return data
    out, url = [], API.format(repo=repo)
    while url:
        body, hdrs = _page(url)
        try:
            page = json.loads(body)
        except json.JSONDecodeError as e:
            raise ReadError("the answer is not JSON") from e
        if not isinstance(page, list):
            raise ReadError(f"the answer is not a list: {page!r:.200}")
        out.extend(page)
        url = None
        for part in (hdrs.get("Link") or "").split(","):
            m = re.search(r'<([^>]+)>;\s*rel="next"', part)
            if m:
                url = m.group(1)
    if not out:
        raise ReadError("no notice at all, which is not likely")
    return out


def load_ours(root):
    """Every package that our files name -> {eco: {name: set(version tuples)}}.

    A file that is missing, or that names no package, is an error: its
    packages would otherwise drop out of the check without a word.
    """
    ours = {e: {} for e in ECOS}
    # (eco, name) -> ("<" or "<=", version) for a range of allowed versions
    upper = ours["upper"] = {}

    def read(path, eco, packages):
        try:
            found = packages((root / path).read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise ReadError(f"{path}: {e!r}") from e
        if not found:
            raise ReadError(f"{path}: names no package")
        for name, version in found:
            parsed = our_version(version)
            if parsed is None:
                raise ReadError(f"{path}: strange version of {name}: {version}")
            ours[eco].setdefault(name, set()).add(parsed)

    def go_mod(text):
        return re.findall(r"^(?:require)?[ \t]+([\w./~+-]+) (v\d\S*)", text, re.M)

    def cargo_lock(text):
        return re.findall(r'^name = "([^"]+)"\nversion = "([^"]+)"', text, re.M)

    def npm_lock(text):
        return [
            (key.rsplit("node_modules/", 1)[1], entry["version"])
            for key, entry in json.loads(text)["packages"].items()
            if "node_modules/" in key and "version" in entry
        ]

    def pyproject(text):
        found = []
        for name, op, version, rest in re.findall(
                r'"([A-Za-z0-9_.-]+)\s*(==|>=|~=)\s*([0-9][0-9.]*)([^";]*)', text):
            found.append((name, version))
            end = re.search(r"(<=?)\s*([0-9][0-9.]*)", rest)
            if end:
                upper["pip", name] = (end[1], parse_version(end[2]))
            elif op == "~=":
                parts = parse_version(version)
                upper["pip", name] = ("<", parts[:-2] + (parts[-2] + 1,))
            elif op == ">=":
                upper["pip", name] = ("<", (float("inf"),))
        return found

    read("impl/picr-libp2p-go/go.mod", "go", go_mod)
    read("impl/Cargo.lock", "rust", cargo_lock)
    read("impl/picr-libp2p-rs/Cargo.lock", "rust", cargo_lock)
    read("impl/picr-js/package-lock.json", "npm", npm_lock)
    read("impl/picr-libp2p-js/package-lock.json", "npm", npm_lock)
    read("tools/interop/browser/package-lock.json", "npm", npm_lock)
    read("impl/picr-libp2p-py/pyproject.toml", "pip", pyproject)
    return ours


def norm_name(ours, eco, raw):
    """Normalise an advisory package name to a name in our files."""
    n = re.sub(r"^https?://", "", raw.strip())
    n = ALIASES.get((eco, n), n)
    if eco == "go":
        mods = [m for m in ours["go"] if n == m or n.startswith(m + "/")]
        if mods:
            n = max(mods, key=len)
    return n


def _allows_affected(alts, patched, lowest, upper):
    """Is a release from `lowest` up to `upper`, as ("<", version), in one of
    the alternatives and below the largest patched version?"""
    fixed = max((_padded(p, 4) for p in patched), default=None)
    # If any release is, then one of these is: the lowest allowed one, a bound
    # of the notice, or a release just above such a bound.
    for bound in [lowest] + [bound for alt in alts for _, bound in alt]:
        for w in (_padded(bound, 4), _padded(bound, 4) + (1,)):
            if (_cmp(">=", lowest, w) and _cmp(*upper, w)
                    and (fixed is None or _cmp("<", fixed, w))
                    and any(all(_cmp(op, b, w) for op, b in alt) for alt in alts)):
                return True
    return False


def judge_version(range_text, patched, v, upper=None):
    """One of our versions vs one range: affected / cannot_tell / ok. With
    `upper`, every release from that version up to there counts too."""
    alts = parse_range(range_text)
    if alts is None:
        return "cannot tell"
    if upper and _allows_affected(alts, patched, v, upper):
        return "affected"
    v4 = _padded(v, 4)
    if any(all(_cmp(op, b, v) for op, b in alt) for alt in alts):
        if patched and v4 >= max(_padded(p, 4) for p in patched):
            return "ok"  # in range but at or above the largest patched version
        return "affected"
    if patched and v4 < min(_padded(p, 4) for p in patched):
        return "cannot tell"  # outside range but below the smallest fix
    return "ok"


def judge_notice(ours, notice):
    """Verdict for one notice: (mark, detail). Worst mark over all entries."""
    vulns = notice.get("vulnerabilities") or []
    if not vulns:
        return "cannot tell", "no package data"
    marks, details = [], []
    for v in vulns:
        pkg = v.get("package") or {}
        eco, raw = (pkg.get("ecosystem") or "").strip(), (pkg.get("name") or "").strip()
        rng = v.get("vulnerable_version_range") or ""
        patched = parse_patched(v.get("patched_versions") or "")
        if raw in KNOWN_UNUSED and not any(raw in names for names in ours.values()):
            marks.append("not used")
            details.append(f"{eco}:{raw}")
            continue
        if not raw or eco not in ECOS:
            # No ecosystem we can place the name in: try the name in every
            # one of ours (e.g. 'aiortc/aioquic' with an empty ecosystem).
            n = re.sub(r"^https?://", "", raw.strip())
            n = FLAT_ALIASES.get(n, n)
            hits = [e for e in ECOS if n in ours[e]]
            if raw and hits:
                got = [
                    (e, v2, judge_version(rng, patched, v2, ours.get("upper", {}).get((e, n))))
                    for e in hits
                    for v2 in sorted(ours[e][n])
                ]
                if any(g == "affected" for _, _, g in got):
                    marks.append("affected")
                    details.append(f"{n} {rng!r} hits " + ", ".join(
                        f"{e}:{'.'.join(map(str, v2))}" for e, v2, g in got if g == "affected"))
                elif any(g == "cannot tell" for _, _, g in got):
                    marks.append("cannot tell")
                    details.append(f"{n} {rng!r} (patched {v.get('patched_versions')!r})")
                else:
                    marks.append("ok")
            else:
                marks.append("cannot tell")
                details.append(f"name {raw or '(empty)'!r} / eco {eco or '(empty)'!r}")
            continue
        name = norm_name(ours, eco, raw)
        ours_vs = ours[eco].get(name)
        if not ours_vs:
            marks.append("cannot tell")
            details.append(f"unknown name {eco}:{raw} range {rng!r}")
            continue
        upper = ours.get("upper", {}).get((eco, name))
        got = [(v2, judge_version(rng, patched, v2, upper)) for v2 in sorted(ours_vs)]
        if any(g == "affected" for _, g in got):
            hit = ", ".join(".".join(map(str, v2)) for v2, g in got if g == "affected")
            if upper:
                hit += " or a later release that pyproject.toml allows"
            marks.append("affected")
            details.append(f"{eco}:{name} {rng!r} hits {hit}")
        elif any(g == "cannot tell" for _, g in got):
            marks.append("cannot tell")
            details.append(f"{eco}:{name} {rng!r} (patched {v.get('patched_versions')!r})")
        else:
            marks.append("ok")
    for mark in ("affected", "cannot tell", "not used", "ok"):
        if mark in marks:
            return mark, "; ".join(details)
    return "ok", ""


def ignored(ours, notice, rules):
    """True when somebody has judged the notice and the judgement still holds.

    fixed_in: only while every version of ours is at or above it, so a
    downgrade makes the notice loud again. not_used: only while none of our
    files has the package. The package comes from the notice, or from "name"
    and "eco" of the entry when the notice names nothing that we can place.
    """
    entry = rules.get(notice.get("ghsa_id"))
    if not entry:
        return False
    if entry.get("name"):
        names = [(entry["eco"], entry["name"])]
    else:
        packages = [v.get("package") or {} for v in notice.get("vulnerabilities") or []]
        names = [
            (eco, norm_name(ours, eco, p.get("name") or ""))
            for p in packages
            for eco in ([p["ecosystem"]] if p.get("ecosystem") in ECOS else sorted(ECOS))
        ]
    versions = [version for eco, name in names for version in ours[eco].get(name, ())]
    if entry.get("not_used"):
        return not versions
    fixed = parse_version(entry["fixed_in"])
    return bool(versions) and all(_cmp(">=", fixed, version) for version in versions)


def load_ignore(path):
    """The judged notices. A line that says too little is an error."""
    rules = {}
    if not path or not Path(path).exists():
        return rules
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        try:
            entry = json.loads(line)
            complete = (
                all(entry[key] for key in ("ghsa_id", "date", "reason"))
                and (entry.get("not_used") is True) != (parse_version(entry.get("fixed_in", "")) is not None)
                and ("name" in entry) == (entry.get("eco") in ECOS)
            )
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise ReadError(f"{path}:{number}: {e!r}") from e
        if not complete:
            raise ReadError(f"{path}:{number}: needs ghsa_id, date, reason and one of fixed_in and not_used")
        rules[entry["ghsa_id"]] = entry
    return rules


def check(root, strict, ignore_path, fetch_dir):
    try:
        ours, rules = load_ours(root), load_ignore(ignore_path)
    except ReadError as e:
        print(f"ERROR {e}")
        return 2
    errors = flags = 0
    for repo in REPOS:
        try:
            notices = fetch(repo, fetch_dir)
        except ReadError as e:
            print(f"ERROR {repo}: {e}")
            errors += 1
            continue
        judged = [(notice, *judge_notice(ours, notice)) for notice in notices]
        left = [row for row in judged if row[1] not in ("ok", "not used")]
        loud = [row for row in left if not ignored(ours, row[0], rules)]
        by_hand = f", {len(left) - len(loud)} judged by hand" if len(left) > len(loud) else ""
        print(f"{repo}: {len(notices)} notices{by_hand}")
        for notice, mark, detail in loud:
            print(f"  {mark.upper():12} {notice.get('ghsa_id')} [{notice.get('severity', '?')}] {notice.get('html_url')}\n"
                  f"               {detail}")
            if strict or mark == "affected":
                flags += 1
    return 2 if errors else 1 if flags else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--strict", action="store_true", help="exit 1 also on 'cannot tell'")
    ap.add_argument("--ignore", type=Path, default=IGNORE)
    ap.add_argument("--fetch", type=Path, metavar="DIR", help="read API answers from DIR")
    a = ap.parse_args()
    sys.exit(check(a.root, a.strict, a.ignore, a.fetch))


if __name__ == "__main__":
    main()
