#!/usr/bin/env python3
"""Check published upstream security notices against our dependency versions.

usage: check_upstream_advisories.py [--root REPO] [--strict]
                                   [--ignore FILE] [--fetch DIR]

Reads https://api.github.com/repos/<repo>/security-advisories?state=published
for every repository whose packages this repository depends on, and judges
each notice against every package name and version we pin. Results:
"affected" (exit 1), "not affected", and "cannot tell" (printed, exit 0;
with --strict exit 1). Fetch failures are errors (exit 2). A notice listed
in the ignore file stays quiet: "fixed_in" only while every version of ours
is at or above it, "not_used" always.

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


class FetchError(Exception):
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
            raise FetchError(f"rate limit or forbidden: HTTP {e.code} for {url}") from e
        raise FetchError(f"HTTP {e.code} for {url}") from e
    except OSError as e:
        raise FetchError(f"cannot reach api.github.com: {e}") from e


def fetch(repo, fetch_dir):
    """All published notices for one repository; every page; errors raise."""
    if fetch_dir:
        p = Path(fetch_dir) / f"{repo.replace('/', '_')}.json"
        try:
            data = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError) as e:
            raise FetchError(f"fixture {p}: {e}") from e
        if not data:
            raise FetchError(f"{repo}: empty advisory list")
        return data
    out, url = [], API.format(repo=repo)
    while url:
        body, hdrs = _page(url)
        try:
            page = json.loads(body)
        except json.JSONDecodeError as e:
            raise FetchError(f"invalid JSON from api.github.com for {repo}") from e
        out.extend(page)
        url = None
        for part in (hdrs.get("Link") or "").split(","):
            m = re.search(r'<([^>]+)>;\s*rel="next"', part)
            if m:
                url = m.group(1)
    if not out:
        raise FetchError(f"{repo}: empty advisory list")
    return out


def load_ours(root):
    """Every package name we pin -> {eco: {name: set(version tuples)}}."""
    ours = {e: {} for e in ECOS}

    def add(eco, name, ver):
        if ver is not None:
            ours[eco].setdefault(name, set()).add(ver)

    gm = root / "impl/picr-libp2p-go/go.mod"
    if gm.exists():
        for m in re.finditer(r"^\s*([\w./~+-]+)\s+v(\d+\.\d+\.\d+[^\s]*)", gm.read_text(), re.M):
            add("go", m.group(1), parse_version(m.group(2)))
    for lock in (root / "impl/Cargo.lock", root / "impl/picr-libp2p-rs/Cargo.lock"):
        if lock.exists():
            for m in re.finditer(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', lock.read_text()):
                add("rust", m.group(1), parse_version(m.group(2)))
    for lock in (
        root / "impl/picr-libp2p-js/package-lock.json",
        root / "impl/picr-js/package-lock.json",
        root / "tools/interop/browser/package-lock.json",
    ):
        if not lock.exists():
            continue
        try:
            packages = json.loads(lock.read_text()).get("packages", {})
        except json.JSONDecodeError:
            continue
        for key, meta in packages.items():
            if "node_modules/" in key and isinstance(meta, dict):
                add("npm", key.rsplit("node_modules/", 1)[1], parse_version(meta.get("version", "")))
    pj = root / "impl/picr-libp2p-py/pyproject.toml"
    if pj.exists():
        for m in re.finditer(r'"([A-Za-z0-9_.-]+)\s*(==|>=|~=)\s*([0-9][0-9.]*)', pj.read_text()):
            add("pip", m.group(1), parse_version(m.group(3)))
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


def judge_version(range_text, patched, v):
    """One of our versions vs one range: affected / cannot_tell / ok."""
    alts = parse_range(range_text)
    if alts is None:
        return "cannot tell"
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
        if raw in KNOWN_UNUSED:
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
                    (e, v2, judge_version(rng, patched, v2))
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
            if name in KNOWN_UNUSED or raw in KNOWN_UNUSED:
                marks.append("not used")
                details.append(f"{eco}:{raw}")
            else:
                marks.append("cannot tell")
                details.append(f"unknown name {eco}:{raw} range {rng!r}")
            continue
        got = [(v2, judge_version(rng, patched, v2)) for v2 in sorted(ours_vs)]
        if any(g == "affected" for _, g in got):
            hit = ", ".join(".".join(map(str, v2)) for v2, g in got if g == "affected")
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
    """True when the notice's ghsa_id is judged in the ignore file.

    fixed_in: quiet only while every version of ours for the named package
    is at or above it (a downgrade makes the notice AFFECTED again). The
    package comes from the notice's own entries, or from optional "name"
    and "eco" fields when the notice names nothing. If no version of ours
    can be compared, the entry does not count and the notice stays loud.
    not_used: quiet unconditionally.
    """
    entry = rules.get(notice.get("ghsa_id"))
    if not entry:
        return False
    if entry.get("not_used"):
        return True
    fixed = parse_version(str(entry.get("fixed_in", "")))
    if fixed is None:
        return False
    pairs = []
    if entry.get("name"):
        ecos = [entry["eco"]] if entry.get("eco") in ECOS else sorted(ECOS)
        pairs = [(e, entry["name"]) for e in ecos]
    else:
        for v in notice.get("vulnerabilities") or []:
            pkg = v.get("package") or {}
            eco, raw = (pkg.get("ecosystem") or "").strip(), (pkg.get("name") or "").strip()
            if raw and eco in ECOS:
                pairs.append((eco, norm_name(ours, eco, raw)))
    checked = False
    for eco, name in pairs:
        for ver in ours[eco].get(name, ()):
            checked = True
            if _padded(ver, len(fixed))[: len(fixed)] < tuple(fixed):
                return False
    return checked


def load_ignore(path):
    rules = {}
    if not path or not Path(path).exists():
        return rules
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            e = json.loads(line)
            rules[e["ghsa_id"]] = e
    return rules


def check(root, strict, ignore_path, fetch_dir):
    ours = load_ours(root)
    rules = load_ignore(ignore_path)
    flags = 0
    for repo in REPOS:
        try:
            advisories = fetch(repo, fetch_dir)
        except FetchError as e:
            print(f"ERROR {repo}: {e}")
            return 2
        print(f"{repo}: {len(advisories)} notices")
        for a in advisories:
            mark, detail = judge_notice(ours, a)
            if mark in ("ok", "not used") or ignored(ours, a, rules):
                continue
            print(f"  {mark.upper():12} {a.get('ghsa_id')} [{a.get('severity','?')}] {a.get('html_url')}\n"
                  f"               {detail}")
            if mark == "affected" or (strict and mark == "cannot tell"):
                flags += 1
    return 1 if flags else 0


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
