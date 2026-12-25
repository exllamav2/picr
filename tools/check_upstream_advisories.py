#!/usr/bin/env python3
"""Check the security notices that our upstream projects publish themselves.

    python3 tools/check_upstream_advisories.py [--strict] [--root DIR]

OSV, govulncheck and the audit commands learn of such notices days late;
the projects' own pages have them first. For every repository below this
reads https://api.github.com/repos/<repo>/security-advisories?state=published
(all pages; GITHUB_TOKEN is used when set) and compares each
vulnerable_version_range with the lowest version we accept and with the
locked version.

A notice that matches a version of ours is AFFECTED and the run exits 1.
A notice we cannot judge - an empty package name, an empty or strange
range - is CANNOT TELL and exits 1 only with --strict. A page that
cannot be read at all is an error (exit 2): silence must never pass.
A notice listed in tools/upstream_advisories.ignore stays quiet.
Standard library only.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))

# repository, ecosystem, advisory package name, requirement source,
# lock source. The requirement gives the LOWEST version we accept; the
# lock gives the version a build really picks today.
def gomod(name):
    return ("impl/picr-libp2p-go/go.mod",
            re.escape(name) + r"\s+v([0-9]+\.[0-9]+\.[0-9]+)")


UPSTREAMS = [
    {"repo": "libp2p/go-libp2p", "eco": "go",
     "package": "github.com/libp2p/go-libp2p",
     "req": gomod("github.com/libp2p/go-libp2p")},
    {"repo": "quic-go/quic-go", "eco": "go",
     "package": "github.com/quic-go/quic-go",
     "req": gomod("github.com/quic-go/quic-go")},
    {"repo": "quic-go/webtransport-go", "eco": "go",
     "package": "github.com/quic-go/webtransport-go",
     "req": gomod("github.com/quic-go/webtransport-go")},
    {"repo": "libp2p/rust-libp2p", "eco": "rust", "package": "libp2p",
     "req": ("impl/picr-libp2p-rs/Cargo.toml",
             r"libp2p\s*=\s*\{[^}]*version\s*=\s*\"([0-9.]+)"),
     "lock": ("impl/picr-libp2p-rs/Cargo.lock", "libp2p")},
    {"repo": "quinn-rs/quinn", "eco": "rust", "package": "quinn",
     "lock": ("impl/picr-libp2p-rs/Cargo.lock", "quinn")},
    {"repo": "rustls/rustls", "eco": "rust", "package": "rustls",
     "lock": ("impl/picr-libp2p-rs/Cargo.lock", "rustls")},
    {"repo": "libp2p/js-libp2p", "eco": "npm", "package": "libp2p",
     "req": ("impl/picr-libp2p-js/package.json",
             r"\"libp2p\":\s*\"[^0-9]*([0-9.]+)"),
     "lock": ("impl/picr-libp2p-js/package-lock.json", "libp2p")},
    {"repo": "libp2p/js-libp2p", "eco": "npm", "package": "@libp2p/tls",
     "req": ("impl/picr-libp2p-js/package.json",
             r"\"@libp2p/tls\":\s*\"[^0-9]*([0-9.]+)"),
     "lock": ("impl/picr-libp2p-js/package-lock.json", "@libp2p/tls")},
    {"repo": "libp2p/js-libp2p", "eco": "npm", "package": "@libp2p/noise",
     "req": ("impl/picr-libp2p-js/package.json",
             r"\"@libp2p/noise\":\s*\"[^0-9]*([0-9.]+)"),
     "lock": ("impl/picr-libp2p-js/package-lock.json", "@libp2p/noise")},
    {"repo": "libp2p/py-libp2p", "eco": "pip", "package": "libp2p",
     "req": ("impl/picr-libp2p-py/pyproject.toml",
             r"libp2p==([0-9.]+)")},
    {"repo": "aiortc/aioquic", "eco": "pip", "package": "aioquic",
     "req": ("impl/picr-libp2p-py/pyproject.toml",
             r"aioquic>=([0-9.]+)")},
]

API = "https://api.github.com/repos/{}/security-advisories?state=published&per_page=100"
IGNORE = "tools/upstream_advisories.ignore"


# ------------------------------------------------------------ versions


def parse_version(text):
    """'v0.52.0-rc1' or '0.52' -> (0, 52, 0); None when it is not one."""
    m = re.match(r"v?([0-9]+(?:\.[0-9]+){0,3})", text.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def version_cmp(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(range_text, version):
    """'>= 0.42.0, <= 0.54.0' -> True/False; None when a term is not a
    comparison that we can read."""
    terms = [t.strip() for t in range_text.split(",") if t.strip()]
    if not terms:
        return None
    ops = {"<": lambda d: d < 0, "<=": lambda d: d <= 0,
           ">": lambda d: d > 0, ">=": lambda d: d >= 0,
           "=": lambda d: d == 0, "==": lambda d: d == 0}
    result = True
    for term in terms:
        m = re.fullmatch(r"(<=|>=|<|>|==|=)\s*(v?[0-9]+(?:\.[0-9]+){0,3})",
                         term)
        if not m:
            return None
        bound = parse_version(m.group(2))
        if bound is None:
            return None
        result &= ops[m.group(1)](version_cmp(version, bound))
    return result


def our_versions(row, root):
    """(floor, locked) tuples from the files named in the table."""
    floor = locked = None
    req = row.get("req")
    if req:
        path, pattern = req
        with open(os.path.join(root, path), encoding="utf-8") as f:
            m = re.search(pattern, f.read())
        if m:
            floor = parse_version(m.group(1))
    lock = row.get("lock")
    if lock:
        path, name = lock
        full = os.path.join(root, path)
        if path.endswith("lock.json"):
            with open(full, encoding="utf-8") as f:
                data = json.load(f)
            ent = (data.get("packages") or {}).get(f"node_modules/{name}")
            if ent and ent.get("version"):
                locked = parse_version(ent["version"])
        else:
            with open(full, encoding="utf-8") as f:
                m = re.search(r'name\s*=\s*"' + re.escape(name) +
                              r'"\s*\nversion\s*=\s*"([0-9.]+)"', f.read())
            if m:
                locked = parse_version(m.group(1))
    if locked is None:
        locked = floor
    return floor, locked


# ------------------------------------------------------------- network


def fetch_advisories(repo, fetcher=None):
    """All pages of published advisories; raises FetchError on any
    page that cannot be read."""
    fetcher = fetcher or http_get
    url = API.format(repo)
    out = []
    while url:
        body, link = fetcher(url)
        try:
            page = json.loads(body)
        except ValueError as e:
            raise FetchError(f"{repo}: answer is not JSON: {e}")
        if not isinstance(page, list):
            raise FetchError(f"{repo}: unexpected answer: {page!r:.200}")
        out += page
        url = None
        for part in link.split(","):
            if 'rel="next"' in part:
                url = part.split(";")[0].strip().strip("<>")
    return out


class FetchError(Exception):
    pass


def http_get(url):
    req = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28",
                      "User-Agent": "picr-upstream-advisories"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read().decode(), r.headers.get("Link", "")
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise FetchError(
                f"{url}: rate limit or refusal ({e.code}); set GITHUB_TOKEN")
        raise FetchError(f"{url}: HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise FetchError(f"{url}: cannot be read: {e}")


# --------------------------------------------------------------- judge


def judge(row, advisories):
    """(affected, cannot_tell) lists of (advisory, detail)."""
    affected, cannot_tell = [], []
    for adv in advisories:
        vulns = adv.get("vulnerabilities") or []
        if not vulns:
            continue
        hit = False
        for v in vulns:
            if v.get("package", {}).get("name") != row["package"]:
                continue
            hit = True
            rng = v.get("vulnerable_version_range") or ""
            marks, unclear = [], False
            for label, ver in (("floor", row["floor"]),
                               ("locked", row["locked"])):
                if ver is None:
                    continue
                inside = in_range(rng, ver)
                if inside is None:
                    unclear = True
                elif inside:
                    marks.append(label)
            if marks:
                affected.append((adv, f"{rng} ({'+'.join(marks)} in range)"))
            elif unclear:
                cannot_tell.append((adv, rng))
            break
        if not hit and any(not v.get("package", {}).get("name")
                           for v in vulns):
            cannot_tell.append((adv, "no package name"))
    return affected, cannot_tell


def read_ignored(path):
    ignored = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    ent = json.loads(line)
                    ignored[ent["ghsa_id"]] = ent
    return ignored


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--strict", action="store_true",
                    help="also exit 1 on notices we cannot judge")
    ap.add_argument("--root", default=ROOT,
                    help="checkout to read the versions from")
    ap.add_argument("--fetch", metavar="DIR",
                    help="read page files from DIR instead of the network "
                         "(tests)")
    args = ap.parse_args()

    ignored = read_ignored(os.path.join(args.root, IGNORE))
    fetcher = None
    if args.fetch:
        def fetcher(url):
            m = re.search(r"repos/([^/]+/[^/]+)/security-advisories", url)
            page = "page2" if "page=2" in url else "page1"
            name = os.path.join(args.fetch, m.group(1).replace("/", "_"),
                                page + ".json")
            try:
                with open(name, encoding="utf-8") as f:
                    body = f.read()
            except OSError as e:
                raise FetchError(f"{url}: {e}")
            link = ""
            if page == "page1" and os.path.exists(
                    name.replace("page1", "page2")):
                link = f'<{API.format(m.group(1))}&page=2>; rel="next"'
            return body, link

    worst = 0
    cache = {}
    for row in UPSTREAMS:
        row["floor"], row["locked"] = our_versions(row, args.root)
        if row["repo"] not in cache:
            try:
                cache[row["repo"]] = fetch_advisories(row["repo"], fetcher)
            except FetchError as e:
                print(f"ERROR {e}", flush=True)
                cache[row["repo"]] = None
                worst = 2
        advisories = cache[row["repo"]]
        if advisories is None:
            continue
        affected, cannot_tell = judge(row, advisories)
        ours = ".".join(str(x) for x in (row["locked"] or row["floor"] or ()))
        low = ".".join(str(x) for x in row["floor"]) if row["floor"] else "?"
        print(f"{row['repo']} {row['package']}: ours {ours} "
              f"(lowest accepted {low}), {len(advisories)} notices")
        for adv, detail, kind in (
                [(a, d, "AFFECTED") for a, d in affected] +
                [(a, d, "cannot tell") for a, d in cannot_tell]):
            if adv["ghsa_id"] in ignored:
                mark = "ignored:" + ignored[adv["ghsa_id"]].get("reason", "?")
            else:
                mark = kind
                if kind == "AFFECTED" or args.strict:
                    worst = max(worst, 1)
            print(f"  {mark:<22} {adv['ghsa_id']} {adv.get('severity', '?')} "
                  f"{detail} {adv.get('html_url', '')}")
    return worst


if __name__ == "__main__":
    sys.exit(main())
