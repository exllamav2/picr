#!/usr/bin/env python3
"""Run the tests of one guard with other versions of its libp2p packages.

The script copies the files that git tracks in this checkout into a new
folder, changes the versions there, installs the packages and runs the
tests of the guard as CI does. The checkout itself is not changed. The
script needs the network to download packages, and the tool chain of the
guard: Go, cargo, Node with npm, or Python.

The tests also replay the generated cases of the negotiation check. CI
runs them in another job, with tools/check_codec_properties.py
negotiation. The script writes the same cases into the copy and sets
PICR_NEGOTIATION_CASES, so that their test runs instead of being skipped.

Usage:
  python3 tools/try_libp2p_version.py GUARD [NAME=VERSION ...] [options]

GUARD is go, rust, js or python. Each NAME=VERSION sets one package:

  go      a module, for example github.com/libp2p/go-libp2p=v0.53.0. Go
          also raises every module that the new version needs.
  rust    libp2p, which changes Cargo.toml, or another crate of
          Cargo.lock, for example libp2p-noise=0.47.0.
  js      a package of package.json, for example @libp2p/noise=17.0.15.
          A package that package.json does not name goes to "overrides".
  python  a package for pip, for example aioquic=1.10.0. The other
          packages come from the libp2p extra of pyproject.toml.

Without NAME=VERSION, the run uses the versions of the checkout. For
Python these are the newest versions that the libp2p extra allows.

Options:
  --work DIR     make the copy in DIR, which must not exist yet. The
                 default is a new folder in TMPDIR.
  --keep         keep the copy after a run that passes. A failing run
                 always keeps it.
  --python PATH  the interpreter for the Python guard. The default is the
                 one that runs this script. CI uses Python 3.15, which
                 can name the TLS group of a session.
  --race         run the Go tests with -race, as CI does.
  --fresh        for Rust and JavaScript, remove the lock file from the
                 copy, so that every other package is resolved anew, as
                 for a new project today.

Examples:
  python3 tools/try_libp2p_version.py go github.com/libp2p/go-libp2p=v0.53.0
  python3 tools/try_libp2p_version.py rust libp2p=0.57.0
  python3 tools/try_libp2p_version.py js @libp2p/noise=17.0.15
  python3 tools/try_libp2p_version.py python aioquic=1.10.0 --python python3.15

The script prints the output of every command. Its last line is PASS or
FAIL, followed by the versions of the libp2p packages that were installed.
Exit status: 0 for PASS, 1 for FAIL, 2 for a usage error. Standard library
only.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The crates that the last line names for Rust.
RUST_SUMMARY = {
    "libp2p",
    "libp2p-core",
    "libp2p-swarm",
    "libp2p-noise",
    "libp2p-tls",
    "libp2p-quic",
    "libp2p-yamux",
    "multistream-select",
}

GUARDS = {
    "go": "impl/picr-libp2p-go",
    "rust": "impl/picr-libp2p-rs",
    "js": "impl/picr-libp2p-js",
    "python": "impl/picr-libp2p-py",
}

# The libp2p-py job of CI also accepts the skip of the generated negotiation
# cases, because another job runs them. The script runs them, so it accepts
# only the skip of the full-disk test.
ALLOWED_SKIPS = ("run it with tools/small_disk.sh",)

# The default seed and number of cases of tools/check_codec_properties.py,
# which CI uses.
NEGOTIATION_SEED = 20261222
NEGOTIATION_CASES = 64

PIN_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._-]*")
PIN_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]*")
CARGO_LIBP2P = re.compile(r'^(libp2p\s*=\s*\{\s*version\s*=\s*")([^"]*)(")', re.M)
CARGO_PACKAGE = re.compile(r'^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', re.M)


def parse_pins(texts: list[str]) -> list[tuple[str, str]]:
    """Split each NAME=VERSION. Raise ValueError for anything else."""
    pins = []
    for text in texts:
        name, _, version = text.partition("=")
        if not PIN_NAME.fullmatch(name) or not PIN_VERSION.fullmatch(version):
            raise ValueError(f"not NAME=VERSION: {text!r}")
        pins.append((name, version))
    return pins


def set_cargo_libp2p(text: str, version: str) -> str:
    """Require exactly this libp2p version in every libp2p line of Cargo.toml."""
    new, count = CARGO_LIBP2P.subn(lambda m: f"{m.group(1)}={version}{m.group(3)}", text)
    if count == 0:
        raise ValueError('Cargo.toml has no line libp2p = { version = "..." }')
    return new


def cargo_lock_versions(text: str) -> list[str]:
    """The libp2p crates in Cargo.lock, as "name version"."""
    return [
        f"{name} {version}"
        for name, version in CARGO_PACKAGE.findall(text)
        if name.startswith("libp2p") or name == "multistream-select"
    ]


def set_npm_version(manifest: dict, name: str, version: str) -> str:
    """Set the version of a package in package.json and return the section."""
    for section in ("dependencies", "devDependencies"):
        if name in manifest.get(section, {}):
            manifest[section][name] = version
            return section
    manifest.setdefault("overrides", {})[name] = version
    return "overrides"


def npm_lock_versions(lock: dict) -> list[str]:
    """The libp2p packages in package-lock.json, as "name version".

    A package that is installed more than once is listed once per version.
    """
    found = set()
    for path, entry in lock.get("packages", {}).items():
        name = path.rpartition("node_modules/")[2]
        if not path or "version" not in entry:
            continue
        if name == "libp2p" or name.startswith(("@libp2p/", "@chainsafe/")):
            found.add((name, entry["version"]))
    return [f"{name} {version}" for name, version in sorted(found)]


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pip_requirements(extra: list[str], pins: list[tuple[str, str]]) -> list[str]:
    """Replace the requirement of each pinned package and add the others."""
    pinned = {canonical(name): f"{name}=={version}" for name, version in pins}
    result = []
    for requirement in extra:
        match = re.match(r"[A-Za-z0-9._-]+", requirement)
        if match is None:
            raise ValueError(f"cannot read requirement {requirement!r}")
        result.append(pinned.pop(canonical(match.group(0)), requirement))
    result.extend(pinned.values())
    return result


def unexpected_skips(output: str) -> list[str]:
    """The skipped tests of a unittest -v run that CI would not accept."""
    return [
        line
        for line in output.splitlines()
        if "... skipped" in line and not any(reason in line for reason in ALLOWED_SKIPS)
    ]


def write_negotiation_cases(path: Path) -> int:
    """Write the generated negotiation cases of CI into path. Return their
    number."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import check_codec_properties
    finally:
        sys.path.pop(0)
    cases = check_codec_properties.negotiation(random.Random(NEGOTIATION_SEED), NEGOTIATION_CASES)
    path.write_text(json.dumps(cases), encoding="utf-8")
    return len(cases["decode"])


def copy_tracked(root: Path, dest: Path) -> int:
    """Copy the files that git tracks in root into dest. Return their number."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        capture_output=True,
    ).stdout.decode()
    count = 0
    for name in listing.split("\0"):
        source = root / name
        if not name or not os.path.lexists(source) or source.is_dir():
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target, follow_symlinks=False)
        count += 1
    return count


def run(command: list[str], cwd: Path) -> bool:
    print(f"\n$ {' '.join(command)}", flush=True)
    return subprocess.run(command, cwd=cwd).returncode == 0


def capture(command: list[str], cwd: Path) -> tuple[bool, str]:
    print(f"\n$ {' '.join(command)}", flush=True)
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    return result.returncode == 0, result.stdout


def try_go(guard: Path, pins: list[tuple[str, str]], options: argparse.Namespace) -> tuple[bool, list[str]]:
    for name, version in pins:
        if not run(["go", "get", f"{name}@{version}"], guard):
            return False, []
    if pins and not run(["go", "mod", "tidy"], guard):
        return False, []
    ok, listing = capture(["go", "list", "-m", "-f", "{{if not .Indirect}}{{.Path}} {{.Version}}{{end}}", "all"], guard)
    versions = [line for line in listing.splitlines() if line.strip() and " " in line.strip()]
    test = ["go", "test", "-race", "./..."] if options.race else ["go", "test", "./..."]
    return ok and run(["go", "vet", "./..."], guard) and run(test, guard), versions


def try_rust(guard: Path, pins: list[tuple[str, str]], options: argparse.Namespace) -> tuple[bool, list[str]]:
    manifest = guard / "Cargo.toml"
    if options.fresh:
        (guard / "Cargo.lock").unlink()
    others = []
    for name, version in pins:
        if name == "libp2p":
            manifest.write_text(set_cargo_libp2p(manifest.read_text(), version))
        else:
            others.append((name, version))
    # cargo changes Cargo.lock as little as the new requirement allows.
    if not run(["cargo", "fetch"], guard):
        return False, []
    for name, version in others:
        if not run(["cargo", "update", "-p", name, "--precise", version], guard):
            return False, []
    versions = cargo_lock_versions((guard / "Cargo.lock").read_text())
    print("\n" + "\n".join(versions))
    summary = [line for line in versions if line.split()[0] in RUST_SUMMARY]
    return run(["cargo", "test"], guard), summary


def try_js(guard: Path, pins: list[tuple[str, str]], options: argparse.Namespace) -> tuple[bool, list[str]]:
    manifest_path = guard / "package.json"
    manifest = json.loads(manifest_path.read_text())
    for name, version in pins:
        section = set_npm_version(manifest, name, version)
        print(f"{name} {version} in {section}")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    if options.fresh:
        (guard / "package-lock.json").unlink()
    install = ["npm", "install"] if pins or options.fresh else ["npm", "ci"]
    if not run([*install, "--ignore-scripts", "--no-audit", "--no-fund"], guard):
        return False, []
    versions = npm_lock_versions(json.loads((guard / "package-lock.json").read_text()))
    print("\n" + "\n".join(versions))
    direct = {**manifest.get("dependencies", {}), **manifest.get("devDependencies", {})}
    names = [line.split()[0] for line in versions]
    summary = [line for line in versions if line.split()[0] in direct]
    summary += [f"{name} twice" for name in sorted(set(names)) if names.count(name) > 1]
    ok = run(["npx", "tsc", "-p", "tsconfig.json", "--noEmit"], guard)
    return run(["node", "--test"], guard) and ok, summary


def try_python(guard: Path, pins: list[tuple[str, str]], options: argparse.Namespace) -> tuple[bool, list[str]]:
    project = tomllib.loads((guard / "pyproject.toml").read_text())
    requirements = pip_requirements(project["project"]["optional-dependencies"]["libp2p"], pins)
    venv = guard.parents[2] / "venv"
    python = venv / "bin" / "python"
    if not run([options.python, "-m", "venv", str(venv)], guard):
        return False, []
    if not run([str(python), "-m", "pip", "install", "--disable-pip-version-check", *requirements], guard):
        return False, []
    ok, listing = capture([str(python), "-m", "pip", "list", "--format=json", "--disable-pip-version-check"], guard)
    wanted = {"libp2p", "aioquic", "zeroconf", "cryptography"}
    versions = [] if not ok else [
        f"{entry['name']} {entry['version']}"
        for entry in json.loads(listing)
        if canonical(entry["name"]) in wanted
    ]
    passed, output = capture([str(python), "-m", "unittest", "discover", "-s", "tests", "-v"], guard)
    skips = unexpected_skips(output)
    for line in skips:
        print(f"not accepted by CI: {line}")
    return passed and not skips, versions


RUNNERS = {"go": try_go, "rust": try_rust, "js": try_js, "python": try_python}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Run the tests of one guard with other versions of its libp2p packages.",
    )
    parser.add_argument("guard", choices=sorted(GUARDS))
    parser.add_argument("pins", nargs="*", metavar="NAME=VERSION")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--race", action="store_true")
    parser.add_argument("--fresh", action="store_true")
    options = parser.parse_args(argv)
    try:
        pins = parse_pins(options.pins)
    except ValueError as error:
        parser.error(str(error))

    if options.work is None:
        work = Path(tempfile.mkdtemp(prefix=f"picr-{options.guard}-"))
    else:
        work = options.work
        work.mkdir(parents=True)
    count = copy_tracked(ROOT, work / "src")
    guard = work / "src" / GUARDS[options.guard]
    print(f"copied {count} files to {work / 'src'}")
    cases = work / "negotiation-cases.json"
    print(f"wrote {write_negotiation_cases(cases)} generated negotiation cases to {cases}")
    # Every command below inherits it.
    os.environ["PICR_NEGOTIATION_CASES"] = str(cases)

    passed, versions = RUNNERS[options.guard](guard, pins, options)
    if passed and not options.keep:
        shutil.rmtree(work)
        where = ""
    else:
        where = f" (copy kept in {work})"
    print(f"\n{'PASS' if passed else 'FAIL'} {options.guard}: {', '.join(versions)}{where}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
