#!/bin/sh
# Check local documentation and optionally run the programs in it.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PICR_DOCS_ROOT="$ROOT"

python3 - "$@" <<'PY'
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

root = Path(os.environ["PICR_DOCS_ROOT"]).resolve()


if sys.argv[1:] not in ([], ["--examples"]):
    sys.exit("usage: tools/check_docs.sh [--examples]")


def scoped_files() -> list[Path]:
    ignored = {".git", "node_modules", "target", "venv", ".venv"}
    return sorted(
        path
        for path in root.rglob("*.md")
        if not any(part in ignored for part in path.relative_to(root).parts)
    )


def markdown_blocks(text: str) -> list[tuple[int, str]]:
    """Return the blocks between blank lines and code fences, each with the
    number of its first line. A link or inline code can go over several lines of
    a block, but not beyond it. Inline code is masked, because links are not
    parsed there and code such as NewPinStore[string](policy) looks like one."""

    def masked(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    result: list[tuple[int, str]] = []
    block: list[str] = []
    in_fence = False
    lines = text.splitlines()
    for number, line in enumerate([*lines, ""], 1):
        fence = line.startswith("```")
        if fence or in_fence or not line.strip():
            if block:
                joined = re.sub(r"(`+)(?!`).+?(?<!`)\1(?!`)", masked, "\n".join(block), flags=re.S)
                result.append((number - len(block), joined))
                block = []
            if fence:
                in_fence = not in_fence
            continue
        block.append(line)
    return result


def link_target(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("<") and ">" in raw:
        return raw[1 : raw.index(">")]
    match = re.match(r"([^\s]+)", raw)
    return match.group(1) if match else ""


def split_target(target: str) -> tuple[str, str]:
    without_query = target.split("?", 1)[0]
    path, sep, fragment = without_query.partition("#")
    return urllib.parse.unquote(path), fragment if sep else ""


def external_or_nonfile(target: str) -> bool:
    return (
        not target
        or target.startswith("//")
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) is not None
    )


def slugify_heading(heading: str) -> str:
    heading = re.sub(r"<[^>]+>", "", heading)
    # GitHub keeps underscores, as in the anchor of "pin_snapshot.json".
    heading = re.sub(r"[`*~\[\]()]", "", heading)
    heading = heading.strip().lower()
    heading = re.sub(r"[^\w\s-]", "", heading, flags=re.UNICODE)
    return re.sub(r"[\s-]+", "-", heading).strip("-")


def anchors_for(path: Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        base = slugify_heading(match.group(1))
        if not base:
            continue
        index = counts.get(base, 0)
        counts[base] = index + 1
        anchors.add(base if index == 0 else f"{base}-{index}")
    return anchors


anchor_cache: dict[Path, set[str]] = {}
problems: list[str] = []
checked = 0


def check_target(source: Path, line: int, target: str, kind: str) -> None:
    global checked
    if external_or_nonfile(target):
        return
    path_text, fragment = split_target(target)
    if not path_text:
        destination = source
    else:
        destination = (source.parent / path_text).resolve()
    try:
        destination.relative_to(root)
    except ValueError:
        problems.append(
            f"{source.relative_to(root)}:{line}: {kind} link escapes the repository: {target}"
        )
        return
    if not destination.exists():
        problems.append(
            f"{source.relative_to(root)}:{line}: broken {kind} link: {target}"
        )
        return
    checked += 1
    if fragment and destination.is_file() and destination.suffix == ".md":
        if destination not in anchor_cache:
            anchor_cache[destination] = anchors_for(destination)
        if urllib.parse.unquote(fragment) not in anchor_cache[destination]:
            problems.append(
                f"{source.relative_to(root)}:{line}: broken {kind} link anchor: {target}"
            )


inline_link = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
reference_definition = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)", re.M)
html_attribute = re.compile(r"\b(?:href|src|srcset)=[\"']([^\"']+)[\"']")

for markdown in scoped_files():
    text = markdown.read_text(encoding="utf-8", errors="replace")
    for first_line, block in markdown_blocks(text):
        for kind, pattern in (
            ("markdown", inline_link),
            ("reference", reference_definition),
            ("html", html_attribute),
        ):
            for match in pattern.finditer(block):
                line_number = first_line + block.count("\n", 0, match.start(1))
                check_target(markdown, line_number, link_target(match.group(1)), kind)


def check_snippets() -> None:
    """A <!-- snippet: path --> marker must be followed by a fenced block
    whose body is the file's content, so documentation shows exactly the
    programs CI runs. Every impl/*/examples file named *add*picr* must be
    shown on some page this way."""
    global checked
    marker = re.compile(r"^<!--\s*snippet:\s*(\S+)\s*-->\s*$")
    shown_paths = set()
    for markdown in scoped_files():
        lines = markdown.read_text(encoding="utf-8", errors="replace").splitlines()
        for index, line in enumerate(lines):
            match = marker.match(line)
            if not match:
                continue
            label = f"{markdown.relative_to(root)}:{index + 1}"
            target = (root / match.group(1)).resolve()
            try:
                target.relative_to(root)
            except ValueError:
                problems.append(f"{label}: snippet path escapes the repository")
                continue
            shown_paths.add(target.relative_to(root).as_posix())
            if not target.is_file():
                problems.append(f"{label}: snippet file not found: {match.group(1)}")
                continue
            if index + 1 >= len(lines) or not lines[index + 1].startswith("```"):
                problems.append(f"{label}: snippet marker is not followed by a code block")
                continue
            end = index + 2
            while end < len(lines) and lines[end] != "```":
                end += 1
            if end == len(lines):
                problems.append(f"{label}: snippet code block is not closed")
                continue
            shown = "\n".join(lines[index + 2 : end]) + "\n"
            actual = target.read_text(encoding="utf-8")
            if shown != actual:
                problems.append(
                    f"{label}: snippet block does not match {match.group(1)}"
                )
            checked += 1
    for example in sorted(root.glob("impl/*/examples/*add*picr*")):
        rel = example.relative_to(root).as_posix()
        covered = rel in shown_paths if example.is_file() else any(
            path.startswith(rel + "/") for path in shown_paths
        )
        if not covered:
            problems.append(f"{rel}: example not shown on any page (no snippet marker)")


def check_changes() -> None:
    """A <!-- changes from: path --> marker must be followed by a diff block
    that shows what an existing node has to change. Every line of the result
    must be in the file, in the same order, so the diff cannot go out of date."""
    global checked
    marker = re.compile(r"^<!--\s*changes from:\s*(\S+)\s*-->\s*$")
    for markdown in scoped_files():
        lines = markdown.read_text(encoding="utf-8", errors="replace").splitlines()
        for index, line in enumerate(lines):
            match = marker.match(line)
            if not match:
                continue
            label = f"{markdown.relative_to(root)}:{index + 1}"
            target = root / match.group(1)
            if not target.is_file():
                problems.append(f"{label}: file not found: {match.group(1)}")
                continue
            if index + 1 >= len(lines) or lines[index + 1] != "```diff" or "```" not in lines[index + 2 :]:
                problems.append(f"{label}: marker is not followed by a diff block")
                continue
            block = lines[index + 2 : lines.index("```", index + 2)]
            if not any(shown.startswith("+") for shown in block):
                problems.append(f"{label}: the diff adds nothing")
            source = iter(target.read_text(encoding="utf-8").splitlines())
            for shown in block:
                wanted = shown[1:].strip()
                if shown.startswith("-") or not wanted:
                    continue
                if not any(actual.strip() == wanted for actual in source):
                    problems.append(f"{label}: {match.group(1)} has no line {wanted!r} at this place")
                    break
            checked += 1


def check_js_versions() -> None:
    """The version table names each package of package.json with the version
    that package-lock.json installs, which is the version the tests use."""
    package = root / "impl/picr-libp2p-js"
    manifest = json.loads((package / "package.json").read_text(encoding="utf-8"))
    installed = json.loads((package / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    page = (package / "INTERNALS.md").read_text(encoding="utf-8")
    table = page.partition("| Package or runtime | Version |")[2].split("\n\n", 1)[0]
    versions = {}
    label = "impl/picr-libp2p-js/INTERNALS.md"
    for name, version in re.findall(r"^\| `([^`\n]+)` \| ([^|\n]+) \|$", table, re.M):
        if name in versions:
            problems.append(f"{label}: duplicate version row for {name}")
        versions[name] = version

    for section in ("dependencies", "devDependencies"):
        for name, version in manifest[section].items():
            if version.startswith("file:"):
                path = version.removeprefix("file:")
                local = json.loads((package / path / "package.json").read_text(encoding="utf-8"))
                version = f"local `{path}`, version {local['version']}"
            else:
                version = installed.get(f"node_modules/{name}", {}).get("version", "nothing")
            actual = versions.pop(name, "no version row")
            if actual != version:
                problems.append(f"{label}: expected {name} {version} from package-lock.json, found {actual}")
    for name in versions:
        problems.append(f"{label}: no dependency named {name} in package.json")


def check_locked_versions(page: str, title: str, locked: dict[str, set[str]]) -> None:
    """The version table of a guard names the versions that its tests use."""
    table = (root / page).read_text(encoding="utf-8").partition(title)[2].split("\n\n", 1)[0]
    rows = re.findall(r"^\| `([^`\n]+)`[^|\n]* \| ([^|\n]+) \|$", table, re.M)
    if not rows:
        problems.append(f"{page}: no version table")
    for name, version in rows:
        if version not in locked.get(name, set()):
            found = ", ".join(sorted(locked.get(name, ()))) or "nothing"
            problems.append(f"{page}: {name} {version}, but the lock file has {found}")


def check_rust_and_go_versions() -> None:
    crates: dict[str, set[str]] = {}
    lock = (root / "impl/picr-libp2p-rs/Cargo.lock").read_text(encoding="utf-8")
    for name, version in re.findall(r'^name = "(.+)"\nversion = "(.+)"$', lock, re.M):
        crates.setdefault(name, set()).add(version)
    check_locked_versions("impl/picr-libp2p-rs/INTERNALS.md", "| Crate | Version |", crates)
    modules = (root / "impl/picr-libp2p-go/go.mod").read_text(encoding="utf-8")
    check_locked_versions(
        "impl/picr-libp2p-go/INTERNALS.md",
        "| Module or toolchain | Version |",
        {name: {version} for name, version in re.findall(r"^\t?(?:require )?(\S+/\S+) (v\S+)", modules, re.M)},
    )


SUFFIX = {"rust": "rs", "go": "go", "python": "py", "ts": "ts"}


def marked_programs() -> list[tuple[str, str, str]]:
    """Return place, language and text of every program in the documents. A
    <!-- run --> line stands before each block that is a complete program."""
    found = []
    for markdown in scoped_files():
        lines = markdown.read_text(encoding="utf-8", errors="replace").splitlines()
        for index, line in enumerate(lines):
            if line.strip() != "<!-- run -->":
                continue
            label = f"{markdown.relative_to(root)}:{index + 1}"
            fence = lines[index + 1] if index + 1 < len(lines) else ""
            language = fence.removeprefix("```")
            if language not in SUFFIX or "```" not in lines[index + 2 :]:
                problems.append(f"{label}: no {', '.join(SUFFIX)} block after the marker")
                continue
            end = lines.index("```", index + 2)
            found.append((label, language, "\n".join(lines[index + 2 : end]) + "\n"))
    for language in SUFFIX:
        if not any(language == other for _, other, _ in found):
            problems.append(f"no {language} program is marked with <!-- run -->")
    return found


def check_examples(programs: list[tuple[str, str, str]]) -> None:
    """Run each program in an empty directory with the cores of this checkout.
    Nothing is installed, and no program needs the network."""
    impl = root / "impl"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        library = work / "libpicr_core.rlib"
        subprocess.run(["rustc", "--edition=2024", "--crate-name=picr_core",
                        "--crate-type=lib", impl / "picr-core/src/lib.rs", "-o", library],
                       check=True, cwd=work)
        (work / "node_modules").mkdir()
        (work / "node_modules/picr-js").symlink_to(impl / "picr-js", target_is_directory=True)
        (work / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
        python = {**os.environ, "PYTHONPATH": str(impl / "picr-py"), "PYTHONDONTWRITEBYTECODE": "1"}
        for number, (label, language, text) in enumerate(programs):
            print(f"-- {label} ({language})", flush=True)
            folder = work / str(number)
            folder.mkdir()
            source = work / f"{number}.{SUFFIX[language]}"
            source.write_text(text, encoding="utf-8")
            binary = work / f"{number}.out"
            if language == "rust":
                subprocess.run(["rustc", "--edition=2024", "--crate-name=example", source,
                                "--extern", f"picr_core={library}", "-o", binary],
                               check=True, cwd=work)
                command = [binary]
            elif language == "go":
                subprocess.run(["go", "build", "-o", binary, source], check=True, cwd=impl / "picr-go")
                command = [binary]
            elif language == "python":
                command = [sys.executable, source]
            else:
                command = ["node", source]
            subprocess.run(command, check=True, cwd=folder, env=python)
    print(f"{len(programs)} programs from the documents passed")


check_js_versions()
check_rust_and_go_versions()
check_snippets()
check_changes()
programs = marked_programs()

if problems:
    print("documentation check failed:", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    sys.exit(1)

print(f"documentation link check passed: {checked} relative links across {len(scoped_files())} files")
if sys.argv[1:]:
    check_examples(programs)
PY
