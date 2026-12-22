#!/usr/bin/env python3
"""Check that the four PICR cores agree on the standard suite registry.

The reference is tests/vectors/standard_registry.json. For each core this
script reads the source file, extracts STANDARD_REGISTRY_VERSION and the
rows of the standard table, and compares them with the reference. A row is
(codepoint, name, pq_level, hybrid). On any disagreement it prints a unified
diff and exits 1.

Extraction is by simple regular expressions, one set per language. Each
core is read in two steps:

1. Constants: the group codepoint constants (for example SECP256R1 = 0x0017).
   The name of a table entry is the constant's identifier.
2. Table: the standard table function body. Each row names a constant and a
   SuiteInfo constructor (classical, pq_only or hybrid, with its level). The
   constructor sets pq_level and hybrid as the core's own SuiteInfo does.

Names are compared after lowercasing and removing non-alphanumeric
characters, because identifiers cannot spell the JSON names exactly (for
example CURVESM2_MLKEM768 for curveSM2MLKEM768). Per-language notes:

- Rust:   impl/picr-core/src/suite.rs
- Python: impl/picr-py/picr/suite.py
- Go:     impl/picr-go/suite.go (Go constants carry a Group prefix, which
          is stripped)
- JS:     impl/picr-js/src/suite.ts

Usage: python3 tools/check_registry_parity.py [ROOT]

ROOT defaults to the repository root (the parent of this tools directory).
Pass another ROOT to check a scratch copy of the tree. Standard library only.
"""

from __future__ import annotations

import difflib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REFERENCE = Path("tests/vectors/standard_registry.json")


@dataclass(frozen=True)
class Row:
    codepoint: int
    name: str
    pq_level: int
    hybrid: bool


@dataclass(frozen=True)
class Core:
    label: str
    path: Path
    # Start and end markers of the standard-table body in the source.
    table_start: str
    table_end: str
    # Regex matching a codepoint constant. Group 1 is the identifier and
    # group 2 the hex codepoint.
    constant: re.Pattern[str]
    # Regex matching one table row. Group 1 is the identifier, group 2 the
    # SuiteInfo constructor name, group 3 its level (empty for classical).
    row: re.Pattern[str]
    # Strip this prefix from identifiers before normalizing.
    name_prefix: str
    # Regex matching the version constant. Group 1 is the decimal version.
    version: re.Pattern[str]
    # Regex matching a line comment, removed before the table and the
    # constants are read.
    comment: re.Pattern[str] = re.compile(r"//[^\n]*")
    # Optional slice of the source that holds the group constants.
    constants_start: str | None = None
    constants_end: str | None = None


CORES = [
    Core(
        label="rust",
        path=Path("impl/picr-core/src/suite.rs"),
        table_start="pub fn standard() -> Self",
        table_end="\n    }\n",
        constant=re.compile(r"pub const ([A-Z][A-Z0-9_]*): SuiteId = (0x[0-9a-fA-F]+);"),
        row=re.compile(
            r"\(\s*(?:group::)?([A-Za-z_][A-Za-z0-9_]*),\s*SuiteInfo::(\w+)\(\s*(\d*)\s*\)\s*\)"
        ),
        name_prefix="",
        version=re.compile(r"pub const STANDARD_REGISTRY_VERSION: u16 = (\d+);"),
    ),
    Core(
        label="python",
        path=Path("impl/picr-py/picr/suite.py"),
        table_start="def standard(cls)",
        table_end="def standard_with",
        constant=re.compile(r"^    ([A-Z][A-Z0-9_]*): SuiteId = (0x[0-9a-fA-F]+)$", re.M),
        row=re.compile(r"\(group\.(\w+),\s*SuiteInfo\.(\w+)\(\s*(\d*)\s*\)\)"),
        name_prefix="",
        version=re.compile(r"^STANDARD_REGISTRY_VERSION = (\d+)$", re.M),
        comment=re.compile(r"#[^\n]*"),
    ),
    Core(
        label="go",
        path=Path("impl/picr-go/suite.go"),
        table_start="func StandardRegistry() *SuiteRegistry",
        table_end="\n}\n",
        constant=re.compile(r"^\s*Group(\w+)\s+SuiteID\s*=\s*(0x[0-9a-fA-F]+)$", re.M),
        row=re.compile(r"\{ID:\s*Group(\w+),\s*Info:\s*(\w+)\(\s*(\d*)\s*\)\}"),
        name_prefix="Group",
        version=re.compile(r"const StandardRegistryVersion uint16 = (\d+)"),
    ),
    Core(
        label="js",
        path=Path("impl/picr-js/src/suite.ts"),
        table_start="export function standardRegistry()",
        table_end="\n}\n",
        constant=re.compile(r"^\s+([A-Z][A-Z0-9_]*): (0x[0-9a-fA-F]+),$", re.M),
        row=re.compile(r"\{\s*id:\s*GROUP\.(\w+),\s*info:\s*(\w+)\(\s*(\d*)\s*\)\s*\}"),
        name_prefix="",
        version=re.compile(r"export const STANDARD_REGISTRY_VERSION = (\d+);"),
        constants_start="export const GROUP = ",
        constants_end="} as const",
    ),
]


def normalize(identifier: str) -> str:
    return re.sub(r"[^a-z0-9]", "", identifier.lower())


def info_kind(constructor: str) -> str:
    """Map a constructor name to classical, pqonly or hybrid.

    Accepts Rust (pq_only), Python (pq_only), Go (PQOnlySuiteInfo) and JS
    (pqOnlySuiteInfo) spellings.
    """
    kind = re.sub(r"[^a-z]", "", constructor.lower()).replace("suiteinfo", "")
    if kind not in ("classical", "pqonly", "hybrid"):
        raise ValueError(f"unknown SuiteInfo constructor {constructor!r}")
    return kind


def slice_between(text: str, start: str, end: str | None) -> str:
    begin = text.index(start)
    if end is None:
        return text[begin:]
    return text[begin : text.index(end, begin + len(start))]


def parse_core(core: Core, root: Path) -> tuple[int, list[Row]]:
    text = (root / core.path).read_text(encoding="utf-8")

    constants_text = text
    if core.constants_start is not None:
        constants_text = slice_between(text, core.constants_start, core.constants_end)
    constants_text = core.comment.sub("", constants_text)
    constants: dict[str, int] = {}
    for match in core.constant.finditer(constants_text):
        identifier = match.group(1)
        if core.name_prefix and identifier.startswith(core.name_prefix):
            identifier = identifier[len(core.name_prefix) :]
        if identifier in constants:
            raise ValueError(f"duplicate constant {identifier}")
        constants[identifier] = int(match.group(2), 16)

    table = core.comment.sub(
        "", slice_between(text, core.table_start, core.table_end)
    )
    rows: list[Row] = []
    for match in core.row.finditer(table):
        identifier, constructor, level_text = match.group(1), match.group(2), match.group(3)
        codepoint = constants.get(identifier)
        if codepoint is None:
            raise ValueError(f"table entry {identifier} has no codepoint constant")
        kind = info_kind(constructor)
        if kind == "classical":
            pq_level, hybrid = 0, False
        elif level_text == "":
            raise ValueError(f"table entry {identifier} has no pq_level")
        else:
            pq_level = int(level_text)
            hybrid = kind == "hybrid"
        rows.append(Row(codepoint, normalize(identifier), pq_level, hybrid))

    if not rows:
        raise ValueError("standard table has no rows")
    codepoints = [row.codepoint for row in rows]
    if len(set(codepoints)) != len(codepoints):
        raise ValueError("standard table lists a codepoint twice")

    version_match = core.version.search(text)
    if version_match is None:
        raise ValueError("STANDARD_REGISTRY_VERSION not found")
    return int(version_match.group(1)), rows


def load_reference(root: Path) -> tuple[int, list[Row]]:
    data = json.loads((root / REFERENCE).read_text(encoding="utf-8"))
    rows = []
    for entry in data["suites"]:
        if type(entry["pq_level"]) is not int or type(entry["hybrid"]) is not bool:
            raise ValueError(f"{REFERENCE}: {entry['name']} has a wrong JSON type")
        rows.append(
            Row(
                int(entry["id"], 16),
                normalize(entry["name"]),
                entry["pq_level"],
                entry["hybrid"],
            )
        )
    if type(data["version"]) is not int:
        raise ValueError(f"{REFERENCE}: version is not an integer")
    return data["version"], rows


def render(version: int, rows: list[Row]) -> list[str]:
    lines = [f"STANDARD_REGISTRY_VERSION {version}"]
    for row in sorted(rows, key=lambda r: r.codepoint):
        hybrid = "true" if row.hybrid else "false"
        lines.append(
            f"0x{row.codepoint:04x} {row.name} pq_level={row.pq_level} hybrid={hybrid}"
        )
    return lines


def check(root: Path, cores: list[Core] = CORES) -> int:
    """Return the number of disagreeing cores (0 means all agree)."""
    reference_version, reference_rows = load_reference(root)
    expected = render(reference_version, reference_rows)
    failures = 0
    for core in cores:
        try:
            version, rows = parse_core(core, root)
        except (OSError, ValueError, KeyError) as error:
            print(f"registry parity: {core.label}: cannot read {core.path}: {error}",
                  file=sys.stderr)
            failures += 1
            continue
        actual = render(version, rows)
        if actual != expected:
            failures += 1
            diff = difflib.unified_diff(
                expected,
                actual,
                fromfile=f"{REFERENCE} (reference)",
                tofile=str(core.path),
                lineterm="",
            )
            print("\n".join(diff), file=sys.stderr)
    if failures:
        print(f"registry parity: {failures} core(s) disagree with {REFERENCE}",
              file=sys.stderr)
    else:
        print(f"registry parity: {len(cores)} cores agree with {REFERENCE} "
              f"(STANDARD_REGISTRY_VERSION {reference_version}, "
              f"{len(reference_rows)} suites)")
    return failures


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print(__doc__, file=sys.stderr)
        return 2
    if len(argv) == 2:
        root = Path(argv[1])
    else:
        root = Path(__file__).resolve().parent.parent
    return 1 if check(root) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
