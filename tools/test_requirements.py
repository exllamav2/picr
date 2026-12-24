"""Checks spec/requirements.md, the table of requirements and their tests.

The table quotes every MUST, MUST NOT, SHOULD and SHOULD NOT of three
documents in spec/ and names the tests that prove each one. These tests
fail when:

- a keyword of a document is outside every quote, or a row names another
  keyword than its quote;
- a quote is not in its document, or the rows are not in the order of the
  document;
- two rows have the same id, or a cell is empty or says nothing the legend
  knows;
- a file or a test that the table names does not exist.

One test proves a requirement itself: every suite that the guards credit to
a security protocol is in the standard registry (draft-v0.2 §3).

Run with: python3 -m unittest discover -s tools -p 'test_requirements.py'
"""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import dataclass
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "spec" / "requirements.md"
DOCUMENTS = ("draft-v0.2.md", "bp-t-noise.md", "bp-c-libp2p.md")
LANGUAGES = ("Rust", "Go", "JavaScript", "Python")
HEADER = ["Id", "Kind", "Requirement", "Shared", *LANGUAGES]
KINDS = ("MUST", "MUST NOT", "SHOULD", "SHOULD NOT")
KEYWORD = re.compile(r"\b(?:MUST|SHOULD)(?: NOT)?\b")
# A test is `path::name`, a file without a test is `path`.
TEST = re.compile(r"`([\w.-]+(?:/[\w.-]+)+\.(?:rs|go|ts|py|json))::([^`]+)`")
FILE = re.compile(r"`([\w.-]+(?:/[\w.-]+)+\.(?:rs|go|ts|py|json|md|sh))`")
CODE = re.compile(r"`[^`]*`")
# What a language cell says when it names no test. See the legend.
WORDS = re.compile(r"\b(?:vectors|host|none|n/a|see)\b|recorded sessions")


@dataclass(frozen=True)
class Row:
    document: str
    cells: tuple[str, ...]

    @property
    def id(self) -> str:
        return self.cells[0]

    @property
    def kind(self) -> str:
        return self.cells[1]

    @property
    def quote(self) -> str:
        return self.cells[2]

    @property
    def shared(self) -> str:
        return self.cells[3]

    @property
    def languages(self) -> dict[str, str]:
        return dict(zip(LANGUAGES, self.cells[4:]))


def split_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def sections(text: str) -> dict[str, list[str]]:
    """The lines under each heading of level 2."""
    result: dict[str, list[str]] = {}
    lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("## "):
            lines = result.setdefault(line[3:].strip(), [])
        else:
            lines.append(line)
    return result


def table(lines: list[str]) -> list[list[str]]:
    """The header and the rows of the first table in lines."""
    rows = []
    for line in lines:
        if line.startswith("|"):
            rows.append(split_row(line))
        elif rows:
            break
    if len(rows) < 2 or not all(set(cell) <= {"-"} for cell in rows[1]):
        raise AssertionError(f"no table in {lines[:3]}")
    return [rows[0], *rows[2:]]


@cache
def requirement_rows() -> tuple[Row, ...]:
    parts = sections(TABLE.read_text(encoding="utf-8"))
    rows = []
    for document in DOCUMENTS:
        header, *body = table(parts[document])
        if header != HEADER:
            raise AssertionError(f"{document}: the header is {header}")
        for cells in body:
            if len(cells) != len(HEADER):
                raise AssertionError(f"{document}: {cells[0]} has {len(cells)} cells")
            rows.append(Row(document, tuple(cells)))
    return tuple(rows)


def normalized(text: str) -> str:
    return " ".join(text.replace("**", "").split())


@cache
def document_text(document: str) -> str:
    return normalized((ROOT / "spec" / document).read_text(encoding="utf-8"))


def quote_spans() -> dict[Row, tuple[int, int]]:
    """Where each quote is in its document. The rows of one document follow
    its order, so a phrase that occurs twice is found at the right place."""
    spans: dict[Row, tuple[int, int]] = {}
    cursor = {document: 0 for document in DOCUMENTS}
    for row in requirement_rows():
        text = document_text(row.document)
        quote = normalized(row.quote)
        start = text.find(quote, cursor[row.document])
        if start < 0:
            where = "before the row above it" if quote in text else "nowhere"
            raise AssertionError(f"{row.id}: the quote is {where} in {row.document}: {quote!r}")
        spans[row] = (start, start + len(quote))
        cursor[row.document] = start + 1
    return spans


def test_exists(path: str, name: str) -> bool:
    file = ROOT / path
    if not file.is_file():
        return False
    text = file.read_text(encoding="utf-8")
    if path.endswith(".json"):
        return name in json_names(json.loads(text))
    if path.endswith(".go"):
        function, _, subtest = name.partition("/")
        if not re.search(rf"^func {re.escape(function)}\(t \*testing\.T\)", text, re.M):
            return False
        return not subtest or f'"{subtest}"' in text
    if path.endswith(".rs"):
        return any(
            rust_test_attribute(text[: match.start()])
            for match in re.finditer(rf"\bfn {re.escape(name)}\s*\(", text)
        )
    if path.endswith(".ts"):
        quoted = rf"\b(?:test|it)\(\s*([\"'`]){re.escape(name)}\1"
        return re.search(quoted, text) is not None
    if path.endswith(".py"):
        method = re.search(rf"^\s*(?:async\s+)?def {re.escape(name)}\(", text, re.M)
        return name.startswith("test") and method is not None
    return False


def rust_test_attribute(before: str) -> bool:
    """Whether the attributes in front of a function make it a test."""
    item = re.split(r"\bfn\s|[;}]\s*\n", before)[-1]
    return re.search(r"#\[(?:[\w:]+::)?test\b", item) is not None


def json_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("name", "id") and isinstance(item, str):
                names.add(item)
            names |= json_names(item)
    elif isinstance(value, list):
        for item in value:
            names |= json_names(item)
    return names


class RequirementTableTest(unittest.TestCase):
    def test_every_keyword_is_quoted(self) -> None:
        spans = quote_spans()
        for document in DOCUMENTS:
            text = document_text(document)
            covered = [span for row, span in spans.items() if row.document == document]
            for match in KEYWORD.finditer(text):
                with self.subTest(document=document, at=match.start()):
                    self.assertTrue(
                        any(start <= match.start() and match.end() <= end for start, end in covered),
                        f"no row quotes {text[max(0, match.start() - 60) : match.end() + 30]!r}",
                    )

    def test_each_row_names_the_keyword_of_its_quote(self) -> None:
        for row, (start, end) in quote_spans().items():
            with self.subTest(row=row.id):
                found = KEYWORD.findall(document_text(row.document)[start:end])
                if row.kind == "rule":
                    self.assertEqual(found, [], "a rule row quotes no keyword")
                else:
                    self.assertIn(row.kind, KINDS)
                    self.assertEqual(found, [row.kind])

    def test_the_rules_of_section_7_2_have_one_row_each(self) -> None:
        rules = [row.id for row in requirement_rows() if row.kind == "rule"]
        self.assertEqual(rules, [f"7.2-{number}" for number in range(1, 9)])

    def test_ids_are_unique(self) -> None:
        ids = [row.id for row in requirement_rows()]
        self.assertEqual(sorted(ids), sorted(set(ids)))

    def test_every_language_cell_says_how_the_requirement_is_met(self) -> None:
        for row in requirement_rows():
            for language, cell in row.languages.items():
                with self.subTest(row=row.id, language=language):
                    words = CODE.sub("", cell)
                    self.assertTrue(
                        TEST.search(cell) or WORDS.search(words),
                        f"{cell!r} names no test and no word of the legend",
                    )
                    if re.search(r"\bvectors\b", words):
                        self.assertTrue(row.shared, "vectors, but Shared names no case")

    def test_every_named_test_and_file_exists(self) -> None:
        text = TABLE.read_text(encoding="utf-8")
        tests = TEST.findall(text)
        self.assertGreater(len(tests), 100)
        for path, name in tests:
            with self.subTest(path=path, name=name):
                self.assertTrue(test_exists(path, name), f"no test {name!r} in {path}")
        for path in FILE.findall(text):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), f"no file {path}")

    def test_planted_faults_cover_every_language(self) -> None:
        header, *faults = table(sections(TABLE.read_text(encoding="utf-8"))["Planted faults"])
        self.assertEqual(header, ["Id", "Language", "Fault", "Test that failed"])
        ids = {row.id for row in requirement_rows()}
        for cells in faults:
            with self.subTest(fault=cells[0]):
                self.assertIn(cells[0], ids)
                self.assertTrue(TEST.search(cells[3]), cells[3])
        self.assertGreaterEqual(len({cells[0] for cells in faults}), 10)
        languages = {cells[1] for cells in faults}
        self.assertLessEqual(set(LANGUAGES), languages)
        self.assertLessEqual(languages, {*LANGUAGES, "Shared"})


class RegistryTest(unittest.TestCase):
    def test_fixed_guard_suites_are_in_the_standard_registry(self) -> None:
        """draft-v0.2 §3: registry support ships no later than the transport
        support it describes. A guard credits a suite to a security protocol
        only through a fixed row of guard_mapping.json, the mapping test of
        every guard compares its own mapping with that file, and
        check_registry_parity.py compares the registry of every core with
        standard_registry.json."""
        vectors = ROOT / "tests" / "vectors"
        mapping = json.loads((vectors / "guard_mapping.json").read_text(encoding="utf-8"))
        registry = json.loads((vectors / "standard_registry.json").read_text(encoding="utf-8"))
        known = {int(suite["id"], 16) for suite in registry["suites"]}
        fixed = [row for row in mapping["securityProtocols"] if row["kind"] == "fixed"]
        self.assertTrue(fixed)
        for row in fixed:
            with self.subTest(protocol=row["id"]):
                self.assertIn(int(row["suite"], 16), known)


if __name__ == "__main__":
    unittest.main()
