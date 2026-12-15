#!/usr/bin/env python3
"""Snapshot the IANA TLS groups registry and check the standard registry against it.

--fetch      download the IANA CSV and write registry/iana-tls-groups.json
--check      offline: every IANA entry whose description contains MLKEM must have
             its codepoint in tests/vectors/standard_registry.json
--self-test  run the --check logic on a copy of the standard registry with 0x11ef
             removed; the removal must be reported
"""

import argparse
import csv
import datetime
import hashlib
import io
import json
import pathlib
import sys
import urllib.request

CSV_URL = "https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv"
REPO = pathlib.Path(__file__).resolve().parent.parent
SNAPSHOT_PATH = REPO / "registry" / "iana-tls-groups.json"
STANDARD_PATH = REPO / "tests" / "vectors" / "standard_registry.json"
MARKER = "MLKEM"
SELF_TEST_CODEPOINT = 0x11EF


def parse_csv(text):
    """Return the single-codepoint rows of the IANA CSV; range rows are skipped."""
    entries = []
    for row in csv.DictReader(io.StringIO(text.lstrip("﻿"))):
        value = row["Value"].strip()
        if not value.isdigit():
            continue
        entries.append({
            "value": int(value),
            "description": row["Description"],
            "dtls_ok": row["DTLS-OK"],
            "recommended": row["Recommended"],
            "reference": row["Reference"],
        })
    return entries


def build_snapshot(csv_bytes, source_url, fetched_at, fetch_method):
    """Build the snapshot dict from the raw CSV bytes."""
    return {
        "source_url": source_url,
        "fetched_at": fetched_at,
        "fetch_method": fetch_method,
        "csv_sha256": hashlib.sha256(csv_bytes).hexdigest(),
        "entries": parse_csv(csv_bytes.decode("utf-8-sig")),
    }


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_missing(snapshot, standard):
    """Return the IANA MLKEM entries whose codepoint the standard registry lacks."""
    present = {int(suite["id"], 16) for suite in standard["suites"]}
    return [e for e in snapshot["entries"]
            if MARKER in e["description"] and e["value"] not in present]


def check(snapshot_path=SNAPSHOT_PATH, standard_path=STANDARD_PATH):
    return find_missing(load_json(snapshot_path), load_json(standard_path))


def self_test(snapshot_path=SNAPSHOT_PATH, standard_path=STANDARD_PATH):
    standard = load_json(standard_path)
    standard = dict(standard, suites=[s for s in standard["suites"]
                                      if int(s["id"], 16) != SELF_TEST_CODEPOINT])
    missing = find_missing(load_json(snapshot_path), standard)
    if SELF_TEST_CODEPOINT not in {e["value"] for e in missing}:
        print("self-test FAILED: missing 0x11ef not detected", file=sys.stderr)
        return 1
    print("self-test ok: missing 0x11ef detected")
    return 0


def fetch(url=CSV_URL, out=SNAPSHOT_PATH, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": "picr-iana-snapshot"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read()
    snapshot = build_snapshot(data, url, datetime.date.today().isoformat(), "urllib")
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {out} ({len(snapshot['entries'])} entries, csv sha256 {snapshot['csv_sha256']})")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="IANA TLS groups snapshot tool")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fetch", action="store_true", help="download the IANA CSV and write the snapshot")
    group.add_argument("--check", action="store_true", help="offline MLKEM drift check")
    group.add_argument("--self-test", dest="self_test", action="store_true", help="check the drift check itself")
    args = parser.parse_args(argv)

    if args.fetch:
        return fetch()
    if args.self_test:
        return self_test()
    missing = check()
    for e in missing:
        print(f"missing 0x{e['value']:04x} {e['description']}")
    if missing:
        print(f"check failed: {len(missing)} IANA MLKEM codepoint(s) missing from standard registry",
              file=sys.stderr)
        return 1
    print("check ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
