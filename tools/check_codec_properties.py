#!/usr/bin/env python3
"""Run the shared vector tests with additional deterministic codec cases."""

import argparse
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

IMPL = Path(__file__).resolve().parents[1] / "impl"
U64_MAX = (1 << 64) - 1
TIMES = (0, 1, (1 << 32) - 1, 1 << 32, (1 << 53) + 1, 1 << 63, U64_MAX)


def record(rng, peer):
    level = rng.randrange(6)
    suite = rng.choice([None, 0, 65535, rng.getrandbits(16)])
    return {
        "peer": peer,
        "level": level,
        "binding": level == 0 or bool(rng.getrandbits(1)),
        "last_refreshed": str(rng.choice((*TIMES, rng.getrandbits(64)))),
        "last_suite": None if suite is None else f"0x{suite:04x}",
    }


def record_bytes(pin):
    key = pin["peer"].encode()
    suite = pin["last_suite"]
    return (
        struct.pack("<Q", len(key)) + key
        + struct.pack("<BBQB", pin["level"], pin["binding"],
                      int(pin["last_refreshed"]), suite is not None)
        + (b"" if suite is None else struct.pack("<H", int(suite, 16)))
    )


def checksum(body):
    return body + struct.pack("<I", zlib.crc32(body))


def damaged_snapshots(rng, header, rows):
    # Every structural change has a fresh CRC to reach the record parser.
    # Change fields in the LAST record to exercise rejection after a prefix.
    body = header + b"".join(rows)

    def replace(offset, data):
        return checksum(body[:offset] + data + body[offset + len(data):])

    wire = bytearray(checksum(body))
    wire[rng.randrange(len(wire))] ^= 1 << rng.randrange(8)
    yield "checksum_mismatch", wire
    yield "truncated", wire[:rng.randrange(24)]
    yield "bad_magic", replace(0, b"!")
    yield "unsupported_version", replace(8, struct.pack("<I", rng.randrange(2, 2**32)))
    yield "count_over_remaining", replace(12, b"\xff" * 8)
    yield "count_over_capacity", checksum(body)
    yield "trailing_bytes", checksum(body + rng.randbytes(rng.randrange(1, 12)))
    yield "unsorted", checksum(header + b"".join(reversed(rows)))
    yield "unsorted", checksum(header + b"".join(rows[:-1]) + rows[-2])
    yield "truncated", checksum(body[:-rng.randrange(1, 11)])
    last = len(body) - len(rows[-1])
    # The last key is nonempty. A leading ff also keeps it last in byte order.
    yield "invalid_utf8", replace(last + 8, b"\xff")
    yield "key_too_long", replace(last, struct.pack("<Q", rng.choice([1025, U64_MAX])))
    level = last + 8 + struct.unpack_from("<Q", body, last)[0]
    yield "level_above_maximum", replace(level, bytes([rng.randrange(6, 256)]))
    yield "no_evidence", replace(level, b"\x00\x00")
    for offset, reason in [(1, "binding_not_boolean"), (10, "invalid_suite_tag")]:
        yield reason, replace(level + offset, bytes([rng.randrange(2, 256)]))


def snapshots(rng, cases):
    positive, negative, clamps = [], [], []
    # Distinct UTF-8 keys include normalization and UTF-16 ordering traps.
    pairs = [
        ("", "\0"), ("a", "\ufeffa"), ("é", "e\u0301"), ("\uffff", "😀"),
        ("x", "x\0"), ("界" * 341, "界" * 341 + "!"), ("__proto__", "constructor"),
    ]
    for index in range(cases):
        name = f"generated-{index}"
        peers = list(pairs[index % len(pairs)])
        peers.extend(f"{i}-{rng.getrandbits(64):016x}" for i in range(rng.randrange(8)))
        records = [record(rng, peer) for peer in sorted(peers, key=str.encode)]
        records[-1]["last_refreshed"] = str(U64_MAX)
        header = b"PICRPINS" + struct.pack("<IQ", 1, len(records))
        rows = [record_bytes(pin) for pin in records]
        wire = checksum(header + b"".join(rows))
        case = dict(name=name, hex=wire.hex(), capacity=len(records),
                    records=records, now=str(U64_MAX))
        positive.append(case)

        now = rng.choice((*TIMES[:-1], rng.randrange(U64_MAX)))
        clamped = [dict(pin, last_refreshed=str(min(now, int(pin["last_refreshed"]))))
                   for pin in records]
        clamps.append(dict(case, now=str(now), records=clamped,
                           clamped_records=sum(a != b for a, b in zip(records, clamped))))
        for kind, (error, data) in enumerate(damaged_snapshots(rng, header, rows)):
            capacity = 1 if error == "count_over_capacity" else len(records)
            negative.append(dict(name=f"{name}-{kind}-{error}", error=error,
                                 hex=data.hex(), capacity=capacity))
    return dict(positive=positive, negative=negative, clamps=clamps)


def run_snapshots(path):
    env = dict(os.environ, PICR_SNAPSHOT_CASES=str(path))
    commands = [
        ("picr-core", ["cargo", "test", "-p", "picr-core", "--test", "persist_vectors"]),
        ("picr-go", ["go", "test", "-count=1", "-run", "^TestPinSnapshot.*Vector", "."]),
        ("picr-js", ["node", "--test", "test/persist_vectors.test.ts"]),
        ("picr-py", [sys.executable, "tests/test_persist_vectors.py"]),
    ]
    for directory, command in commands:
        subprocess.run(command, cwd=IMPL / directory, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("codec", choices=["snapshots"])
    parser.add_argument("--seed", type=int, default=20261222)
    parser.add_argument("--cases", type=int, default=64)
    args = parser.parse_args()
    if args.cases < 1:
        parser.error("--cases must be positive")
    data = snapshots(random.Random(args.seed), args.cases)
    counts = ", ".join(f"{len(group)} {key}" for key, group in data.items())
    print(f"seed {args.seed}, {counts}", flush=True)
    with tempfile.TemporaryDirectory(prefix="picr-codecs-") as work:
        path = Path(work).resolve() / "cases.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        run_snapshots(path)


if __name__ == "__main__":
    main()
