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
    short = body[:-rng.randrange(1, 11)]
    # A record is at least 19 bytes. If the count no longer fits after the
    # cut, readers must report that before they parse any record.
    fits = len(rows) <= (len(short) - len(header)) // 19
    yield "truncated" if fits else "count_over_remaining", checksum(short)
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
    positive, negative, futures = [], [], []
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
        futures.append(dict(case, now=str(now), future_records=sum(
            int(pin["last_refreshed"]) > now for pin in records)))
        for kind, (error, data) in enumerate(damaged_snapshots(rng, header, rows)):
            capacity = 1 if error == "count_over_capacity" else len(records)
            negative.append(dict(name=f"{name}-{kind}-{error}", error=error,
                                 hex=data.hex(), capacity=capacity))
    return dict(positive=positive, negative=negative, futures=futures)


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


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append(128 | (value & 127))
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, data):
    return varint(number << 3 | 2) + varint(len(data)) + data


# The protobuf field of an offer, and its number in v0.2.0-alpha, which is an
# unknown field now.
PICR_OFFER, OLD_PICR_OFFER = 1561, 100


def noise(rng, cases):
    """Build the two protobuf layers independently of either BP-T codec."""
    decode = []
    for index in range(cases):
        count = 1 + index % 64
        suites = rng.sample(range(65536), count)
        floor = rng.randrange(6)
        offer = dict(version=2, min_pq_level=floor,
                     suites=[f"0x{suite:04x}" for suite in suites])
        raw = struct.pack(f">HBB{count}H", 2, floor, count, *suites)
        inner = field(PICR_OFFER, raw)
        canonical = field(4, inner)

        def add(label, payload, outcome, **fields):
            decode.append({
                "name": f"generated-{index}-{label}",
                "payload_hex": payload.hex(),
                "expect": dict(outcome=outcome, **fields),
            })

        # An unknown sibling can contain bytes indistinguishable from a
        # complete carrier. Only an offer inside field 4 counts.
        number = rng.choice([OLD_PICR_OFFER, (1 << 29) - 1,
                             rng.randrange(PICR_OFFER + 1, 1 << 29)])
        tag = number << 3
        siblings = [
            varint(tag) + varint(rng.getrandbits(64)),
            varint(tag | 1) + rng.randbytes(8),
            field(number, canonical),
            varint(tag | 5) + rng.randbytes(4),
        ]
        rng.shuffle(siblings)
        left, right = b"".join(siblings[:2]), b"".join(siblings[2:])
        decorated = right + field(4, left + inner + right) + left
        for label, payload in [("canonical", canonical), ("siblings", decorated)]:
            add(label, payload, "present", offer=offer, canonical_hex=canonical.hex())
        add("absent", left + field(4, right), "absent")

        # Exercise length boundaries at both layers and errors after a
        # complete first offer. A decoder cannot stop at the first match.
        for label, payload, kind in [
            ("duplicate-inner", field(4, inner + left + inner), "DuplicateOffer"),
            ("duplicate-outer", decorated + canonical, "DuplicateOffer"),
            ("short-outer", canonical[:-1], "LengthExceedsInput"),
            ("short-inner", field(4, inner[:-1]), "LengthExceedsInput"),
            ("long-length", left + b"\x22" + varint(U64_MAX), "LengthExceedsInput"),
            ("short-varint", canonical + b"\x80", "TruncatedVarint"),
            ("non-minimal", field(4, left + b"\xca\xe1\x00" + inner[2:]), "NonMinimalVarint"),
            ("overflow", right + b"\x80" * 9 + b"\x02", "VarintOverflow"),
        ]:
            add(label, payload, "malformed", carrier_error={"kind": kind})
        for label, bad, error in [
            ("truncated", raw[:-1], {"kind": "Truncated"}),
            ("trailing", raw + b"\x00", {"kind": "TrailingBytes"}),
            ("floor", raw[:2] + b"\x06" + raw[3:], {"kind": "MinPqLevelOutOfRange", "level": 6}),
            ("duplicate", raw[:3] + b"\x02" + raw[-2:] * 2,
             {"kind": "DuplicateSuite", "suite": offer["suites"][-1]}),
        ]:
            add(label, field(4, left + field(PICR_OFFER, bad)), "malformed",
                carrier_error={"kind": "InvalidOffer"}, offer_error=error)
    return {"decode": decode}


def run_noise(path):
    env = dict(os.environ, PICR_NOISE_CASES=str(path))
    subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestSharedBPNoiseCarrierConformance$", "."],
        cwd=IMPL / "picr-libp2p-go", env=env, check=True,
    )
    subprocess.run(
        ["cargo", "test", "--lib", "bp_t_noise::tests::shared_decode_vectors_match_byte_for_byte"],
        cwd=IMPL / "picr-libp2p-rs", env=env, check=True,
    )


def negotiation_expectation(data, role, model):
    """What the independent model of tools/test_negotiation_check.py does with
    one frame read followed by a message decode."""
    reader = model.read_frame()
    want = next(reader)
    pos = 0
    try:
        while True:
            if pos + want > len(data):
                return {"result": "closed"}
            chunk = data[pos : pos + want]
            pos += want
            want = reader.send(chunk)
    except StopIteration as done:
        raw, line = done.value
    except model.Refused as refused:
        return {"result": "refused", "kind": refused.kind}
    try:
        protocols = model.decode(line, role)
    except model.Refused as refused:
        return {"result": "refused", "kind": refused.kind, "raw_hex": raw.hex()}
    return {"result": "message", "protocols": protocols, "raw_hex": raw.hex()}


def negotiation(rng, cases):
    """Random and damaged negotiation frames; the model decides the outcome."""
    tools = Path(__file__).resolve().parent
    sys.path.insert(0, str(tools))
    import test_negotiation_check as model
    sys.path.remove(str(tools))

    universe = ["/tls/1.0.0", "/noise", "/noise-pq", "/yamux/1.0.0", "/x" + "y" * 40]
    decode = []
    for index in range(cases):
        role = rng.choice(["dialer", "listener"])
        protocols = rng.sample(universe, rng.randrange(1, len(universe) + 1))
        base = model.encode(role, protocols)
        line = f"/picr/negotiation/0.1.0:{role}:{','.join(protocols)}\n".encode()

        def add(label, payload):
            decode.append({
                "name": f"generated-{index}-{label}",
                "frame_hex": payload.hex(),
                "role": role,
                "expect": negotiation_expectation(payload, role, model),
            })

        add("clean", base)
        flipped = bytearray(base)
        flipped[rng.randrange(len(flipped))] ^= 1 << rng.randrange(8)
        add("flip", bytes(flipped))
        add("truncate", base[: rng.randrange(len(base))])
        add("trailing", base + rng.randbytes(rng.randrange(1, 12)))
        # Length-prefix damages reach the frame reader before the message.
        if len(line) < 128:
            add("nonminimal", bytes([0x80 | len(line), 0]) + line)
        add("three-byte", b"\x82\x80" + line)
        add("over-limit", b"\x87\x08" + line[:1031])
        add("zero-length", b"\x00" + base)
        add("empty", b"")
        add("no-newline", model.frame(line[:-1] + rng.randbytes(1)))
        # A well-formed frame around a broken message.
        add("other-role", model.encode("listener" if role == "dialer" else "dialer", protocols))
        add("other-version", model.frame(b"/picr/negotiation/9.9.9:" + role.encode() + b":" + b",".join(p.encode() for p in protocols) + b"\n"))
        add("empty-list", model.frame(f"/picr/negotiation/0.1.0:{role}:\n".encode()))
        add("duplicate", model.frame(f"/picr/negotiation/0.1.0:{role}:{protocols[0]},{protocols[0]}\n".encode()))
        add("no-slash", model.frame(f"/picr/negotiation/0.1.0:{role}:plain\n".encode()))
        add("bad-char", model.frame(f"/picr/negotiation/0.1.0:{role}:/has space\n".encode()))
        add("not-text", model.frame(bytes([0x2f, 0xff, 0xfe]) + line[3:]))
        add("trailing-nul", model.frame(line[:-1] + b"\x00\n"))
    return {"decode": decode}


def run_negotiation(path):
    env = dict(os.environ, PICR_NEGOTIATION_CASES=str(path))
    commands = [
        ("picr-libp2p-go",
         ["go", "test", "-count=1", "-run", "^TestSharedNegotiationDecodeConformance$", "."]),
        ("picr-libp2p-rs",
         ["cargo", "test", "--lib", "negotiation::tests::generated_decode_cases_match_the_model"]),
        ("picr-libp2p-js",
         ["node", "--test", "test/negotiation_generated.test.ts"]),
        ("picr-libp2p-py",
         [env.get("PICR_PY", sys.executable), "tests/test_negotiation.py"]),
    ]
    for directory, command in commands:
        subprocess.run(command, cwd=IMPL / directory, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("codec", choices=["snapshots", "noise", "negotiation"])
    parser.add_argument("--seed", type=int, default=20261222)
    parser.add_argument("--cases", type=int, default=64)
    args = parser.parse_args()
    if args.cases < 1:
        parser.error("--cases must be positive")
    generate, run = {
        "snapshots": (snapshots, run_snapshots),
        "noise": (noise, run_noise),
        "negotiation": (negotiation, run_negotiation),
    }[args.codec]
    data = generate(random.Random(args.seed), args.cases)
    counts = ", ".join(f"{len(group)} {key}" for key, group in data.items())
    print(f"seed {args.seed}, {counts}", flush=True)
    with tempfile.TemporaryDirectory(prefix="picr-codecs-") as work:
        path = Path(work).resolve() / "cases.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        run(path)


if __name__ == "__main__":
    main()
