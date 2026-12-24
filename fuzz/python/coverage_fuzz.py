#!/usr/bin/env python3

import argparse
import asyncio
import hashlib
import importlib.util
import json
import os
import random
import resource
import struct
import sys
import time
import types
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl" / "picr-py"))

import picr.offer as offer_module
import picr.persist as persist_module
import picr.pin as pin_module
import picr._validation as validation_module
from picr.offer import Offer, OfferError
from picr.persist import (
    _decode_snapshot,
    _encode_snapshot,
    load_pin_store_with_report,
    PinSnapshotError,
)
from picr.pin import PinPolicy, PinStore
from picr.suite import MAX_PQ_LEVEL

# picr_libp2p.negotiation is stdlib only, so it loads without picr_libp2p's
# package init and its libp2p dependency. A stub parent package gives its
# relative imports (._errors) the directory they resolve against.
_pkg_dir = ROOT / "impl" / "picr-libp2p-py" / "picr_libp2p"
_pkg = types.ModuleType("picr_libp2p")
_pkg.__path__ = [str(_pkg_dir)]
sys.modules["picr_libp2p"] = _pkg
_negotiation_spec = importlib.util.spec_from_file_location(
    "picr_libp2p.negotiation",
    _pkg_dir / "negotiation.py",
)
negotiation_module = importlib.util.module_from_spec(_negotiation_spec)
# dataclasses resolves string annotations through sys.modules[cls.__module__].
sys.modules[_negotiation_spec.name] = negotiation_module
_negotiation_spec.loader.exec_module(negotiation_module)


class FuzzStepLimit(Exception):
    pass


def module_code_objects(module):
    seen = set()
    output = []

    def add_code(code):
        if code in seen or code.co_filename != module.__file__:
            return
        seen.add(code)
        output.append(code)
        for value in code.co_consts:
            if isinstance(value, types.CodeType):
                add_code(value)

    def add_object(value):
        if isinstance(value, types.FunctionType):
            add_code(value.__code__)
        elif isinstance(value, (classmethod, staticmethod)):
            add_code(value.__func__.__code__)
        elif isinstance(value, type):
            for nested in value.__dict__.values():
                add_object(nested)

    for value in vars(module).values():
        add_object(value)
    return output


class CoverageMonitor:
    def __init__(self, modules, step_limit):
        self.step_limit = step_limit
        self.counts = {}
        self.steps = 0
        self.monitoring = sys.monitoring
        self.tool = self.monitoring.COVERAGE_ID
        self.codes = []
        self.instrumented_lines = set()
        for module in modules:
            self.codes.extend(module_code_objects(module))
        for code in self.codes:
            for _, _, line_number in code.co_lines():
                if line_number is not None:
                    self.instrumented_lines.add((code.co_filename, line_number))
        self.events = self.monitoring.events.LINE
        if hasattr(self.monitoring.events, "BRANCH"):
            self.events |= self.monitoring.events.BRANCH
        self.monitoring.use_tool_id(self.tool, "picr-coverage-fuzz")
        self.monitoring.register_callback(
            self.tool, self.monitoring.events.LINE, self.line
        )
        if hasattr(self.monitoring.events, "BRANCH"):
            self.monitoring.register_callback(
                self.tool, self.monitoring.events.BRANCH, self.branch
            )
        for code in self.codes:
            self.monitoring.set_local_events(self.tool, code, self.events)

    def count_event(self, key):
        self.steps += 1
        if self.steps > self.step_limit:
            raise FuzzStepLimit(
                f"input exceeded {self.step_limit} monitored Python coverage events"
            )
        self.counts[key] = self.counts.get(key, 0) + 1

    def line(self, code, line_number):
        self.count_event(("L", code.co_filename, line_number))

    def branch(self, code, instruction_offset, destination_offset):
        self.count_event(("B", code.co_filename, instruction_offset, destination_offset))

    def begin(self):
        self.counts.clear()
        self.steps = 0

    def finish(self):
        return dict(self.counts)

    def close(self):
        for code in self.codes:
            self.monitoring.set_local_events(self.tool, code, 0)
        if hasattr(self.monitoring, "clear_tool_id"):
            self.monitoring.clear_tool_id(self.tool)
        else:
            for event in (self.monitoring.events.LINE,
                          getattr(self.monitoring.events, "BRANCH", None)):
                if event is not None:
                    self.monitoring.register_callback(self.tool, event, None)
        self.monitoring.free_tool_id(self.tool)


def count_bucket(count):
    for bucket in (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024):
        if count <= bucket:
            return bucket
    return 2048


def coverage_features(counts):
    return frozenset((key, count_bucket(count)) for key, count in counts.items())


@dataclass
class CorpusEntry:
    data: bytes
    features: frozenset


def mutate(rng, corpus, max_len):
    base = bytearray(rng.choice(corpus).data)
    mutations = 1 + rng.randrange(4)
    for _ in range(mutations):
        op = rng.randrange(8)
        if not base or op == 0:
            position = rng.randrange(len(base) + 1)
            length = 1 + rng.randrange(8)
            base[position:position] = bytes(rng.randrange(256) for _ in range(length))
        elif op == 1:
            position = rng.randrange(len(base))
            base[position] ^= 1 << rng.randrange(8)
        elif op == 2:
            position = rng.randrange(len(base))
            base[position] = rng.randrange(256)
        elif op == 3 and len(base) > 1:
            position = rng.randrange(len(base))
            length = 1 + rng.randrange(min(16, len(base) - position))
            del base[position : position + length]
        elif op == 4 and len(base) > 1:
            position = rng.randrange(len(base))
            length = 1 + rng.randrange(min(16, len(base) - position))
            chunk = bytes(base[position : position + length])
            insert = rng.randrange(len(base) + 1)
            base[insert:insert] = chunk
        elif op == 5 and len(corpus) > 1:
            other = rng.choice(corpus).data
            if other:
                cut_left = rng.randrange(len(base) + 1)
                cut_right = rng.randrange(len(other) + 1)
                base = bytearray(base[:cut_left] + other[cut_right:])
        elif op == 6:
            position = rng.randrange(len(base))
            choice = rng.choice(
                [
                    b"\x00",
                    b"\x01",
                    b"\xff",
                    b"\x40",
                    b"\x7f",
                    b"\x80",
                    b"PICRPINS",
                    struct.pack("<Q", rng.randrange(1 << 64)),
                    struct.pack(">Q", rng.randrange(1 << 64)),
                ]
            )
            base[position:position] = choice
        else:
            position = rng.randrange(len(base))
            width = 1 + rng.randrange(min(8, len(base) - position))
            base[position : position + width] = bytes(
                rng.randrange(256) for _ in range(width)
            )
        if len(base) > max_len:
            excess = len(base) - max_len
            position = rng.randrange(len(base) - excess + 1)
            del base[position : position + excess]
    return bytes(base)


def offer_target(data, context):
    try:
        offer = Offer.decode(data)
    except OfferError:
        return
    encoded = offer.encode()
    if encoded != data:
        raise AssertionError(
            f"decode/encode round trip changed bytes: input {data.hex()}, encoded {encoded.hex()}"
        )
    decoded_again = Offer.decode(encoded)
    if decoded_again != offer:
        raise AssertionError("offer round trip changed value")


def snapshot_bytes(data):
    if not data:
        return b"", 1000, 1, False
    flags = data[0]
    payload = data[1:]
    capacity = 1 + ((flags >> 2) & 0x7)
    now = 1000 + (flags >> 5) * 300
    use_file = (flags & 2) != 0
    if flags & 1:
        payload = payload + struct.pack("<I", zlib.crc32(payload) & 0xFFFFFFFF)
    return payload, now, capacity, use_file


def snapshot_target(data, context):
    snapshot, now, capacity, use_file = snapshot_bytes(data)
    try:
        records = _decode_snapshot("fuzz", snapshot, capacity)
    except PinSnapshotError:
        return
    if len(records) > capacity:
        raise AssertionError("decoded records exceed capacity")
    for peer, pin in records:
        if len(peer.encode("utf-8")) > 1024:
            raise AssertionError("decoded oversize key")
        if pin.level > MAX_PQ_LEVEL:
            raise AssertionError("decoded level above maximum")
        if pin.level == 0 and not pin.binding:
            raise AssertionError("decoded record without evidence")

    policy = PinPolicy(capacity=capacity)
    store = PinStore(policy)
    for peer, pin in records:
        if not store.restore(peer, pin):
            raise AssertionError("validated snapshot record was rejected")
    encoded = _encode_snapshot("fuzz", store.iter())
    if encoded != snapshot:
        raise AssertionError("snapshot round trip changed bytes")
    if _decode_snapshot("fuzz", encoded, capacity) != records:
        raise AssertionError("snapshot round trip changed records")

    if use_file:
        path = context["snapshot_path"]
        path.write_bytes(snapshot)
        report = load_pin_store_with_report(path, policy, now)
        if report.future_records != sum(pin.last_refreshed > now for _, pin in records):
            raise AssertionError("wrong count of future records")
        if list(report.store.iter()) != records:
            raise AssertionError("file reader records differ")


def negotiation_target(data, context):
    class Conn:
        def __init__(self, buf):
            self.buf = buf
            self.pos = 0

        async def read(self, count=None):
            if count is None:
                count = len(self.buf) - self.pos
            chunk = self.buf[self.pos : self.pos + count]
            self.pos += len(chunk)
            return chunk

    conn = Conn(data)
    try:
        line = asyncio.run(
            negotiation_module.read_frame(conn, context["session"])
        )
    except (EOFError, negotiation_module.NegotiationError):
        return
    if not line.startswith(negotiation_module._PREFIX):
        return
    for role in ("dialer", "listener"):
        try:
            protocols = negotiation_module.decode_message(line, role)
        except ValueError:
            continue
        # A decoded message has exactly one encoding: its own.
        encoded = negotiation_module.encode_message(role, protocols)
        if encoded != data[: conn.pos]:
            raise AssertionError("message round trip changed bytes")
        negotiation_module.check_protocols(
            protocols, protocols, context["self_session"](protocols)
        )


def write_current(fd, data, max_len):
    header = struct.pack("<I", len(data))
    os.pwrite(fd, header + data, 0)


def iso_now():
    return datetime.now(timezone.utc).isoformat()


class CoverageFuzzer:
    def __init__(self, args, target, context, modules):
        self.args = args
        self.target = target
        self.context = context
        self.monitor = CoverageMonitor(modules, args.step_limit)
        self.rng = random.Random(args.seed)
        self.corpus = []
        self.seen_inputs = set()
        self.global_features = set()
        self.seed_executions = 0
        self.fuzz_executions = 0
        self.crashed = False
        self.artifact = None
        self.corpus_dir = args.run_root / "corpus" / args.target
        self.artifact_dir = args.run_root / "artifacts" / args.target
        self.corpus_dir.mkdir(parents=True, exist_ok=True)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        current_dir = args.run_root / "current"
        current_dir.mkdir(parents=True, exist_ok=True)
        self.current_fd = os.open(
            current_dir / f"{args.target}.bin", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )

    def close(self):
        os.close(self.current_fd)
        self.monitor.close()

    def execute(self, data):
        write_current(self.current_fd, data, self.args.max_len)
        self.monitor.begin()
        try:
            self.target(data, self.context)
            counts = self.monitor.finish()
            return coverage_features(counts), None
        except Exception as error:
            counts = self.monitor.finish()
            return coverage_features(counts), error

    def accept(self, data, save):
        features, error = self.execute(data)
        digest = hashlib.sha256(data).hexdigest()
        if error is not None:
            self.crashed = True
            artifact = self.artifact_dir / f"crash-{digest}.bin"
            artifact.write_bytes(data)
            metadata = self.artifact_dir / f"crash-{digest}.json"
            metadata.write_text(
                json.dumps(
                    {
                        "target": self.args.target,
                        "error": repr(error),
                        "type": type(error).__name__,
                        "length": len(data),
                        "sha256": digest,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            self.artifact = str(artifact)
            raise error
        new_features = set(features) - self.global_features
        interesting = bool(new_features)
        if digest not in self.seen_inputs and (interesting or not save):
            self.seen_inputs.add(digest)
            self.corpus.append(CorpusEntry(data, features))
            if save and interesting:
                (self.corpus_dir / digest).write_bytes(data)
        if new_features:
            self.global_features.update(new_features)
        return features

    def load_inputs(self):
        seed_dir = self.args.seed_corpus_root / self.args.target
        inputs = []
        if seed_dir.is_dir():
            inputs.extend(path.read_bytes() for path in sorted(seed_dir.iterdir()) if path.is_file())
        if self.corpus_dir.is_dir():
            inputs.extend(path.read_bytes() for path in sorted(self.corpus_dir.iterdir()) if path.is_file())
        for data in inputs:
            if len(data) <= self.args.max_len:
                self.accept(data, save=False)
                self.seed_executions += 1
        if not self.corpus:
            self.accept(b"", save=False)
            self.seed_executions += 1

    def run(self):
        started = iso_now()
        monotonic_start = time.monotonic()
        self.load_inputs()
        fuzz_started = iso_now()
        deadline = time.monotonic() + self.args.seconds
        next_report = time.monotonic() + self.args.report_interval
        while time.monotonic() < deadline:
            data = mutate(self.rng, self.corpus, self.args.max_len)
            self.accept(data, save=True)
            self.fuzz_executions += 1
            now = time.monotonic()
            if now >= next_report:
                print(
                    json.dumps(
                        {
                            "event": "progress",
                            "target": self.args.target,
                            "elapsed": round(now - monotonic_start, 3),
                            "fuzz_executions": self.fuzz_executions,
                            "corpus": len(self.corpus),
                            "coverage_features": len(self.global_features),
                        },
                        sort_keys=True,
                    ),
                    flush=True,
                )
                next_report = now + self.args.report_interval
        ended = iso_now()
        return {
            "event": "summary",
            "target": self.args.target,
            "start": started,
            "fuzz_start": fuzz_started,
            "end": ended,
            "wall_seconds": round(time.monotonic() - monotonic_start, 3),
            "requested_fuzz_seconds": self.args.seconds,
            "seed": self.args.seed,
            "seed_executions": self.seed_executions,
            "fuzz_executions": self.fuzz_executions,
            "total_executions": self.seed_executions + self.fuzz_executions,
            "corpus": len(self.corpus),
            "coverage_features": len(self.global_features),
            "coverage_lines": len(
                {key for key, _ in self.global_features if key[0] == "L"}
            ),
            "coverage_branches": len(
                {key for key, _ in self.global_features if key[0] == "B"}
            ),
            "instrumented_lines": len(self.monitor.instrumented_lines),
            "crashed": self.crashed,
            "artifact": self.artifact,
        }


def target_parts(name, run_root):
    if name == "offer":
        return offer_target, {}, [offer_module, validation_module]
    if name == "negotiation":
        session = negotiation_module.NegotiationSession(
            peer_id="peer", role="dialer", own=("/a",), ran="/a"
        )
        context = {
            "session": session,
            "self_session": lambda protocols: session.__class__(
                peer_id="peer", role="dialer", own=protocols, ran=protocols[0]
            ),
        }
        return negotiation_target, context, [negotiation_module]
    context = {"snapshot_path": run_root / "current" / "pin-snapshot-input.bin"}
    return snapshot_target, context, [persist_module, pin_module, validation_module]


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", choices=("offer", "pin_snapshot", "negotiation"))
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--seed", type=int, default=20261222)
    parser.add_argument("--max-len", type=int, default=2048)
    parser.add_argument("--step-limit", type=int, default=100000)
    parser.add_argument("--memory-mb", type=int, default=2048)
    parser.add_argument("--report-interval", type=float, default=5.0)
    parser.add_argument(
        "--seed-corpus-root", type=Path, default=ROOT / "fuzz" / "rust" / "corpus"
    )
    parser.add_argument(
        "--run-root",
        type=Path,
        default=Path(os.environ.get("TMPDIR", "/tmp")) / "picr-python-fuzz-run",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    args.run_root = args.run_root.resolve()
    args.run_root.mkdir(parents=True, exist_ok=True)
    if args.memory_mb > 0:
        limit = args.memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    target, context, modules = target_parts(args.target, args.run_root)
    fuzzer = CoverageFuzzer(args, target, context, modules)
    try:
        summary = fuzzer.run()
        print(json.dumps(summary, sort_keys=True), flush=True)
    finally:
        fuzzer.close()


if __name__ == "__main__":
    main()
