"""Reference model of the negotiation check in spec/bp-c-libp2p.md.

The model is separate from the four guards. It has two jobs:

- run every case in tests/vectors/bp_c_libp2p.json, so that the file is
  checked by something other than the code that uses it;
- try every combination of protocol lists, plaintext tampering and peers with
  or without the check, up to a small size, and test the claims of the spec.

Each peer is a generator that asks for bytes and yields bytes. Nothing here
opens a connection. Run it with:

    python3 -m unittest discover -s tools -p 'test_negotiation_check.py'
"""

from __future__ import annotations

import itertools
import json
import unittest
from collections import Counter
from pathlib import Path

VECTORS = Path(__file__).resolve().parent.parent / "tests/vectors/bp_c_libp2p.json"

FAMILY = b"/picr/negotiation/"
PREFIX = FAMILY + b"0.1.0:"
MAX_FRAME = 1024


class Refused(Exception):
    def __init__(self, kind: str, expected: str | None = None) -> None:
        super().__init__(kind, expected)
        self.kind = kind
        self.expected = expected


class Closed(Exception):
    """The other side closed the connection."""


# Message (spec §2)


def frame(line: bytes) -> bytes:
    if len(line) > MAX_FRAME:
        raise ValueError("too long")
    if len(line) < 0x80:
        return bytes([len(line)]) + line
    return bytes([len(line) & 0x7F | 0x80, len(line) >> 7]) + line


HEADER = frame(b"/multistream/1.0.0\n")
NA = frame(b"na\n")


def valid_list(protocols: list[bytes]) -> bool:
    return (
        len(protocols) > 0
        and len(set(protocols)) == len(protocols)
        and all(p[:1] == b"/" and len(p) > 1 for p in protocols)
        and all(0x21 <= c <= 0x7E and c != 0x2C for p in protocols for c in p)
    )


def encode(role: str, protocols: list[str]) -> bytes:
    ids = [p.encode() for p in protocols]
    if not valid_list(ids):
        raise ValueError("bad list")
    return frame(PREFIX + role.encode() + b":" + b",".join(ids) + b"\n")


def decode(line: bytes, sender: str) -> list[str]:
    start = PREFIX + sender.encode() + b":"
    if not line.startswith(start) or not line.endswith(b"\n"):
        raise Refused("Malformed")
    ids = line[len(start) : -1].split(b",")
    if not valid_list(ids):
        raise Refused("Malformed")
    return [p.decode("ascii") for p in ids]


def read_frame():
    """Read one frame. Returns the raw bytes and the line inside it."""
    first = yield 1
    length, raw = first[0], first
    if length & 0x80:
        second = yield 1
        if second[0] & 0x80 or second[0] == 0:
            raise Refused("Unexpected")
        length, raw = length & 0x7F | second[0] << 7, first + second
    if not 0 < length <= MAX_FRAME:
        raise Refused("Unexpected")
    line = yield length
    if line[-1:] != b"\n":
        raise Refused("Unexpected")
    return raw + line, line


# Check (spec §4)


def select(dialer: list[str], listener: list[str]) -> str | None:
    return next((p for p in dialer if p in listener), None)


def check(dialer: list[str], listener: list[str], ran: str) -> None:
    expected = select(dialer, listener)
    if expected is None:
        raise Refused("NoCommonProtocol")
    if expected != ran:
        raise Refused("Mismatch", expected)


# Exchange (spec §3). The return value says whether the peer runs the check,
# and has the bytes that the local muxer negotiation still has to read.


def dial(own: list[str], ran: str):
    yield HEADER + encode("dialer", own)
    _, line = yield from read_frame()
    if line != HEADER[1:]:
        raise Refused("Unexpected")
    _, line = yield from read_frame()
    if line == NA[1:]:
        return False, HEADER
    if not line.startswith(PREFIX):
        raise Refused("Unexpected")
    check(own, decode(line, "listener"), ran)
    return True, HEADER


def listen(own: list[str], ran: str):
    raw, line = yield from read_frame()
    if line != HEADER[1:]:
        raise Refused("Unexpected")
    yield HEADER
    while True:
        raw, line = yield from read_frame()
        if line.startswith(PREFIX):
            remote = decode(line, "dialer")
            yield encode("listener", own)
            check(remote, own, ran)
            return True, HEADER
        if not line.startswith(FAMILY):
            return False, HEADER + raw
        yield NA


# The rest of the stack: a plain multistream-select muxer negotiation, and the
# rule of spec §6.3 for running it after an exchange.


def dial_muxer(muxers: list[str]):
    yield HEADER + frame(muxers[0].encode() + b"\n")
    _, line = yield from read_frame()
    if line != HEADER[1:]:
        raise Refused("Unexpected")
    for index, muxer in enumerate(muxers):
        if index > 0:
            yield frame(muxer.encode() + b"\n")
        _, line = yield from read_frame()
        if line == muxer.encode() + b"\n":
            return muxer
        if line != NA[1:]:
            raise Refused("Unexpected")
    raise Closed()


def listen_muxer(muxers: list[str]):
    _, line = yield from read_frame()
    if line != HEADER[1:]:
        raise Refused("Unexpected")
    yield HEADER
    while True:
        raw, line = yield from read_frame()
        muxer = line[:-1].decode()
        if muxer in muxers:
            yield raw
            return muxer
        yield NA


def replayed(inner, unread: bytes):
    """Run inner so that it does not notice the finished exchange."""
    drop = HEADER
    data = None
    while True:
        try:
            step = inner.send(data)
        except StopIteration as stop:
            return stop.value
        data = None
        if isinstance(step, bytes):
            same = min(len(step), len(drop))
            assert step[:same] == drop[:same]
            drop, rest = drop[same:], step[same:]
            if rest:
                yield rest
        else:
            taken, unread = unread[:step], unread[step:]
            if len(taken) < step:
                taken += yield step - len(taken)
            data = taken


def peer(role: str, own: list[str], ran: str, checks: bool, required: bool):
    """One peer after the security handshake. Returns (state, muxer)."""
    muxers = ["/yamux/1.0.0", "/mplex/6.7.0"]
    if role == "dialer":
        muxers.reverse()
    negotiate = dial_muxer if role == "dialer" else listen_muxer
    if not checks:
        muxer = yield from negotiate(muxers)
        return "unaware", muxer
    verified, unread = yield from (dial if role == "dialer" else listen)(own, ran)
    if not verified and required:
        raise Refused("Absent")
    muxer = yield from replayed(negotiate(muxers), unread)
    return "verified" if verified else "absent", muxer


def connect(first, second):
    """Run two peers over a reliable channel. A peer that ends with an error
    closes the channel. Returns the result or the exception of each peer."""
    peers = [first, second]
    inbox = [b"", b""]
    want: list[int | None] = [None, None]
    results: list[object] = [None, None]
    done = [False, False]
    failed = [False, False]
    while not all(done):
        progress = False
        for me in (0, 1):
            if done[me]:
                continue
            if want[me] is not None and len(inbox[me]) < want[me]:
                if not failed[1 - me]:
                    continue
                results[me], done[me], failed[me], progress = Closed(), True, True, True
                peers[me].close()
                continue
            data = None
            if want[me] is not None:
                data, inbox[me] = inbox[me][: want[me]], inbox[me][want[me] :]
                want[me] = None
            progress = True
            try:
                step = peers[me].send(data)
            except StopIteration as stop:
                results[me], done[me] = stop.value, True
                continue
            except (Refused, Closed) as error:
                results[me], done[me], failed[me] = error, True, True
                continue
            if isinstance(step, bytes):
                inbox[1 - me] += step
            else:
                want[me] = step
        if not progress:
            raise AssertionError("both peers wait for each other")
    return results


def drive(generator, receive: bytes) -> tuple[bytes, object, bytes]:
    """Run one side against recorded bytes. Returns what it sent, its result
    and the bytes that it did not read."""
    sent, data = b"", None
    try:
        while True:
            step = generator.send(data)
            data = None
            if isinstance(step, bytes):
                sent += step
            elif len(receive) < step:
                generator.close()
                return sent, Closed(), receive
            else:
                data, receive = receive[:step], receive[step:]
    except StopIteration as stop:
        return sent, stop.value, receive
    except Refused as error:
        return sent, error, receive


class VectorTests(unittest.TestCase):
    """Every case of the shared vector file."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))

    def test_file(self) -> None:
        self.assertEqual(self.vectors["version"], 1)
        for key in ("messages", "malformed_messages", "malformed_frames", "check", "exchanges"):
            names = [case["name"] for case in self.vectors[key]]
            self.assertGreater(len(names), 0)
            self.assertEqual(len(set(names)), len(names), key)

    def test_messages(self) -> None:
        for case in self.vectors["messages"]:
            with self.subTest(case["name"]):
                data = bytes.fromhex(case["hex"])
                self.assertEqual(encode(case["role"], case["protocols"]), data)
                _, (raw, line), rest = drive(read_frame(), data)
                self.assertEqual((raw, rest), (data, b""))
                self.assertEqual(decode(line, case["role"]), case["protocols"])

    def test_malformed_messages(self) -> None:
        for case in self.vectors["malformed_messages"]:
            with self.subTest(case["name"]):
                _, (_, line), rest = drive(read_frame(), bytes.fromhex(case["hex"]))
                self.assertEqual(rest, b"")
                self.assertTrue(line.startswith(PREFIX))
                with self.assertRaises(Refused) as caught:
                    decode(line, case["role"])
                self.assertEqual(caught.exception.kind, "Malformed")

    def test_malformed_frames(self) -> None:
        for case in self.vectors["malformed_frames"]:
            with self.subTest(case["name"]):
                _, result, _ = drive(read_frame(), bytes.fromhex(case["hex"]))
                self.assertIsInstance(result, Refused)
                self.assertEqual(result.kind, "Unexpected")

    def test_check(self) -> None:
        for case in self.vectors["check"]:
            with self.subTest(case["name"]):
                try:
                    check(case["dialer"], case["listener"], case["ran"])
                    result = {"ok": case["ran"]}
                except Refused as error:
                    result = {"error": {"kind": error.kind}}
                    if error.expected is not None:
                        result["error"]["expected"] = error.expected
                self.assertEqual(result, case["result"])

    def test_exchanges(self) -> None:
        for case in self.vectors["exchanges"]:
            with self.subTest(case["name"]):
                run = dial if case["role"] == "dialer" else listen
                sent, result, rest = drive(
                    run(case["protocols"], case["ran"]), bytes.fromhex(case["receive"])
                )
                self.assertEqual(sent.hex(), case["send"])
                if isinstance(result, Closed):
                    found: object = {"error": {"kind": "Closed"}}
                elif isinstance(result, Refused):
                    found = {"error": {"kind": result.kind}}
                    if result.expected is not None:
                        found["error"]["expected"] = result.expected
                else:
                    self.assertEqual(rest, b"")
                    verified, unread = result
                    found = "verified" if verified else "absent"
                self.assertEqual(found, case["result"])
                # Every exchange that does not refuse has a replay.
                self.assertEqual("replay" in case, isinstance(found, str))
                if isinstance(found, str):
                    self.check_replay(case["replay"], unread)

    def check_replay(self, replay: dict, unread: bytes) -> None:
        local_write = bytes.fromhex(replay["local_write"])
        local_read = bytes.fromhex(replay["local_read"])

        def local():
            yield local_write
            return (yield len(local_read))

        sent, result, rest = drive(
            replayed(local(), unread), bytes.fromhex(replay["channel_read"])
        )
        self.assertEqual(sent.hex(), replay["channel_write"])
        self.assertEqual((result, rest), (local_read, b""))


UNIVERSE = ["/a", "/b", "/c"]


def ordered_lists():
    for size in range(1, len(UNIVERSE) + 1):
        for choice in itertools.permutations(UNIVERSE, size):
            yield list(choice)


class ModelTests(unittest.TestCase):
    """Every combination of lists, tampering and deployment.

    The attacker controls the plaintext negotiation, so it chooses for each
    peer which protocol of that peer's own list runs. The security handshake
    then succeeds when both peers run the same protocol. `/b` and `/c` share
    one handshake in half of the runs, to cover ids that a real handshake
    would not tell apart. Afterwards the attacker can only cut the channel.
    """

    def outcomes(self):
        modes = [(False, False), (True, False), (True, True)]
        for dialer, listener in itertools.product(ordered_lists(), ordered_lists()):
            for dialer_ran, listener_ran in itertools.product(dialer, listener):
                for shared in (False, True):
                    kinds = [
                        "/b" if shared and p == "/c" else p
                        for p in (dialer_ran, listener_ran)
                    ]
                    if kinds[0] != kinds[1]:
                        continue  # the security handshake fails
                    for dialer_mode, listener_mode in itertools.product(modes, modes):
                        results = connect(
                            peer("dialer", dialer, dialer_ran, *dialer_mode),
                            peer("listener", listener, listener_ran, *listener_mode),
                        )
                        yield (dialer, listener, dialer_ran, listener_ran, dialer_mode, listener_mode, results)

    def test_every_combination(self) -> None:
        seen: Counter[str] = Counter()
        for dialer, listener, dialer_ran, listener_ran, dialer_mode, listener_mode, results in self.outcomes():
            context = (dialer, listener, dialer_ran, listener_ran, dialer_mode, listener_mode, results)
            expected = select(dialer, listener)
            undisturbed = dialer_ran == listener_ran == expected
            both_check = dialer_mode[0] and listener_mode[0]
            accepted = [isinstance(result, tuple) for result in results]
            seen["runs"] += 1
            if both_check:
                # Accepted exactly when nobody changed the choice.
                self.assertEqual(all(accepted), undisturbed, context)
                self.assertEqual(any(accepted), undisturbed, context)
                if undisturbed:
                    self.assertEqual([r[0] for r in results], ["verified"] * 2, context)
                    seen["verified"] += 1
                else:
                    kinds = [r.kind for r in results if isinstance(r, Refused)]
                    self.assertGreater(len(kinds), 0, context)
                    self.assertLessEqual(set(kinds), {"Mismatch", "NoCommonProtocol"}, context)
                    if dialer_ran == listener_ran:
                        # Both peers see the reason, not only a closed channel.
                        self.assertEqual(len(kinds), 2, context)
                    seen["refused"] += 1
            elif dialer_mode[1] or listener_mode[1]:
                # Required on one side, missing on the other.
                self.assertFalse(any(accepted), context)
                requiring = results[0] if dialer_mode[1] else results[1]
                self.assertEqual(requiring.kind, "Absent", context)
                seen["required"] += 1
            else:
                # Same result as two peers without the check.
                self.assertTrue(all(accepted), context)
                states = {results[0][0], results[1][0]}
                self.assertNotIn("verified", states, context)
                if dialer_mode[0] or listener_mode[0]:
                    self.assertIn("absent", states, context)
                    seen["absent"] += 1
            if all(accepted):
                self.assertEqual(results[0][1], "/mplex/6.7.0", context)
                self.assertEqual(results[1][1], "/mplex/6.7.0", context)
        # Every branch above was reached, and the counts are stable.
        self.assertEqual(set(seen), {"runs", "verified", "refused", "required", "absent"})
        self.assertGreater(min(seen.values()), 100, seen)

    def test_a_dialer_continues_alike_after_both_results(self) -> None:
        """The muxer negotiation of a dialer gets the same bytes whatever the
        answer was, so its first muxer proposal is right in both cases."""
        own = ["/tls/1.0.0", "/noise"]
        found = set()
        for answer in (encode("listener", own), NA):
            _, result, rest = drive(dial(own, "/tls/1.0.0"), HEADER + answer)
            self.assertEqual(rest, b"")
            found.add(result[1])
        self.assertEqual(found, {HEADER})

    def test_cutting_the_channel_never_verifies(self) -> None:
        """An attacker who stops the traffic anywhere gets no accepted peer."""
        own = ["/tls/1.0.0", "/noise"]
        full = {
            "dialer": HEADER + encode("listener", own),
            "listener": HEADER + encode("dialer", own),
        }
        for role, run in (("dialer", dial), ("listener", listen)):
            for ran in own:
                for size in range(len(full[role])):
                    _, result, _ = drive(run(own, ran), full[role][:size])
                    self.assertIsInstance(result, Closed)


if __name__ == "__main__":
    unittest.main()
