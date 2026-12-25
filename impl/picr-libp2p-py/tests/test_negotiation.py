"""Tests of the experimental negotiation check that need no py-libp2p:
the shared vectors of spec/bp-c-libp2p.md, and the configuration rules
of the adapter with fake transports."""

import asyncio
import json
import os
import sys
import unittest
from collections import OrderedDict
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: F401
from picr_libp2p import (
    AUTHENTICATING_PROTOCOLS,
    Guard,
    GuardedUpgrader,
    NegotiationError,
    NegotiationErrorKind,
)
from picr_libp2p.negotiation import (
    NegotiationSession,
    check_protocols,
    decode_message,
    encode_message,
    read_frame,
    replay,
    run_negotiation,
)
from peer_ids import pid

VECTORS = json.loads(
    (ROOT.parents[1] / "tests/vectors/bp_c_libp2p.json").read_text()
)
TLS = "/tls/1.0.0"
NOISE = "/noise"


class FakeConn:
    """A secure connection that receives `received` in pieces of `size`
    bytes and keeps what is written."""

    def __init__(self, received=b"", size=4096):
        self.received = received
        self.size = size
        self.sent = b""

    async def read(self, n=None):
        n = self.size if n is None else min(n, self.size)
        data, self.received = self.received[:n], self.received[n:]
        return data

    async def write(self, data):
        self.sent += data


def run(coro):
    return asyncio.run(coro)


def session(ran=NOISE, role="dialer", own=(TLS, NOISE)):
    return NegotiationSession(peer_id="peer", role=role, own=own, ran=ran)


class VectorTest(unittest.TestCase):
    def assert_error(self, error, want):
        """Compare an exception with the vector notation."""
        if want["kind"] == "Closed":
            self.assertIsInstance(error, EOFError)
            return
        self.assertIsInstance(error, NegotiationError)
        self.assertEqual(error.kind, NegotiationErrorKind[want["kind"]])
        self.assertEqual(error.expected, want.get("expected"))

    def test_the_file_has_cases_of_every_type(self) -> None:
        self.assertEqual(VECTORS["version"], 1)
        for name in (
            "messages",
            "malformed_messages",
            "malformed_frames",
            "check",
            "exchanges",
        ):
            self.assertTrue(VECTORS[name], name)

    def test_messages(self) -> None:
        for case in VECTORS["messages"]:
            with self.subTest(case["name"]):
                wire = bytes.fromhex(case["hex"])
                protocols = tuple(case["protocols"])
                self.assertEqual(encode_message(case["role"], protocols), wire)
                conn = FakeConn(wire, 1)
                line = run(read_frame(conn, session()))
                self.assertEqual(conn.received, b"")
                self.assertEqual(decode_message(line, case["role"]), protocols)

    def test_a_long_message_keeps_the_low_bits_of_its_length(self) -> None:
        """The two-byte lengths of the shared vectors are 128 and 1024,
        whose low seven bits are zero."""
        protocols = tuple(f"/protocol-{i:02d}/1.0.0" for i in range(9))
        wire = encode_message("dialer", protocols)
        self.assertEqual(len(wire), 2 + 202)
        self.assertEqual(wire[:2], b"\xca\x01")
        conn = FakeConn(wire, 1)
        line = run(read_frame(conn, session()))
        self.assertEqual(conn.received, b"")
        self.assertEqual(decode_message(line, "dialer"), protocols)

    def test_a_session_is_a_frozen_value(self) -> None:
        value = session()
        self.assertEqual(hash(value), hash(session()))
        with self.assertRaises(FrozenInstanceError):
            value.ran = TLS

    def test_malformed_messages(self) -> None:
        for case in VECTORS["malformed_messages"]:
            with self.subTest(case["name"]):
                conn = FakeConn(bytes.fromhex(case["hex"]))
                line = run(read_frame(conn, session()))
                self.assertTrue(line.startswith(b"/picr/negotiation/0.1.0:"))
                with self.assertRaises(ValueError):
                    decode_message(line, case["role"])

    def test_malformed_frames(self) -> None:
        details = {
            "empty_frame": "the frame is empty",
            "length_not_shortest": "the frame length is not in its "
            "shortest form",
            "no_line_feed": "the frame does not end with a line feed",
        }
        for case in VECTORS["malformed_frames"]:
            with self.subTest(case["name"]):
                conn = FakeConn(bytes.fromhex(case["hex"]))
                with self.assertRaises(NegotiationError) as caught:
                    run(read_frame(conn, session()))
                self.assert_error(caught.exception, {"kind": "Unexpected"})
                detail = details.get(case["name"], "the frame is too long")
                self.assertEqual(
                    str(caught.exception),
                    "picr negotiation check refused connection with peer: "
                    f"unexpected answer: {detail}",
                )

    def test_check(self) -> None:
        for case in VECTORS["check"]:
            with self.subTest(case["name"]):
                lists = case["dialer"], case["listener"]
                if "ok" in case["result"]:
                    self.assertEqual(case["result"]["ok"], case["ran"])
                    check_protocols(*lists, session(case["ran"]))
                    continue
                with self.assertRaises(NegotiationError) as caught:
                    check_protocols(*lists, session(case["ran"]))
                self.assert_error(
                    caught.exception, case["result"]["error"]
                )

    def test_exchanges(self) -> None:
        for case in VECTORS["exchanges"]:
            for size in (1, 7, 4096):
                with self.subTest(case["name"], size=size):
                    self.play(case, size)

    def play(self, case, size) -> None:
        result, muxer = case["result"], case.get("replay")
        # The bytes after the exchange belong to the muxer, even if they
        # arrive together with its last frame.
        after = bytes.fromhex(muxer["channel_read"]) if muxer else b"after"
        received = bytes.fromhex(case["receive"])
        if isinstance(result, str):
            received += after
        conn = FakeConn(received, size)
        exchange = run_negotiation(
            conn,
            session(case["ran"], case["role"], tuple(case["protocols"])),
        )
        sent = bytes.fromhex(case["send"])
        if not isinstance(result, str):
            with self.assertRaises((NegotiationError, EOFError)) as caught:
                run(exchange)
            self.assert_error(caught.exception, result["error"])
            self.assertEqual(conn.sent, sent)
            return
        self.assertEqual(run(exchange), result == "verified")
        self.assertEqual((conn.sent, conn.received), (sent, after))
        # The muxer negotiation follows every exchange that does not refuse.
        self.assertIsNotNone(muxer)
        if muxer:
            # The local muxer negotiation does not notice the exchange.
            local_write = bytes.fromhex(muxer["local_write"])
            for start in range(0, len(local_write), size):
                run(conn.write(local_write[start : start + size]))
            sent += bytes.fromhex(muxer["channel_write"])
            self.assertEqual(conn.sent, sent)
            local_read = bytes.fromhex(muxer["local_read"])
            read = b""
            while len(read) < len(local_read):
                read += run(conn.read(len(local_read) - len(read)))
            self.assertEqual(read, local_read)
            self.assertEqual(conn.received, b"")


class ReplayTest(unittest.TestCase):
    def test_reads_continue_with_the_bytes_of_the_connection(self) -> None:
        conn = FakeConn(b"defgh")
        original = conn.read
        replay(conn, b"abc")
        self.assertEqual(run(conn.read(0)), b"")
        self.assertEqual(run(conn.read(1)), b"a")
        self.assertNotEqual(conn.read, original)
        # py-libp2p connections return exactly as many bytes as asked for.
        self.assertEqual(run(conn.read(4)), b"bcde")
        self.assertEqual(conn.read, original)
        self.assertEqual(run(conn.read(2)), b"fg")

    def test_a_read_without_a_count_returns_what_is_there(self) -> None:
        conn = FakeConn(b"def")
        replay(conn, b"abc")
        self.assertEqual(run(conn.read()), b"abc")
        self.assertEqual(run(conn.read()), b"def")

    def test_only_the_first_header_is_dropped(self) -> None:
        conn = FakeConn()
        original = conn.write
        replay(conn, b"unread")
        header = b"\x13/multistream/1.0.0\n"
        run(conn.write(header[:5]))
        run(conn.write(b""))
        run(conn.write(header[5:] + b"proposal"))
        self.assertEqual(conn.write, original)
        run(conn.write(header))
        self.assertEqual(conn.sent, b"proposal" + header)

    def test_a_muxer_negotiation_without_a_header_fails(self) -> None:
        for line in (b"\x0d/yamux/1.0.0\n", b"\x13/multistream/1.0.1\n"):
            conn = FakeConn()
            replay(conn, b"unread")
            with self.assertRaisesRegex(
                ValueError,
                "^picr negotiation check: the local muxer negotiation did "
                "not start with a multistream-select header$",
            ):
                run(conn.write(line))
            self.assertEqual(conn.sent, b"")


# Lists that no message can carry, and the reason.
UNUSABLE_LISTS = (
    ([], "the protocol list is empty"),
    (["noise"], 'protocol "noise" does not start with a slash and a name'),
    (["/"], 'protocol "/" does not start with a slash and a name'),
    (["/a,b"], 'protocol "/a,b" has a character that is not allowed'),
    (["/a b"], 'protocol "/a b" has a character that is not allowed'),
    (
        ["/a\x1b\x7f\x9b\xff\n"],
        r'protocol "/a\u001b\u007f\u009b\u00ff\n" has a character that is '
        "not allowed",
    ),
    ([f"/{'a' * 1000}"], "the protocol list needs 1035 bytes, the limit is 1024"),
)


class EncodeTest(unittest.TestCase):
    def test_lists_that_do_not_fit_are_rejected(self) -> None:
        for protocols, reason in (
            *UNUSABLE_LISTS,
            (["/a", "/b", "/a"], 'protocol "/a" is listed twice'),
        ):
            with self.assertRaises(ValueError) as caught:
                encode_message("listener", protocols)
            self.assertEqual(str(caught.exception), reason)


class FakeUpgrader:
    """A TransportUpgrader with the given security transports."""

    def __init__(self, transports):
        self.security_multistream = SimpleNamespace(
            transports=OrderedDict(transports)
        )
        self.upgrades = 0

    async def upgrade_security(self, raw_conn, is_initiator, peer_id=None):
        self.upgrades += 1


def upgrader(*protocols, **attributes):
    transport = SimpleNamespace(**attributes)
    return FakeUpgrader((protocol, transport) for protocol in protocols)


class ConfigurationTest(unittest.TestCase):
    def wrap(self, inner, **options):
        options = options or {"negotiation_check": True}
        return GuardedUpgrader(inner, Guard(), **options)

    def test_an_unusable_configuration_is_rejected(self) -> None:
        unknown = "is not known to authenticate the peer"
        cases = [
            (upgrader(*protocols), reason)
            for protocols, reason in UNUSABLE_LISTS
        ] + [
            (upgrader(TLS, "/plaintext/2.0.0"), f"/plaintext/2.0.0 {unknown}"),
            (upgrader("/other/1.0.0"), f"/other/1.0.0 {unknown}"),
            (
                upgrader(TLS, enable_autotls=True),
                "/tls/1.0.0 with AutoTLS does not always authenticate the peer",
            ),
            (
                upgrader(TLS, get_preferred_muxers=lambda: ["/yamux/1.0.0"]),
                "/tls/1.0.0 offers muxers inside the handshake",
            ),
        ]
        for inner, reason in cases:
            for option in ("negotiation_check", "require_negotiation_check"):
                with self.assertRaises(ValueError) as caught:
                    self.wrap(inner, **{option: True})
                self.assertEqual(
                    str(caught.exception), f"picr negotiation check: {reason}"
                )
            # The guard alone works with every list.
            self.wrap(inner, negotiation_check=False)

    def test_options_must_be_booleans(self) -> None:
        for option in ("negotiation_check", "require_negotiation_check"):
            with self.assertRaises(TypeError):
                self.wrap(upgrader(TLS), **{option: 1})

    def test_the_authenticating_set_decides_about_other_protocols(self) -> None:
        other = "/other/1.0.0"
        self.wrap(
            upgrader(TLS, other),
            authenticating=AUTHENTICATING_PROTOCOLS | {other},
            negotiation_check=True,
        )

    def test_a_list_that_changes_later_is_checked_again(self) -> None:
        inner = upgrader(TLS, NOISE)
        wrapped = self.wrap(inner)
        inner.security_multistream.transports["/plaintext/2.0.0"] = object()
        for is_initiator in (True, False):
            with self.assertRaisesRegex(ValueError, "/plaintext/2.0.0"):
                run(wrapped.upgrade_security(object(), is_initiator, pid("peer")))
        self.assertEqual(inner.upgrades, 0)

    def test_a_rejected_repeat_changes_nothing(self) -> None:
        guard = Guard()
        wrapped = GuardedUpgrader(upgrader("/plaintext/2.0.0"), guard)
        with self.assertRaises(ValueError):
            GuardedUpgrader(wrapped, guard, require_negotiation_check=True)
        self.assertFalse(wrapped._negotiation_check)
        self.assertFalse(wrapped._require_negotiation_check)


class GeneratedCasesTest(unittest.TestCase):
    """Replay the decode cases that tools/check_codec_properties.py
    negotiation writes into PICR_NEGOTIATION_CASES; the expected outcome
    comes from the independent model in tools/test_negotiation_check.py."""

    def test_generated_decode_cases(self) -> None:
        path = os.environ.get("PICR_NEGOTIATION_CASES")
        if not path:
            self.skipTest("PICR_NEGOTIATION_CASES is not set")
        cases = json.loads(Path(path).read_text())["decode"]
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(case["name"]):
                wire = bytes.fromhex(case["frame_hex"])
                conn = FakeConn(wire, 1)
                expect = case["expect"]
                try:
                    line = run(read_frame(conn, session()))
                except Exception as error:
                    if expect["result"] == "closed":
                        self.assertIsInstance(error, EOFError)
                    else:
                        self.assertEqual(expect["kind"], "Unexpected")
                        self.assertIsInstance(error, NegotiationError)
                        self.assertEqual(
                            error.kind, NegotiationErrorKind.Unexpected
                        )
                    continue
                raw = wire[: len(wire) - len(conn.received)]
                self.assertEqual(raw.hex(), expect["raw_hex"])
                if expect["result"] == "refused":
                    self.assertEqual(expect["kind"], "Malformed")
                    with self.assertRaises(ValueError):
                        decode_message(line, case["role"])
                    continue
                self.assertEqual(expect["result"], "message")
                protocols = decode_message(line, case["role"])
                self.assertEqual(list(protocols), expect["protocols"])
                self.assertEqual(encode_message(case["role"], protocols), raw)


if __name__ == "__main__":
    unittest.main()
