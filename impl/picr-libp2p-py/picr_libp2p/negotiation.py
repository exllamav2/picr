"""EXPERIMENTAL negotiation check of spec/bp-c-libp2p.md.

This is not normative and not part of draft v0.2. libp2p peers choose
between TLS and Noise in plaintext. After the security handshake, both
peers send the list of protocols they were willing to use through the
secured channel, and compare the result with the protocol that ran.

picr_libp2p.adapter runs the check on the connections of a swarm. This
module needs only the read() and write() methods of a secure
connection, so it works without a libp2p install.
"""

from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass
from typing import Any, Literal, Optional, Sequence, Tuple

from ._errors import FindableError

# Starts the message of every version.
_FAMILY = b"/picr/negotiation/"
# Starts the message of the version implemented here.
_PREFIX = _FAMILY + b"0.1.0:"
# The largest accepted frame body. go-libp2p and js-libp2p refuse longer
# multistream-select messages.
_MAX_FRAME = 1024
_ALLOWED = re.compile(r"[\x21-\x2b\x2d-\x7e]+")

# The role of a peer in multistream-select.
NegotiationRole = Literal["dialer", "listener"]


def _frame(line: bytes) -> bytes:
    """Add the length prefix of multistream-select. No line here needs
    more than two bytes for it."""
    size = len(line)
    prefix = [size] if size < 0x80 else [(size & 0x7F) | 0x80, size >> 7]
    return bytes(prefix) + line


_MULTISTREAM = b"/multistream/1.0.0\n"
_HEADER = _frame(_MULTISTREAM)
_NA = b"na\n"


class NegotiationErrorKind(enum.Enum):
    """Why the negotiation check refused a connection."""

    # Both peers support another protocol than the one that secured the
    # connection. Someone changed the plaintext negotiation.
    Mismatch = "Mismatch"
    # The two lists share no protocol, although one of them ran.
    NoCommonProtocol = "NoCommonProtocol"
    # The peer sent an invalid message.
    Malformed = "Malformed"
    # The peer sent something that is not part of the exchange.
    Unexpected = "Unexpected"
    # The peer does not run the check, and this host requires it.
    Absent = "Absent"


_REASONS = {
    NegotiationErrorKind.Mismatch: "both peers support {detail}, but the "
    "connection was secured with {ran}",
    NegotiationErrorKind.NoCommonProtocol: "the peers list no common "
    "security protocol, but the connection was secured with {ran}",
    NegotiationErrorKind.Malformed: "malformed message: {detail}",
    NegotiationErrorKind.Unexpected: "unexpected answer: {detail}",
    NegotiationErrorKind.Absent: "the peer does not run the check",
}


@dataclass(frozen=True)
class NegotiationSession:
    """A secured connection that the check looks at."""

    peer_id: str
    # The local role.
    role: NegotiationRole
    # The local protocols, in the order that multistream-select uses.
    own: Tuple[str, ...]
    # The protocol that secured the connection.
    ran: str


class NegotiationError(FindableError):
    """The negotiation check refused a connection.

    The connection is closed before muxer setup or application data, and
    the pin store has not seen the session. ran is the protocol that
    secured the connection. expected is the protocol that both lists
    select; it is set only for the kind Mismatch.
    """

    def __init__(
        self,
        kind: NegotiationErrorKind,
        session: NegotiationSession,
        detail: str = "",
    ) -> None:
        """detail is the expected protocol for Mismatch, and a
        description for the other kinds."""
        reason = _REASONS[kind].format(detail=detail, ran=session.ran)
        super().__init__(
            "picr negotiation check refused connection with "
            f"{session.peer_id}: {reason}"
        )
        self.kind = kind
        self.reason = reason
        self.peer_id: str = session.peer_id
        self.ran: str = session.ran
        self.expected: Optional[str] = (
            detail if kind is NegotiationErrorKind.Mismatch else None
        )


def _unexpected(session: NegotiationSession, detail: str) -> NegotiationError:
    return NegotiationError(NegotiationErrorKind.Unexpected, session, detail)


def _quote(protocol: str) -> str:
    """Quote a protocol id for an error text. The peer chooses its bytes,
    and the text can reach a terminal. The result is printable ASCII."""
    return json.dumps(protocol)


def _validate_protocols(protocols: Sequence[str]) -> None:
    """Check a list against spec section 2."""
    if not protocols:
        raise ValueError("the protocol list is empty")
    for index, protocol in enumerate(protocols):
        if not protocol.startswith("/") or len(protocol) < 2:
            raise ValueError(
                f"protocol {_quote(protocol)} does not start with a slash "
                "and a name"
            )
        if not _ALLOWED.fullmatch(protocol):
            raise ValueError(
                f"protocol {_quote(protocol)} has a character that is not "
                "allowed"
            )
        if protocol in protocols[:index]:
            raise ValueError(f"protocol {_quote(protocol)} is listed twice")


def encode_message(role: NegotiationRole, protocols: Sequence[str]) -> bytes:
    """The framed message for one role."""
    _validate_protocols(protocols)
    line = _PREFIX + f"{role}:{','.join(protocols)}\n".encode("ascii")
    if len(line) > _MAX_FRAME:
        raise ValueError(
            f"the protocol list needs {len(line)} bytes, the limit is "
            f"{_MAX_FRAME}"
        )
    return _frame(line)


def decode_message(line: bytes, sender: NegotiationRole) -> Tuple[str, ...]:
    """The protocols of one message. line includes the line feed."""
    start = _PREFIX + f"{sender}:".encode("ascii")
    if not line.startswith(start):
        raise ValueError(f"it is not a message of a {sender}")
    # Every byte is one character here, so an error can show all of them.
    protocols = tuple(line[len(start) : -1].decode("latin-1").split(","))
    _validate_protocols(protocols)
    return protocols


def check_protocols(
    dialer: Sequence[str],
    listener: Sequence[str],
    session: NegotiationSession,
) -> None:
    """Compare the protocol that ran with the one that an undisturbed
    multistream-select negotiation chooses: the first one of the dialer
    that the listener has."""
    expected = next((own for own in dialer if own in listener), None)
    if expected is None:
        raise NegotiationError(NegotiationErrorKind.NoCommonProtocol, session)
    if expected != session.ran:
        raise NegotiationError(
            NegotiationErrorKind.Mismatch, session, expected
        )


async def _read_exactly(conn: Any, count: int) -> bytes:
    data = b""
    while len(data) < count:
        received = await conn.read(count - len(data))
        if not received:
            raise EOFError("the connection was closed")
        data += received
    return data


async def read_frame(conn: Any, session: NegotiationSession) -> bytes:
    """Read exactly one frame and return its content, including the line
    feed. The bytes after it belong to the muxer."""
    length = (await _read_exactly(conn, 1))[0]
    if length & 0x80:
        high = (await _read_exactly(conn, 1))[0]
        if high == 0:
            raise _unexpected(
                session, "the frame length is not in its shortest form"
            )
        # If high announces a third byte, the result is above the limit.
        length = (length & 0x7F) | (high << 7)
    if length > _MAX_FRAME:
        raise _unexpected(session, "the frame is too long")
    if length == 0:
        raise _unexpected(session, "the frame is empty")
    line = await _read_exactly(conn, length)
    if not line.endswith(b"\n"):
        raise _unexpected(session, "the frame does not end with a line feed")
    return line


async def _read_header(conn: Any, session: NegotiationSession) -> None:
    if await read_frame(conn, session) != _MULTISTREAM:
        raise _unexpected(
            session, "the peer did not send a multistream-select header"
        )


def _decode_remote(
    line: bytes, sender: NegotiationRole, session: NegotiationSession
) -> Tuple[str, ...]:
    try:
        return decode_message(line, sender)
    except ValueError as error:
        raise NegotiationError(
            NegotiationErrorKind.Malformed, session, str(error)
        ) from error


async def exchange(
    conn: Any, session: NegotiationSession
) -> Tuple[bool, bytes]:
    """Run spec sections 3 and 4 on a secured channel.

    Returns whether the peer runs the check too, and what the local muxer
    negotiation still has to read: the peer's header, and on a listener
    whose peer does not run the check also that peer's first proposal.
    The muxer negotiation continues the one that the exchange started.

    Raises NegotiationError for a refusal. Any other exception comes from
    the connection. The caller closes the connection after every
    exception.
    """
    message = encode_message(session.role, session.own)

    if session.role == "dialer":
        await conn.write(_HEADER + message)
        await _read_header(conn, session)
        answer = await read_frame(conn, session)
        if answer == _NA:
            return False, _HEADER
        if not answer.startswith(_PREFIX):
            raise _unexpected(
                session,
                "the peer answered with neither its own list nor na",
            )
        listener = _decode_remote(answer, "listener", session)
        check_protocols(session.own, listener, session)
        return True, _HEADER

    await _read_header(conn, session)
    # py-libp2p dialers wait for this header before they send a proposal.
    await conn.write(_HEADER)
    while True:
        proposal = await read_frame(conn, session)
        if proposal.startswith(_PREFIX):
            dialer = _decode_remote(proposal, "dialer", session)
            # The dialer gets the list even when the check fails, so that
            # both sides can report the reason.
            await conn.write(message)
            check_protocols(dialer, session.own, session)
            return True, _HEADER
        if not proposal.startswith(_FAMILY):
            return False, _HEADER + _frame(proposal)
        # Another version of this message. The dialer may know this one
        # too.
        await conn.write(_frame(_NA))


def replay(conn: Any, unread: bytes) -> None:
    """Hide a finished exchange from the local muxer negotiation, which
    continues the negotiation that the exchange started.

    The bytes that the exchange read for it are read again. The header
    was already sent, so the one that the local side writes is dropped.
    The connection object stays the same and gets its own methods back
    afterwards.
    """
    original_read, original_write = conn.read, conn.write
    drop = _HEADER

    async def read(n: Optional[int] = None) -> bytes:
        nonlocal unread
        data, unread = unread[:n], b"" if n is None else unread[n:]
        if not unread:
            conn.read = original_read
            if n is not None and len(data) < n:
                # py-libp2p connections return all n bytes.
                data += await original_read(n - len(data))
        return data

    async def write(data: bytes) -> None:
        nonlocal drop
        if data[: len(drop)] != drop[: len(data)]:
            # py-libp2p reports a ValueError as a failed negotiation.
            raise ValueError(
                "picr negotiation check: the local muxer negotiation did "
                "not start with a multistream-select header"
            )
        data, drop = data[len(drop) :], drop[len(data) :]
        if not drop:
            conn.write = original_write
        if data:
            await original_write(data)

    conn.read, conn.write = read, write


async def run_negotiation(conn: Any, session: NegotiationSession) -> bool:
    """Run the check on a new secured connection, before anything else
    uses it. Returns whether the peer runs the check too."""
    verified, unread = await exchange(conn, session)
    replay(conn, unread)
    return verified
