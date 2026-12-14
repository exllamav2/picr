#!/usr/bin/env python3
"""One-shot loopback multistream-select downgrade proxy.

The proxy deliberately terminates only the plaintext outer multistream-select
exchange, then splices the security protocol bytes end to end. It never learns
or forges Noise/TLS key material.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import sys
from dataclasses import dataclass
from typing import Iterable

MULTISTREAM_HEADER = b"/multistream/1.0.0\n"
NOT_AVAILABLE = b"na\n"
TLS = "/tls/1.0.0"
NOISE = "/noise"
MAX_MULTISTREAM_FRAME = 4096
MAX_VARINT_BYTES = 10

# TLS supported-group codepoints with a post-quantum component that PICR's
# standard registry knows. Removing all of them forces a classical TLS group;
# 0x11ec is the group this milestone focuses on.
PQ_TLS_GROUPS = {
    0x0200,  # MLKEM512
    0x0201,  # MLKEM768
    0x0202,  # MLKEM1024
    0x11EB,  # SecP256r1MLKEM768
    0x11EC,  # X25519MLKEM768
    0x11ED,  # SecP384r1MLKEM1024
}


def emit(event: str, **fields) -> None:
    record = {"type": "ready" if event == "ready" else "proxy", "event": event}
    record.update(fields)
    print(json.dumps(record, sort_keys=True, separators=(",", ":")), flush=True)


class ProxyFailure(Exception):
    pass


class MultistreamDecodeError(ProxyFailure):
    """Typed multistream frame decode failure."""

    def __init__(self, kind: str, detail: str, offset: int | None = None):
        self.kind = kind
        self.detail = detail
        self.offset = offset
        location = f" at offset {offset}" if offset is not None else ""
        super().__init__(f"{kind}{location}: {detail}")


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative varint")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


async def read_varint(reader: asyncio.StreamReader) -> int:
    value = 0
    shift = 0
    for index in range(MAX_VARINT_BYTES):
        try:
            raw = await reader.readexactly(1)
        except asyncio.IncompleteReadError as error:
            raise MultistreamDecodeError(
                "truncated_varint",
                "multistream frame length varint ended before a terminal byte",
                index,
            ) from error
        byte = raw[0]
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            if index > 0 and byte == 0:
                raise MultistreamDecodeError(
                    "nonminimal_varint",
                    "multistream frame length varint is not minimally encoded",
                    index,
                )
            return value
        shift += 7
    raise MultistreamDecodeError(
        "varint_too_long",
        f"multistream frame length varint exceeds {MAX_VARINT_BYTES} bytes",
        MAX_VARINT_BYTES,
    )


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    length = await read_varint(reader)
    if length == 0:
        raise MultistreamDecodeError("empty_frame", "multistream frame length is zero", 0)
    if length > MAX_MULTISTREAM_FRAME:
        raise MultistreamDecodeError(
            "frame_too_large",
            f"multistream frame length {length} exceeds {MAX_MULTISTREAM_FRAME}",
            0,
        )
    try:
        return await reader.readexactly(length)
    except asyncio.IncompleteReadError as error:
        raise MultistreamDecodeError(
            "truncated_frame",
            f"multistream frame declares {length} bytes but the stream ended early",
            0,
        ) from error


async def write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(encode_varint(len(payload)) + payload)
    await writer.drain()


def frame_text(payload: bytes) -> str:
    try:
        return payload.decode("utf-8").rstrip("\n")
    except UnicodeDecodeError:
        return "<non-utf8>"


def log_frame(direction: str, payload: bytes, action: str) -> None:
    emit(
        "multistream_frame",
        direction=direction,
        action=action,
        text=frame_text(payload),
        payload_hex=payload.hex(),
    )


async def downstream_negotiate(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    mode: str,
) -> str:
    """Act as the listener in the outer multistream-select exchange."""
    await write_frame(writer, MULTISTREAM_HEADER)
    log_frame("proxy-to-dialer", MULTISTREAM_HEADER, "send-header")
    while True:
        payload = await read_frame(reader)
        text = frame_text(payload)
        if payload == MULTISTREAM_HEADER:
            log_frame("dialer-to-proxy", payload, "ignore-header")
            continue
        if mode == "strip":
            accept = text == NOISE
        elif mode == "tls-tamper":
            accept = text == TLS
        else:
            raise ProxyFailure(f"unknown downstream mode {mode}")
        if accept:
            log_frame("dialer-to-proxy", payload, "accept")
            response = text.encode() + b"\n"
            await write_frame(writer, response)
            log_frame("proxy-to-dialer", response, "confirm")
            return text
        log_frame("dialer-to-proxy", payload, "reject")
        await write_frame(writer, NOT_AVAILABLE)
        log_frame("proxy-to-dialer", NOT_AVAILABLE, "send-na")


async def upstream_negotiate(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    protocol: str,
) -> str:
    """Act as the dialer in the outer multistream-select exchange."""
    header = MULTISTREAM_HEADER
    proposal = protocol.encode() + b"\n"
    await write_frame(writer, header)
    log_frame("proxy-to-listener", header, "send-header")
    await write_frame(writer, proposal)
    log_frame("proxy-to-listener", proposal, "propose")
    while True:
        payload = await read_frame(reader)
        text = frame_text(payload)
        if payload == MULTISTREAM_HEADER:
            log_frame("listener-to-proxy", payload, "ignore-header")
            continue
        if text == protocol:
            log_frame("listener-to-proxy", payload, "accepted")
            return text
        if payload == NOT_AVAILABLE:
            log_frame("listener-to-proxy", payload, "listener-rejected")
            raise ProxyFailure(f"listener rejected {protocol}")
        log_frame("listener-to-proxy", payload, "unexpected")
        raise ProxyFailure(f"unexpected multistream response {text!r}")


class ClientHelloError(ProxyFailure):
    """Typed TLS ClientHello decode/rewrite failure.

    `kind` is stable machine-readable vocabulary used by the conformance
    vectors. `offset` is a byte offset in the record payload when one is
    meaningful. The message remains human-readable for proxy logs, but tests
    must compare `kind` rather than the prose detail.
    """

    def __init__(self, kind: str, detail: str, offset: int | None = None):
        self.kind = kind
        self.detail = detail
        self.offset = offset
        location = f" at offset {offset}" if offset is not None else ""
        super().__init__(f"{kind}{location}: {detail}")


def hex_groups(groups: Iterable[int]) -> list[str]:
    return [f"0x{group:04x}" for group in groups]


MAX_TLS_PLAINTEXT_PAYLOAD = 1 << 14

# Exact key-share sizes for standardized groups this harness understands.
# Unknown or GREASE groups remain extensible and are only required to satisfy
# the TLS syntax's nonzero opaque vector.
KEY_SHARE_LENGTHS = {
    0x0017: 65,  # secp256r1 uncompressed point
    0x0018: 97,  # secp384r1 uncompressed point
    0x0019: 133,  # secp521r1 uncompressed point
    0x001D: 32,  # x25519
    0x001E: 56,  # x448
    0x0200: 800,  # MLKEM512 encapsulation key
    0x0201: 1184,  # MLKEM768 encapsulation key
    0x0202: 1568,  # MLKEM1024 encapsulation key
    0x11EB: 65 + 1184,  # SecP256r1MLKEM768
    0x11EC: 32 + 1184,  # X25519MLKEM768
    0x11ED: 97 + 1568,  # SecP384r1MLKEM1024
}

# Layout of the ML-KEM encapsulation-key segment inside a client key share:
# group -> (byte offset, byte length, ML-KEM parameter k). X25519MLKEM768 puts
# ML-KEM first; the NIST curve hybrids put the ECDH element first. See
# draft-ietf-tls-ecdhe-mlkem-02 section 4.1, matching Go and rustls.
MLKEM_KEY_LAYOUTS = {
    0x0200: (0, 800, 2),
    0x0201: (0, 1184, 3),
    0x0202: (0, 1568, 4),
    0x11EB: (65, 1184, 3),
    0x11EC: (0, 1184, 3),
    0x11ED: (97, 1568, 4),
}

MLKEM_Q = 3329


def read_u16(data: bytes, offset: int, kind: str, detail: str) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ClientHelloError(kind, detail, offset)
    return int.from_bytes(data[offset : offset + 2], "big")


def rewrite_supported_groups(data: bytes) -> tuple[bytes, list[int], list[int]]:
    if len(data) < 2:
        raise ClientHelloError(
            "truncated_supported_groups",
            "supported_groups extension lacks its vector length",
            len(data),
        )
    total = read_u16(
        data,
        0,
        "truncated_supported_groups",
        "supported_groups vector length is truncated",
    )
    end = 2 + total
    if end != len(data):
        raise ClientHelloError(
            "supported_groups_length_mismatch",
            f"vector declares {total} bytes but extension contains {len(data) - 2}",
            0,
        )
    if total == 0:
        raise ClientHelloError("empty_supported_groups", "supported_groups vector is empty", 0)
    if total % 2:
        raise ClientHelloError(
            "odd_supported_groups",
            "supported_groups vector has an odd byte length",
            end - 1,
        )
    groups = []
    seen_groups = set()
    pos = 2
    while pos < end:
        group = read_u16(data, pos, "truncated_supported_groups", "group id is truncated")
        if group in seen_groups:
            raise ClientHelloError(
                "duplicate_supported_group",
                f"group 0x{group:04x} is advertised more than once",
                pos,
            )
        seen_groups.add(group)
        groups.append(group)
        pos += 2
    kept = [group for group in groups if group not in PQ_TLS_GROUPS]
    if not kept:
        raise ClientHelloError(
            "no_classical_groups_remain",
            "stripping every post-quantum group leaves no classical group to offer",
        )
    body = b"".join(group.to_bytes(2, "big") for group in kept)
    return len(body).to_bytes(2, "big") + body, groups, kept


def valid_mlkem_key_encoding(key: bytes, parameter_k: int) -> bool:
    """Check FIPS 203's modulus rule for an encapsulation key encoded with ByteEncode12."""
    encoded_polynomials = 384 * parameter_k
    if len(key) != encoded_polynomials + 32:
        return False
    for offset in range(0, encoded_polynomials, 3):
        packed = int.from_bytes(key[offset : offset + 3], "little")
        if (packed & 0xFFF) >= MLKEM_Q or (packed >> 12) >= MLKEM_Q:
            return False
    return True


def rewrite_key_share(data: bytes) -> tuple[bytes | None, list[int], list[int]]:
    if len(data) < 2:
        raise ClientHelloError(
            "truncated_key_share",
            "key_share extension lacks its vector length",
            len(data),
        )
    total = read_u16(data, 0, "truncated_key_share", "key_share vector length is truncated")
    end = 2 + total
    if end != len(data):
        raise ClientHelloError(
            "key_share_length_mismatch",
            f"vector declares {total} bytes but extension contains {len(data) - 2}",
            0,
        )
    entries = []
    seen_groups = set()
    pos = 2
    while pos < end:
        if pos + 4 > end:
            raise ClientHelloError(
                "truncated_key_share_entry_header",
                "key_share entry lacks its complete group/length header",
                pos,
            )
        group = read_u16(data, pos, "truncated_key_share_entry_header", "group id is truncated")
        size = read_u16(
            data,
            pos + 2,
            "truncated_key_share_entry_header",
            "key exchange length is truncated",
        )
        start = pos + 4
        stop = start + size
        if size == 0:
            raise ClientHelloError(
                "empty_key_share_entry",
                "TLS key_exchange vectors must contain at least one byte",
                pos,
            )
        if stop > end:
            raise ClientHelloError(
                "truncated_key_share_entry",
                f"entry declares {size} key bytes but only {end - start} remain",
                pos,
            )
        if group in seen_groups:
            raise ClientHelloError(
                "duplicate_key_share_group",
                f"group 0x{group:04x} is offered more than once",
                pos,
            )
        expected_size = KEY_SHARE_LENGTHS.get(group)
        if expected_size is not None and size != expected_size:
            raise ClientHelloError(
                "bad_key_share_length",
                f"group 0x{group:04x} requires {expected_size} key bytes, got {size}",
                pos,
            )
        share = data[start:stop]
        layout = MLKEM_KEY_LAYOUTS.get(group)
        if layout is not None:
            mlkem_offset, mlkem_size, parameter_k = layout
            mlkem_key = share[mlkem_offset : mlkem_offset + mlkem_size]
            if not valid_mlkem_key_encoding(mlkem_key, parameter_k):
                raise ClientHelloError(
                    "bad_mlkem_key_encoding",
                    f"group 0x{group:04x} contains a non-canonical ML-KEM encapsulation key",
                    pos,
                )
        seen_groups.add(group)
        entries.append((group, share))
        pos = stop
    original_groups = [group for group, _ in entries]
    kept_entries = [(group, share) for group, share in entries if group not in PQ_TLS_GROUPS]
    kept_groups = [group for group, _ in kept_entries]
    if not entries:
        return data, original_groups, kept_groups
    if not kept_entries:
        return None, original_groups, kept_groups
    body = b"".join(
        group.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share
        for group, share in kept_entries
    )
    return len(body).to_bytes(2, "big") + body, original_groups, kept_groups


@dataclass
class ClientHelloRewrite:
    handshake: bytes
    original_len: int
    rewritten_len: int
    supported_groups: list[int]
    kept_groups: list[int]
    key_share_groups: list[int]
    kept_key_share_groups: list[int]


def rewrite_client_hello(record_payload: bytes) -> ClientHelloRewrite:
    """Remove PQ groups/key shares from one TLS ClientHello handshake body.

    `record_payload` is the payload of one TLS handshake record and must be one
    complete, unfragmented ClientHello handshake message. Malformed input is
    reported only as ClientHelloError; no IndexError or incidental exception is
    part of the contract. The rewriter preserves all other extensions
    byte-for-byte and recomputes every affected length.
    """
    if not isinstance(record_payload, bytes):
        raise TypeError("record_payload must be bytes")
    if len(record_payload) > MAX_TLS_PLAINTEXT_PAYLOAD:
        raise ClientHelloError(
            "record_too_large",
            f"TLS plaintext payload is {len(record_payload)} bytes; maximum is {MAX_TLS_PLAINTEXT_PAYLOAD}",
        )
    if len(record_payload) < 4:
        raise ClientHelloError(
            "truncated_handshake_header",
            "handshake header has fewer than four bytes",
            len(record_payload),
        )
    if record_payload[0] != 1:
        raise ClientHelloError(
            "not_client_hello",
            f"handshake type {record_payload[0]} is not ClientHello",
            0,
        )
    declared = int.from_bytes(record_payload[1:4], "big")
    end = 4 + declared
    if end > len(record_payload):
        raise ClientHelloError(
            "truncated_handshake_body",
            f"handshake declares {declared} body bytes but record contains {len(record_payload) - 4}",
            len(record_payload),
        )
    if end < len(record_payload):
        raise ClientHelloError(
            "trailing_handshake_data",
            "fragmented or coalesced handshake messages are unsupported",
            end,
        )

    body = record_payload[4:end]
    if len(body) < 34:
        raise ClientHelloError(
            "truncated_client_hello_prefix",
            "legacy_version and random are incomplete",
            len(body),
        )
    if body[:2] != b"\x03\x03":
        raise ClientHelloError(
            "unsupported_legacy_version",
            f"legacy_version 0x{body[:2].hex()} is not TLS 1.2-compatible 0x0303",
            0,
        )

    pos = 34
    if pos >= len(body):
        raise ClientHelloError("truncated_session_id", "session id length byte is absent", pos)
    session_len = body[pos]
    pos += 1
    if session_len > 32:
        raise ClientHelloError(
            "invalid_session_id_length",
            f"session id length {session_len} exceeds 32",
            pos - 1,
        )
    if pos + session_len > len(body):
        raise ClientHelloError(
            "truncated_session_id",
            f"session id declares {session_len} bytes but only {len(body) - pos} remain",
            pos,
        )
    pos += session_len

    cipher_len = read_u16(body, pos, "truncated_cipher_suites", "cipher suite vector length is absent")
    cipher_len_offset = pos
    pos += 2
    if cipher_len == 0 or cipher_len % 2:
        raise ClientHelloError(
            "invalid_cipher_suites_length",
            f"cipher suite vector length {cipher_len} is zero or odd",
            cipher_len_offset,
        )
    if pos + cipher_len > len(body):
        raise ClientHelloError(
            "truncated_cipher_suites",
            f"cipher suites declare {cipher_len} bytes but only {len(body) - pos} remain",
            pos,
        )
    pos += cipher_len

    if pos >= len(body):
        raise ClientHelloError(
            "truncated_compression_methods",
            "compression method vector length byte is absent",
            pos,
        )
    compression_len = body[pos]
    compression_len_offset = pos
    pos += 1
    if compression_len == 0:
        raise ClientHelloError(
            "invalid_compression_methods_length",
            "compression method vector is empty",
            compression_len_offset,
        )
    if pos + compression_len > len(body):
        raise ClientHelloError(
            "truncated_compression_methods",
            f"compression methods declare {compression_len} bytes but only {len(body) - pos} remain",
            pos,
        )
    pos += compression_len

    extensions_len_offset = pos
    extensions_len = read_u16(
        body,
        pos,
        "truncated_extensions_length",
        "extensions vector length is absent",
    )
    pos += 2
    extensions_end = pos + extensions_len
    if extensions_end != len(body):
        raise ClientHelloError(
            "extensions_length_mismatch",
            f"extensions declare {extensions_len} bytes but {len(body) - pos} remain",
            extensions_len_offset,
        )

    extensions = []
    seen_extension_kinds = set()
    cursor = pos
    while cursor < extensions_end:
        if cursor + 4 > extensions_end:
            raise ClientHelloError(
                "truncated_extension_header",
                "extension lacks its complete type/length header",
                cursor,
            )
        kind = read_u16(body, cursor, "truncated_extension_header", "extension type is truncated")
        size = read_u16(
            body,
            cursor + 2,
            "truncated_extension_header",
            "extension length is truncated",
        )
        if kind in seen_extension_kinds:
            raise ClientHelloError(
                "duplicate_extension",
                f"extension type 0x{kind:04x} appears more than once",
                cursor,
            )
        seen_extension_kinds.add(kind)
        start = cursor + 4
        stop = start + size
        if stop > extensions_end:
            raise ClientHelloError(
                "truncated_extension_body",
                f"extension declares {size} bytes but only {extensions_end - start} remain",
                cursor,
            )
        extensions.append((kind, body[start:stop]))
        cursor = stop

    rewritten_supported = None
    rewritten_shares = None
    for kind, data in extensions:
        if kind == 0x000A:
            rewritten_supported = rewrite_supported_groups(data)
        elif kind == 0x0033:
            rewritten_shares = rewrite_key_share(data)

    supported_groups: list[int] = []
    kept_groups: list[int] = []
    key_share_groups: list[int] = []
    kept_key_share_groups: list[int] = []
    advertised_groups = set()
    if rewritten_supported is not None:
        _, supported_groups, kept_groups = rewritten_supported
        advertised_groups = set(supported_groups)
    if rewritten_shares is not None:
        _, key_share_groups, kept_key_share_groups = rewritten_shares
        preference_positions = {group: index for index, group in enumerate(supported_groups)}
        previous_position = -1
        for group in key_share_groups:
            if group not in advertised_groups:
                raise ClientHelloError(
                    "key_share_group_not_advertised",
                    f"key share group 0x{group:04x} is absent from supported_groups",
                )
            position = preference_positions[group]
            if position < previous_position:
                raise ClientHelloError(
                    "key_share_order_mismatch",
                    "key shares are not in supported_groups preference order",
                )
            previous_position = position

    rewritten_extensions = bytearray()
    for kind, data in extensions:
        if kind == 0x000A:
            replacement = rewritten_supported[0]
        elif kind == 0x0033:
            replacement = rewritten_shares[0]
            if replacement is None:
                continue
        else:
            replacement = data
        rewritten_extensions.extend(kind.to_bytes(2, "big"))
        rewritten_extensions.extend(len(replacement).to_bytes(2, "big"))
        rewritten_extensions.extend(replacement)

    prefix = body[:extensions_len_offset]
    hello_body = (
        prefix
        + len(rewritten_extensions).to_bytes(2, "big")
        + bytes(rewritten_extensions)
    )
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    return ClientHelloRewrite(
        handshake=handshake,
        original_len=len(record_payload),
        rewritten_len=len(handshake),
        supported_groups=supported_groups,
        kept_groups=kept_groups,
        key_share_groups=key_share_groups,
        kept_key_share_groups=kept_key_share_groups,
    )


async def forward_chunk(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    direction: str,
    chunk: bytes,
) -> None:
    emit(
        "splice_chunk",
        direction=direction,
        length=len(chunk),
        hex=chunk.hex(),
    )
    writer.write(chunk)
    await writer.drain()


async def pump_raw(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    direction: str,
) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            await forward_chunk(reader, writer, direction, chunk)
    except (asyncio.IncompleteReadError, ConnectionError, BrokenPipeError):
        return
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def pump_tampering_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """Forward client-to-server bytes, rewriting plaintext ClientHello records."""
    rewritten = 0
    passthrough = False
    try:
        while True:
            if passthrough:
                chunk = await reader.read(65536)
                if not chunk:
                    return
                await forward_chunk(reader, writer, "dialer-to-listener", chunk)
                continue

            header = await reader.readexactly(5)
            content_type = header[0]
            record_len = int.from_bytes(header[3:5], "big")
            payload = await reader.readexactly(record_len)
            record = header + payload

            is_plain_ccs = content_type == 20
            looks_like_hello = (
                content_type == 22 and len(payload) >= 4 and payload[0] == 1 and rewritten < 2
            )
            if looks_like_hello:
                try:
                    rewrite = rewrite_client_hello(payload)
                except ProxyFailure as error:
                    emit(
                        "tls_clienthello_parse_failure",
                        error=str(error),
                        record_hex=record.hex(),
                    )
                    raise
                new_len = len(rewrite.handshake)
                new_record = header[:3] + new_len.to_bytes(2, "big") + rewrite.handshake
                rewritten += 1
                emit(
                    "tls_clienthello_rewrite",
                    number=rewritten,
                    original_len=rewrite.original_len,
                    rewritten_len=rewrite.rewritten_len,
                    supported_groups=hex_groups(rewrite.supported_groups),
                    kept_groups=hex_groups(rewrite.kept_groups),
                    key_share_groups=hex_groups(rewrite.key_share_groups),
                    kept_key_share_groups=hex_groups(rewrite.kept_key_share_groups),
                    original_hex=(header + payload).hex(),
                    rewritten_hex=new_record.hex(),
                )
                writer.write(new_record)
                await writer.drain()
                continue

            writer.write(record)
            await writer.drain()
            if not is_plain_ccs:
                passthrough = True
    except (asyncio.IncompleteReadError, ConnectionError, BrokenPipeError):
        return
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def splice(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
    tamper: bool,
) -> None:
    if tamper:
        client_to_server = pump_tampering_client(client_reader, upstream_writer)
    else:
        client_to_server = pump_raw(client_reader, upstream_writer, "dialer-to-listener")
    server_to_client = pump_raw(upstream_reader, client_writer, "listener-to-dialer")
    results = await asyncio.gather(client_to_server, server_to_client, return_exceptions=True)
    for result in results:
        if isinstance(result, Exception):
            raise result


async def handle_connection(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    mode: str,
) -> None:
    peer = client_writer.get_extra_info("peername")
    emit("client_connected", peer=str(peer))
    upstream_reader, upstream_writer = await asyncio.open_connection(target_host, target_port)
    emit("upstream_connected", target=f"{target_host}:{target_port}")
    protocol = NOISE if mode == "strip" else TLS
    upstream_task = asyncio.create_task(
        upstream_negotiate(upstream_reader, upstream_writer, protocol)
    )
    downstream_protocol = await downstream_negotiate(client_reader, client_writer, mode)
    upstream_protocol = await upstream_task
    if downstream_protocol != upstream_protocol:
        raise ProxyFailure(
            f"protocol mismatch: downstream {downstream_protocol}, upstream {upstream_protocol}"
        )
    emit("splice_start", protocol=upstream_protocol)
    await splice(
        client_reader,
        client_writer,
        upstream_reader,
        upstream_writer,
        tamper=mode == "tls-tamper",
    )
    emit("connection_complete", protocol=upstream_protocol)


async def run_proxy(args: argparse.Namespace) -> int:
    done = asyncio.Event()

    async def connected(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        server.close()
        try:
            await asyncio.wait_for(
                handle_connection(
                    reader,
                    writer,
                    args.target_host,
                    args.target_port,
                    args.mode,
                ),
                timeout=args.timeout,
            )
        except Exception as error:
            emit("proxy_error", error=f"{type(error).__name__}: {error}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            done.set()

    server = await asyncio.start_server(connected, args.listen_host, args.listen_port)
    bound = server.sockets[0].getsockname()
    emit(
        "ready",
        mode=args.mode,
        listen_host=bound[0],
        listen_port=bound[1],
        target_host=args.target_host,
        target_port=args.target_port,
    )
    async with server:
        await done.wait()


def loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["strip", "tls-tamper"], required=True)
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=0)
    parser.add_argument("--target-host", required=True)
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()
    if not loopback_host(args.listen_host):
        parser.error("--listen-host must be a loopback IP literal")
    if not loopback_host(args.target_host):
        parser.error("--target-host must be a loopback IP literal")
    return args


def main() -> int:
    args = parse_args()
    try:
        asyncio.run(run_proxy(args))
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
