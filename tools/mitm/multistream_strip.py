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
    for _ in range(MAX_VARINT_BYTES):
        raw = await reader.readexactly(1)
        byte = raw[0]
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value
        shift += 7
    raise ProxyFailure("multistream frame length varint is too long")


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    length = await read_varint(reader)
    if length == 0 or length > MAX_MULTISTREAM_FRAME:
        raise ProxyFailure(f"bad multistream frame length {length}")
    return await reader.readexactly(length)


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


def hex_groups(groups: Iterable[int]) -> list[str]:
    return [f"0x{group:04x}" for group in groups]


def read_u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise ProxyFailure("truncated u16")
    return int.from_bytes(data[offset : offset + 2], "big")


def rewrite_supported_groups(data: bytes) -> tuple[bytes, list[int], list[int]]:
    if len(data) < 2:
        raise ProxyFailure("truncated supported_groups extension")
    total = read_u16(data, 0)
    end = 2 + total
    if end != len(data):
        raise ProxyFailure("bad supported_groups extension length")
    groups = []
    pos = 2
    while pos < end:
        groups.append(read_u16(data, pos))
        pos += 2
    kept = [group for group in groups if group not in PQ_TLS_GROUPS]
    body = b"".join(group.to_bytes(2, "big") for group in kept)
    return len(body).to_bytes(2, "big") + body, groups, kept


def rewrite_key_share(data: bytes) -> tuple[bytes | None, list[int], list[int]]:
    if len(data) < 2:
        raise ProxyFailure("truncated key_share extension")
    total = read_u16(data, 0)
    end = 2 + total
    if end != len(data):
        raise ProxyFailure("bad key_share extension length")
    entries = []
    pos = 2
    while pos < end:
        group = read_u16(data, pos)
        size = read_u16(data, pos + 2)
        start = pos + 4
        stop = start + size
        if stop > end:
            raise ProxyFailure("truncated key_share entry")
        entries.append((group, data[start:stop]))
        pos = stop
    original_groups = [group for group, _ in entries]
    kept_entries = [(group, share) for group, share in entries if group not in PQ_TLS_GROUPS]
    kept_groups = [group for group, _ in kept_entries]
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

    `record_payload` is the payload of one TLS handshake record and must begin
    with a complete ClientHello handshake message. The rewriter preserves all
    other extensions byte-for-byte and recomputes every affected length.
    """
    if len(record_payload) < 4 or record_payload[0] != 1:
        raise ProxyFailure("TLS record does not start with ClientHello")
    declared = int.from_bytes(record_payload[1:4], "big")
    end = 4 + declared
    if end != len(record_payload):
        raise ProxyFailure(
            f"fragmented or coalesced ClientHello unsupported: declared {declared}, record body {len(record_payload) - 4}"
        )

    body = record_payload[4:end]
    try:
        pos = 0
        pos += 2  # legacy_version
        pos += 32  # random
        session_len = body[pos]
        pos += 1 + session_len
        cipher_len = read_u16(body, pos)
        pos += 2 + cipher_len
        compression_len = body[pos]
        pos += 1 + compression_len
        extensions_len_offset = pos
        extensions_len = read_u16(body, pos)
        pos += 2
        extensions_end = pos + extensions_len
        if extensions_end != len(body):
            raise ProxyFailure("bad ClientHello extensions length")
    except (IndexError, ProxyFailure) as error:
        raise ProxyFailure(f"could not parse ClientHello: {error}") from error

    extensions = []
    cursor = pos
    while cursor < extensions_end:
        kind = read_u16(body, cursor)
        size = read_u16(body, cursor + 2)
        start = cursor + 4
        stop = start + size
        if stop > extensions_end:
            raise ProxyFailure("truncated ClientHello extension")
        extensions.append((kind, body[start:stop]))
        cursor = stop
    if cursor != extensions_end:
        raise ProxyFailure("bad ClientHello extension boundary")

    supported_groups: list[int] = []
    kept_groups: list[int] = []
    key_share_groups: list[int] = []
    kept_key_share_groups: list[int] = []
    rewritten_extensions = bytearray()
    for kind, data in extensions:
        if kind == 0x000A:
            replacement, supported_groups, kept_groups = rewrite_supported_groups(data)
        elif kind == 0x0033:
            replacement, key_share_groups, kept_key_share_groups = rewrite_key_share(data)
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
