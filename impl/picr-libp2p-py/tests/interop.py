"""Interop helper for tools/interop. It runs one py-libp2p host as a listener
or a dialer and prints JSON Lines, like the helpers of the other
implementations (tools/interop/README.md). It needs py-libp2p.

Only the mode quic can learn a pin: before version 3.15 Python does not say
which group a TLS connection over TCP has used."""

import argparse
import dataclasses
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))

import picr
import trio
from libp2p import new_host
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.crypto.x25519 import create_new_key_pair as create_noise_key
from libp2p.host.ping import ID as PING
from libp2p.host.ping import perform_ping_roundtrip
from libp2p.peer.peerinfo import info_from_p2p_addr
from libp2p.security.noise.transport import Transport as NoiseTransport
from libp2p.security.tls.transport import TLSTransport
from libp2p.transport.quic.transport import QUICTransport
from multiaddr import Multiaddr
from picr_libp2p import (
    Guard,
    NegotiationError,
    RefusedError,
    create_pin_file,
    install,
)

# All helpers store an Ed25519 key in libp2p's protobuf encoding. The seed and
# the public key follow this prefix.
KEY_PREFIX = b"\x08\x01\x12\x40"


def print_line(kind, /, **fields):
    line = {"type": kind, "implementation": "python", **fields}
    print(json.dumps(line), flush=True)


def load_or_create_key(path):
    if path.exists():
        data = path.read_bytes()
        if len(data) != 68 or not data.startswith(KEY_PREFIX):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return create_new_key_pair(data[4:36])
    seed = os.urandom(32)
    key_pair = create_new_key_pair(seed)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(KEY_PREFIX + seed + key_pair.public_key.to_bytes())
    return key_pair


def make_guard(pins_file):
    """A guard with the pin file, if there is one. A missing file is created,
    so that a check needs no extra step for the first start."""
    if pins_file is None:
        return Guard()
    if not pins_file.exists():
        create_pin_file(pins_file)
    return Guard.open(pins_file)


def make_host(key_pair, mode):
    if mode == "quic":
        quic = QUICTransport(key_pair.private_key)
        return new_host(key_pair=key_pair, transports=[quic], enable_tcp=False)
    transports = {}
    if mode != "noise":
        transports["/tls/1.0.0"] = TLSTransport(key_pair)
    if mode != "tls":
        noise_key = create_noise_key().private_key
        transports["/noise"] = NoiseTransport(key_pair, noise_privkey=noise_key)
    host = new_host(key_pair=key_pair, sec_opt=transports)
    host.get_network().retry_config.max_retries = 0
    return host


def record_sessions(upgrader):
    """Returns a list that receives the remote peer, the security protocol and
    the refusal, if any, of every connection that the upgrader has secured.
    py-libp2p does not report the error of an inbound connection."""
    sessions = []
    upgrade_security = upgrader.upgrade_security

    async def recording(*args):
        try:
            secured = await upgrade_security(*args)
        except NegotiationError as error:
            sessions.append((error.peer_id, error.ran, error))
            raise
        except RefusedError as error:
            sessions.append((error.peer_id, error.protocol, error))
            raise
        peer = str(secured.get_remote_peer())
        sessions.append((peer, secured.negotiated_security_protocol, None))
        return secured

    upgrader.upgrade_security = recording
    return sessions


async def wait_until(condition):
    while not condition():
        await trio.sleep(0.01)


def quic_peer(network):
    """The first connected peer. The upgrader never sees a QUIC connection."""
    peers = (peer for peer, found in network.connections.items() if found)
    return next(map(str, peers), None)


async def ping(host, peer):
    """Whether a ping came back. A dialer can have its connection before the
    listener has answered the muxer proposal, so only data that comes back shows
    that both peers can use it."""
    try:
        stream = await host.new_stream(peer, [PING])
        await perform_ping_roundtrip(stream)
        await stream.close()
    except Exception:
        return False
    return True


def print_findings(refusal):
    """The findings of a refused session, as the other helpers print them."""
    for event in refusal.outcome.events:
        if isinstance(event.kind, picr.FindingEvent):
            finding = event.kind.finding
            name = re.sub(r"\B([A-Z])", r"_\1", type(finding).__name__)
            print_line(
                "audit",
                peer=event.peer,
                time=event.time,
                suite=event.suite,
                binding_verified=event.binding_verified,
                kind="finding",
                finding=name.lower(),
                action=event.kind.action.name.lower(),
                **dataclasses.asdict(finding),
            )


async def run(options):
    host = make_host(load_or_create_key(options.key_file), options.mode)
    network = host.get_network()
    guard = make_guard(options.pins_file)
    install(network, guard, negotiation_check=options.negotiation_check)
    sessions = record_sessions(network.upgrader)
    local = {
        "role": options.role,
        "mode": options.mode,
        "peer": str(host.get_id()),
    }
    failure = pinged = None

    listen = "udp/0/quic-v1" if options.mode == "quic" else "tcp/0"
    async with host.run(listen_addrs=[Multiaddr(f"/ip4/127.0.0.1/{listen}")]):
        print_line("ready", **local, addr=str(host.get_addrs()[0]))
        with trio.fail_after(options.timeout):
            if options.role == "listener":
                await wait_until(
                    lambda: any(network.connections.values())
                    or any(refusal for *_, refusal in sessions)
                )
            else:
                try:
                    target = info_from_p2p_addr(Multiaddr(options.dial))
                    await host.connect(target)
                except Exception as error:
                    failure = str(error)
            remote, security, refusal = (
                sessions[-1] if sessions else (quic_peer(network), None, None)
            )
            connected = refusal is None and failure is None
            if connected and options.ping:
                pinged = await ping(host, target.peer_id)
            if connected and options.registered_file:
                marker = options.registered_file
                if options.role == "listener":
                    marker.touch()
                    await wait_until(lambda: not marker.exists())
                else:
                    await wait_until(marker.exists)
                    marker.unlink()

    guard.close()
    pin = guard.pin(remote) if remote else None
    stats = guard.stats()
    suite = guard.suite_for(security) if connected and security else None
    if isinstance(refusal, RefusedError):
        print_findings(refusal)
        suite = refusal.outcome.events[-1].suite
    print_line(
        "summary",
        **local,
        remote_peer=remote,
        connected=connected,
        refused=refusal is not None,
        security=security,
        observed_suite=suite,
        pin=None if pin is None else dataclasses.asdict(pin),
        pinged=pinged,
        negotiation={
            "verified": stats.negotiation_verified,
            "absent": stats.negotiation_absent,
            "refused": stats.negotiation_refused,
        },
        error=str(refusal) if refusal else failure,
    )
    return 2 if refusal else 0


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse exits with 2, but that code means a refused session.
        raise ValueError(message)


def parse_options():
    parser = Parser()
    parser.add_argument("--role", choices=["listener", "dialer"], required=True)
    modes = ["tls", "noise", "both", "quic"]
    parser.add_argument("--mode", choices=modes, default="tls")
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--pins-file", type=Path)
    parser.add_argument("--dial")
    parser.add_argument("--registered-file", type=Path)
    parser.add_argument("--negotiation-check", action="store_true")
    parser.add_argument("--ping", action="store_true")
    parser.add_argument("--timeout", type=float, default=12)
    options = parser.parse_args()
    if options.role == "dialer" and not options.dial:
        parser.error("a dialer needs --dial")
    if options.role != "dialer" and options.ping:
        parser.error("only a dialer can --ping")
    return options


def main():
    try:
        return trio.run(run, parse_options())
    except Exception as error:
        print_line("error", error=f"{type(error).__name__}: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
