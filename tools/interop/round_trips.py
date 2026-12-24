#!/usr/bin/env python3
"""Measures how many round trips the experimental negotiation check adds until a
connection is ready. README.md has the results.

A proxy between two helpers delays both directions. The clock starts with the
first byte of the dialer and stops when one peer has the connection. Each peer
is measured in a run of its own, because a dialer that is ready can end the
connection before the listener is."""

import argparse
import contextlib
import itertools
import queue
import re
import socket
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import interop_runner as interop
from negotiation_runner import add_helper_options, helper_commands


def copy_delayed(
    source: socket.socket, sink: socket.socket, delay: float, arrivals: list[float]
) -> None:
    """Copies one direction of a connection. All data leaves delay seconds after
    it arrived."""
    chunks: queue.SimpleQueue = queue.SimpleQueue()

    def send() -> None:
        with contextlib.suppress(OSError):
            for due, data in iter(chunks.get, None):
                time.sleep(max(0.0, due - time.monotonic()))
                sink.sendall(data)
        sink.close()

    threading.Thread(target=send, daemon=True).start()
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            arrivals.append(time.monotonic())
            chunks.put((arrivals[-1] + delay, data))
    chunks.put(None)


def start_proxy(target: int, delay: float) -> tuple[int, list[float]]:
    """Forwards one connection to a local port. Returns the port of the proxy and
    a list that receives the arrival times of the dialer's data."""
    server = socket.create_server(("127.0.0.1", 0))
    arrivals: list[float] = []

    def forward() -> None:
        dialer, _ = server.accept()
        listener = socket.create_connection(("127.0.0.1", target))
        for connection in (dialer, listener):
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(
            target=copy_delayed, args=(listener, dialer, delay, []), daemon=True
        ).start()
        copy_delayed(dialer, listener, delay, arrivals)

    threading.Thread(target=forward, daemon=True).start()
    return server.getsockname()[1], arrivals


def round_trips(
    commands: dict[str, list[str]],
    dialer: str,
    listener: str,
    side: str,
    check: bool,
    delay: float,
    work: Path,
) -> float:
    """Returns the round trips until the connection is ready on one side."""
    directory = work / f"{dialer}-{listener}-{side}-{check}"
    directory.mkdir()
    # A listener that is ready writes its marker. A dialer that is ready waits
    # for its marker and removes it.
    markers = {role: directory / f"{role}.marker" for role in ("dialer", "listener")}
    if side == "dialer":
        markers[side].touch()

    with contextlib.ExitStack() as running:

        def start(implementation: str, role: str, dial: str | None = None) -> interop.Process:
            command = interop.command_for(
                commands[implementation],
                role,
                "noise",
                directory / f"{role}.key",
                None,
                dial,
                implementation,
                markers[role],
            )
            if check:
                command.append("--negotiation-check")
            process = interop.Process(f"{implementation} {role}", command)
            running.callback(process.stop)
            return process

        address = start(listener, "listener").wait_ready()["addr"]
        [port] = re.findall(r"^/ip4/127\.0\.0\.1/tcp/(\d+)/p2p/", address)
        proxy_port, arrivals = start_proxy(int(port), delay)
        start(dialer, "dialer", address.replace(f"/tcp/{port}/", f"/tcp/{proxy_port}/"))
        deadline = time.monotonic() + interop.SESSION_TIMEOUT
        while markers[side].exists() == (side == "dialer"):
            interop.require(
                time.monotonic() < deadline,
                f"{dialer} dials {listener}, check {check}: the {side} is not ready",
            )
            time.sleep(0.001)
        return (time.monotonic() - arrivals[0]) / (2 * delay)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_helper_options(parser)
    parser.add_argument("--delay", type=float, default=0.2, help="seconds in each direction")
    options = parser.parse_args()
    commands = helper_commands(options)

    pairs = list(itertools.product(commands, repeat=2))
    sides = ("dialer", "listener")
    with (
        tempfile.TemporaryDirectory(prefix="picr-round-trips-") as work,
        ThreadPoolExecutor(options.jobs) as pool,
    ):
        runs = {
            (*pair, side, check): pool.submit(
                round_trips, commands, *pair, side, check, options.delay, Path(work)
            )
            for pair in pairs
            for side in sides
            for check in (False, True)
        }
        print("round trips until the connection is ready, without and with the check")
        for pair in pairs:
            results = []
            for side in sides:
                before, after = (runs[*pair, side, check].result() for check in (False, True))
                results.append(f"{side} {before:.2f} -> {after:.2f} ({after - before:+.2f})")
            print(f"{pair[0]:>6} dials {pair[1]:<7} {'   '.join(results)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
