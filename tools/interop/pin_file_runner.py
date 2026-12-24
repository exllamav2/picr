#!/usr/bin/env python3
"""Checks that every guard can go on with the pin file of every other guard.
README.md describes the checks."""

import argparse
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import interop_runner as interop
from interop_runner import CheckFailure, SideResult, read_pins, require
from negotiation_runner import add_helper_options, helper_commands

# The listener for the dialer of each implementation.
LISTENERS = {"go": "rust", "rust": "go", "js": "go", "python": "go"}


class Checks:
    def __init__(self, commands: dict[str, list[str]], work: Path):
        self.commands = commands
        self.work = work
        # Every learned pin is for "peer". A guard that goes on with the file
        # of another one also learns "other".
        self.peers = {name: self.new_peer(name) for name in ("peer", "other")}

    def new_peer(self, name: str) -> str:
        """Make the key of a peer and return its ID. Listeners that start at
        the same time would otherwise each make their own key."""
        listener = self.start(f"key of {name}", "go", "listener", "noise", self.key_of(name))
        try:
            return listener.wait_ready(20.0)["peer"]
        finally:
            listener.stop()

    def key_of(self, name: str) -> Path:
        return self.work / f"{name}.key"

    def pins_of(self, writer: str) -> Path:
        return self.work / f"{writer}.pins"

    def start(
        self,
        name: str,
        implementation: str,
        role: str,
        mode: str,
        key: Path,
        pins: Path | None = None,
        dial: str | None = None,
        registered: Path | None = None,
    ) -> interop.Process:
        command = interop.command_for(
            self.commands[implementation],
            role,
            mode,
            key,
            pins,
            dial,
            implementation,
            registered,
            ping=role == "dialer",
        )
        return interop.Process(f"{name}: {implementation} {role}", command)

    def dial(self, name: str, dialer: str, peer: str, pins: Path, *, hybrid: bool) -> SideResult:
        """Let the dialer connect to the peer, over a hybrid key exchange or
        over plain Noise."""
        listener, mode = LISTENERS[dialer], "tls" if hybrid else "noise"
        if hybrid and dialer == "python":
            # Python cannot see the group of a TLS connection over TCP.
            listener, mode = "python", "quic"
        directory = self.work / name
        directory.mkdir()
        registered = directory / "registered"
        running = []
        try:
            running.append(
                self.start(
                    name, listener, "listener", mode, self.key_of(peer), registered=registered
                )
            )
            address = running[0].wait_ready(20.0)["addr"]
            running.append(
                self.start(
                    name, dialer, "dialer", mode, directory / "key", pins, address, registered
                )
            )
            running[1].wait_exit(30.0)
            return interop.side_result(running[1].finish())
        finally:
            # After a refused session the listener would wait for another one.
            for process in running:
                process.stop()

    def learn(self, dialer: str, peer: str, pins: Path) -> None:
        """Let the dialer add a peer to the pin file over a hybrid session. All
        other pins have to stay as they are."""
        before = read_pins(pins) if pins.exists() else {}
        started = int(time.time())
        name = f"{pins.stem} learns {peer}"
        side = self.dial(name, dialer, peer, pins, hybrid=True)
        check_dialer(side, self.peers[peer], connected=True)
        after = read_pins(pins)
        pin = after.pop(self.peers[peer], None)
        require(pin is not None, f"{name}: the peer has no pin")
        require(
            (pin.level, pin.binding, pin.last_suite) == (3, False, interop.SUITE_X25519MLKEM768)
            and started <= pin.last_refreshed <= time.time(),
            f"{name}: the new pin is {pin}",
        )
        require(after == before, f"{name}: the other pins are {after} instead of {before}")

    def go_on(self, reader: str, writer: str) -> None:
        """Let the reader use a copy of the writer's file. It has to refuse a
        weaker session with the peer and can learn another peer."""
        pins = self.work / f"{reader} with the file of {writer}.pins"
        shutil.copyfile(self.pins_of(writer), pins)
        written = pins.read_bytes()
        side = self.dial(f"{pins.stem} meets peer", reader, "peer", pins, hybrid=False)
        check_dialer(side, self.peers["peer"], connected=False)
        require(pins.read_bytes() == written, f"{pins.stem}: a refused session changed the file")
        self.learn(reader, "other", pins)

    def start_empty(self, reader: str) -> None:
        """Without the pin the session that go_on() refuses is accepted."""
        pins = self.work / f"{reader} with an empty file.pins"
        side = self.dial(f"{pins.stem} meets peer", reader, "peer", pins, hybrid=False)
        check_dialer(side, self.peers["peer"], connected=True)
        require(read_pins(pins) == {}, f"{pins.stem}: a classical session made a pin")


def check_dialer(side: SideResult, peer: str, *, connected: bool) -> None:
    process = side.process
    output = "\n".join(process.stdout_lines + process.stderr_lines)
    require(side.summary is not None, f"{process.name}: no summary\n{output}")
    expected = {
        "connected": connected,
        "pinged": True if connected else None,
        "refused": not connected,
        "remote_peer": peer,
    }
    actual = {field: side.summary.get(field) for field in expected}
    require(actual == expected, f"{process.name}: {actual} instead of {expected}\n{output}")
    code = 0 if connected else interop.REFUSED
    require(process.returncode == code, f"{process.name}: exit {process.returncode}\n{output}")
    if not connected:
        # It has to be the learned pin that refuses.
        weakened = {
            "finding": "suite_weakened",
            "pinned": 3,
            "actual": 0,
            "suite": interop.SUITE_X25519,
        }
        refusals = [
            {field: event.get(field) for field in weakened}
            for event in interop.audit_events_for(side, peer)
            if event.get("action") == "refuse"
        ]
        require(refusals == [weakened], f"{process.name}: refused with {refusals}\n{output}")


def run_all(pool: ThreadPoolExecutor, jobs: dict[str, tuple]) -> int:
    """Run the jobs, print a line for each one and return how many failed."""
    failures = 0
    for label, job in [(label, pool.submit(*job)) for label, job in jobs.items()]:
        try:
            job.result()
            print(f"PASS {label}", flush=True)
        except CheckFailure as error:
            failures += 1
            print(f"FAIL {label}\n{error}", flush=True)
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_helper_options(parser)
    options = parser.parse_args()
    commands = helper_commands(options)
    with (
        tempfile.TemporaryDirectory(prefix="picr-pin-file-run-") as work,
        ThreadPoolExecutor(options.jobs) as pool,
    ):
        checks = Checks(commands, Path(work))
        jobs = {
            f"{writer} learns a peer": (checks.learn, writer, "peer", checks.pins_of(writer))
            for writer in commands
        }
        count, failures = len(jobs), run_all(pool, jobs)
        # The other checks need all files.
        if failures == 0:
            jobs = {
                f"{reader} goes on with the file of {writer}": (checks.go_on, reader, writer)
                for writer in commands
                for reader in commands
            }
            for reader in commands:
                jobs[f"{reader} accepts the peer without the pin"] = (checks.start_empty, reader)
            count, failures = count + len(jobs), run_all(pool, jobs)
    print(f"pin file checks passed: {count - failures}/{count}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
