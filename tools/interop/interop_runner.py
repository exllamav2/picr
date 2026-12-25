#!/usr/bin/env python3

import argparse
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "impl" / "picr-py"))

import picr

SUITE_X25519MLKEM768 = 0x11EC
SUITE_X25519 = 0x001D
# The exit code of a helper whose guard refused the session.
REFUSED = 2
# Seconds. They only end a program that hangs, and leave time for Node and
# Python to start on a busy machine.
READY_TIMEOUT = 30.0
SESSION_TIMEOUT = 30
EXIT_TIMEOUT = 45.0


class CheckFailure(Exception):
    pass


@dataclass
class ProcessResult:
    name: str
    command: list[str]
    returncode: int | None
    stdout_lines: list[str]
    stderr_lines: list[str]


class Process:
    def __init__(self, name: str, command: list[str]):
        self.name = name
        self.command = command
        self.stdout_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._lock = threading.Lock()
        self.proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        self._threads = [
            threading.Thread(
                target=self._read_stream,
                args=(self.proc.stdout, "stdout"),
                daemon=True,
            ),
            threading.Thread(
                target=self._read_stream,
                args=(self.proc.stderr, "stderr"),
                daemon=True,
            ),
        ]
        for thread in self._threads:
            thread.start()

    def _read_stream(self, stream, label: str) -> None:
        if stream is None:
            return
        for line in iter(stream.readline, ""):
            line = line.rstrip("\n")
            with self._lock:
                if label == "stdout":
                    self.stdout_lines.append(line)
                else:
                    self.stderr_lines.append(line)
        stream.close()

    def lines(self, label: str) -> list[str]:
        with self._lock:
            source = self.stdout_lines if label == "stdout" else self.stderr_lines
            return list(source)

    def wait_ready(self, timeout: float = READY_TIMEOUT) -> dict:
        deadline = time.monotonic() + timeout
        seen = 0
        while time.monotonic() < deadline:
            lines = self.lines("stdout")
            while seen < len(lines):
                line = lines[seen]
                seen += 1
                record = parse_record(self.name, line)
                if record.get("type") == "ready":
                    return record
            if self.proc.poll() is not None:
                raise CheckFailure(
                    f"{self.name} exited with {self.proc.returncode} before printing ready\n"
                    + self.describe_output()
                )
            time.sleep(0.02)
        raise CheckFailure(
            f"{self.name} did not print ready within {timeout:.1f} seconds\n"
            + self.describe_output()
        )

    def wait_exit(self, timeout: float = EXIT_TIMEOUT) -> int:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            self.stop()
            raise CheckFailure(
                f"{self.name} did not exit within {timeout:.1f} seconds\n"
                + self.describe_output()
            ) from error

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(timeout=2.0)
        self.join_readers()

    def join_readers(self) -> None:
        for thread in self._threads:
            thread.join(timeout=1.0)

    def finish(self) -> ProcessResult:
        self.join_readers()
        return ProcessResult(
            name=self.name,
            command=self.command,
            returncode=self.proc.returncode,
            stdout_lines=self.lines("stdout"),
            stderr_lines=self.lines("stderr"),
        )

    def describe_output(self) -> str:
        out = "\n".join(self.lines("stdout"))
        err = "\n".join(self.lines("stderr"))
        return f"{self.name} stdout so far:\n{out or '<empty>'}\n{self.name} stderr so far:\n{err or '<empty>'}"


@dataclass
class SideResult:
    process: ProcessResult
    ready: dict | None
    records: list[dict]
    summary: dict | None


@dataclass
class PairResult:
    label: str
    listener: SideResult
    dialer: SideResult


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def parse_record(name: str, line: str) -> dict:
    try:
        record = json.loads(line)
    except json.JSONDecodeError as error:
        raise CheckFailure(
            f"{name} printed a non JSON stdout line: {line!r}"
        ) from error
    if not isinstance(record, dict):
        raise CheckFailure(
            f"{name} printed a stdout line that is not a JSON object: {line!r}"
        )
    return record


def parse_records(result: ProcessResult) -> list[dict]:
    records = []
    for line in result.stdout_lines:
        records.append(parse_record(result.name, line))
    return records


def side_result(process: ProcessResult) -> SideResult:
    records = parse_records(process)
    ready_records = [record for record in records if record.get("type") == "ready"]
    summaries = [record for record in records if record.get("type") == "summary"]
    return SideResult(
        process=process,
        ready=ready_records[0] if ready_records else None,
        records=records,
        summary=summaries[-1] if summaries else None,
    )


def command_for(
    prefix: list[str],
    role: str,
    mode: str,
    key_file: Path,
    pins_file: Path | None,
    dial: str | None,
    implementation: str,
    registered_file: Path | None = None,
    on_weakened: str | None = None,
    static_pin_level: int | None = None,
    ping: bool = False,
) -> list[str]:
    timeout = f"{SESSION_TIMEOUT}s" if implementation == "go" else str(SESSION_TIMEOUT)
    command = [
        *prefix,
        "--role",
        role,
        "--mode",
        mode,
        "--key-file",
        str(key_file),
        "--timeout",
        timeout,
    ]
    if pins_file is not None:
        command.extend(["--pins-file", str(pins_file)])
    if dial is not None:
        command.extend(["--dial", dial])
    if registered_file is not None:
        command.extend(["--registered-file", str(registered_file)])
    if on_weakened is not None:
        command.extend(["--on-weakened", on_weakened])
    if static_pin_level is not None:
        command.extend(["--static-pin-level", str(static_pin_level)])
    if ping:
        command.append("--ping")
    return command


def run_pair(
    label: str,
    description: str,
    listener_impl: str,
    dialer_impl: str,
    mode: str,
    listener_key: Path,
    dialer_key: Path,
    dialer_pins: Path | None,
    commands: dict[str, list[str]],
    dialer_static_pin: int | None = None,
    listener_pins: Path | None = None,
    coordinate_registration: bool = True,
) -> PairResult:
    registered_file = listener_key.parent / f"{label}.registered"
    registered_file.unlink(missing_ok=True)
    listener_command = command_for(
        commands[listener_impl],
        "listener",
        mode,
        listener_key,
        listener_pins,
        None,
        listener_impl,
        registered_file,
    )
    listener = Process(f"{label} listener", listener_command)
    dialer = None
    try:
        ready = listener.wait_ready()
        address = ready.get("addr", "")
        require(
            isinstance(address, str) and address.startswith("/ip4/127.0.0.1/tcp/"),
            f"{label} listener address is not loopback TCP: {address}",
        )
        require(
            "/p2p/" in address,
            f"{label} listener address lacks a peer id: {address}",
        )

        dialer_command = command_for(
            commands[dialer_impl],
            "dialer",
            mode,
            dialer_key,
            dialer_pins,
            address,
            dialer_impl,
            registered_file if coordinate_registration else None,
            static_pin_level=dialer_static_pin,
            ping=coordinate_registration,
        )
        dialer = Process(f"{label} dialer", dialer_command)
        dialer_rc = dialer.wait_exit()

        # A listener exits on its own after a session. When the dialer has
        # refused the session, it would wait for another one until its
        # --timeout. No check reads what it prints then, so stop it.
        if dialer_rc == REFUSED:
            listener.stop()
        listener_rc = listener.wait_exit()

        listener_result = listener.finish()
        dialer_result = dialer.finish()
        pair = PairResult(
            label=label,
            listener=side_result(listener_result),
            dialer=side_result(dialer_result),
        )
        print_scenario(label, description, pair, listener_rc, dialer_rc)
        return pair
    finally:
        listener.stop()
        if dialer is not None:
            dialer.stop()


def print_scenario(
    label: str,
    description: str,
    pair: PairResult,
    listener_rc: int | None,
    dialer_rc: int | None,
) -> None:
    print(f"scenario {label}: {description}", flush=True)
    for side_name, side in (("listener", pair.listener), ("dialer", pair.dialer)):
        process = side.process
        print(f"{side_name} command: {shlex.join(process.command)}")
        print(f"{side_name} exit: {process.returncode}")
        print(f"{side_name} stdout:")
        if process.stdout_lines:
            for line in process.stdout_lines:
                print(line)
        else:
            print("<empty>")
        print(f"{side_name} stderr:")
        if process.stderr_lines:
            for line in process.stderr_lines:
                print(line)
        else:
            print("<empty>")
    print(f"scenario {label} process exits: listener {listener_rc}, dialer {dialer_rc}", flush=True)


def require_summary(side: SideResult, label: str, side_name: str) -> dict:
    require(
        side.summary is not None,
        f"scenario {label} {side_name} did not print a summary",
    )
    return side.summary


def require_ready_peer(side: SideResult, label: str, side_name: str) -> str:
    require(
        side.ready is not None and isinstance(side.ready.get("peer"), str),
        f"scenario {label} {side_name} did not print a ready peer",
    )
    return side.ready["peer"]


def audit_events_for(side: SideResult, peer: str) -> list[dict]:
    return [
        record
        for record in side.records
        if record.get("type") == "audit" and record.get("peer") == peer
    ]


def implementation_of(summary: dict) -> str:
    implementation = summary.get("implementation")
    require(
        isinstance(implementation, str) and implementation,
        "summary implementation missing",
    )
    return implementation


def tls_side_has_positive_suite_evidence(summary: dict) -> bool:
    # On Node 26 the inbound TLS socket does not report its key-exchange
    # group. The js helper says so in its summary and records an unobservable
    # session. Only that explicit report excuses a listener: a helper that
    # does not report the capability must show full evidence.
    return not (
        summary.get("role") == "listener"
        and summary.get("inbound_suite_observable") is False
    )


def assert_tls_success(pair: PairResult) -> None:
    label = pair.label
    listener_summary = require_summary(pair.listener, label, "listener")
    dialer_summary = require_summary(pair.dialer, label, "dialer")
    listener_peer = listener_summary.get("peer")
    dialer_peer = dialer_summary.get("peer")
    require(
        isinstance(listener_peer, str) and listener_peer,
        f"scenario {label} listener peer missing",
    )
    require(
        isinstance(dialer_peer, str) and dialer_peer,
        f"scenario {label} dialer peer missing",
    )

    for side_name, summary, local_peer, remote_peer in (
        ("listener", listener_summary, listener_peer, dialer_peer),
        ("dialer", dialer_summary, dialer_peer, listener_peer),
    ):
        require(
            summary.get("connected") is True,
            f"scenario {label} {side_name} did not connect",
        )
        require(
            summary.get("refused") is False,
            f"scenario {label} {side_name} unexpectedly refused",
        )
        require(
            summary.get("security") == "/tls/1.0.0",
            f"scenario {label} {side_name} security was {summary.get('security')!r}",
        )
        require(
            summary.get("remote_peer") == remote_peer,
            f"scenario {label} {side_name} remote peer mismatch",
        )
        require(
            summary.get("peer") == local_peer,
            f"scenario {label} {side_name} local peer mismatch",
        )

        if tls_side_has_positive_suite_evidence(summary):
            require(
                summary.get("observed_suite") == SUITE_X25519MLKEM768,
                f"scenario {label} {side_name} observed suite {summary.get('observed_suite')!r}, want 4588",
            )
            pin = summary.get("pin")
            require(
                isinstance(pin, dict) and pin.get("level") == 3,
                f"scenario {label} {side_name} pin is {pin!r}, want level 3",
            )
        else:
            implementation = implementation_of(summary)
            require(
                summary.get("observed_suite") is None,
                f"scenario {label} {implementation} listener reported suite "
                f"{summary.get('observed_suite')!r} although it says it cannot observe one",
            )
            require(
                summary.get("pin") is None,
                f"scenario {label} {implementation} listener invented a learned pin: {summary.get('pin')!r}",
            )

    require(
        dialer_summary.get("pinged") is True,
        f"scenario {label} the dialer's ping did not come back",
    )

    for side_name, side, summary, remote_peer in (
        ("listener", pair.listener, listener_summary, dialer_peer),
        ("dialer", pair.dialer, dialer_summary, listener_peer),
    ):
        events = audit_events_for(side, remote_peer)
        if tls_side_has_positive_suite_evidence(summary):
            require(
                any(event.get("suite") == SUITE_X25519MLKEM768 for event in events),
                f"scenario {label} {side_name} has no audit event for suite 0x11ec",
            )
        else:
            require(
                any(event.get("kind") == "transport_unobserved" for event in events),
                f"scenario {label} listener has no transport_unobserved audit event",
            )
            require(
                any(
                    event.get("kind") == "finding"
                    and event.get("finding") == "suite_unknown"
                    and event.get("suite") is None
                    for event in events
                ),
                f"scenario {label} listener has no suite_unknown audit event",
            )
    print(
        f"scenario {label} checks: TLS evidence and implementation-specific pins confirmed",
        flush=True,
    )


def read_pins(path: Path) -> dict[str, picr.Pin]:
    """The records of a pin file. A damaged or missing file is a failure."""
    try:
        return picr.load_pins(path, 100)[0]
    except (OSError, picr.PinSnapshotError) as error:
        raise CheckFailure(f"pin file {path}: {error}") from error


def assert_pin_file(path: Path, peer: str, label: str) -> None:
    pin = read_pins(path).get(peer)
    require(pin is not None, f"scenario {label} pin file has no record for {peer}")
    require(
        pin.level == 3,
        f"scenario {label} persisted pin level is {pin.level}, want 3",
    )


def assert_downgrade_refusal(pair: PairResult, first: PairResult, pins_file: Path) -> None:
    label = pair.label
    first_listener_peer = require_ready_peer(first.listener, first.label, "listener")
    second_listener_peer = require_ready_peer(pair.listener, label, "listener")
    require(
        first_listener_peer == second_listener_peer,
        f"scenario {label} listener identity changed across restart",
    )

    first_dialer_peer = require_ready_peer(first.dialer, first.label, "dialer")
    second_dialer_peer = require_ready_peer(pair.dialer, label, "dialer")
    require(
        first_dialer_peer == second_dialer_peer,
        f"scenario {label} dialer identity changed across restart",
    )

    summary = require_summary(pair.dialer, label, "dialer")
    require(
        summary.get("connected") is False,
        f"scenario {label} downgrade unexpectedly connected",
    )
    require(
        summary.get("refused") is True,
        f"scenario {label} downgrade was not a PICR refusal",
    )
    # The guards negotiate the security protocol before observing the
    # session. Their typed refusal errors carry that negotiated protocol, so
    # /noise is observed evidence here rather than the configured mode.
    require(
        summary.get("security") == "/noise",
        f"scenario {label} security was {summary.get('security')!r}",
    )
    require(
        summary.get("observed_suite") == SUITE_X25519,
        f"scenario {label} observed suite {summary.get('observed_suite')!r}, want 29",
    )
    require(
        summary.get("remote_peer") == second_listener_peer,
        f"scenario {label} dialer remote peer mismatch",
    )
    pin = summary.get("pin")
    require(
        isinstance(pin, dict) and pin.get("level") == 3,
        f"scenario {label} pin after refusal is {pin!r}, want level 3",
    )
    events = audit_events_for(pair.dialer, second_listener_peer)
    require(
        any(
            event.get("kind") == "finding"
            and event.get("finding") == "suite_weakened"
            and event.get("action") == "refuse"
            and event.get("pinned") == 3
            and event.get("actual") == 0
            and event.get("suite") == SUITE_X25519
            for event in events
        ),
        f"scenario {label} lacks a refused suite_weakened audit event for suite 0x001d",
    )
    assert_pin_file(pins_file, second_listener_peer, label)
    print(
        f"scenario {label} checks: Noise downgrade refused with the level 3 pin intact",
        flush=True,
    )


def assert_static_pin_refusal(pair: PairResult) -> None:
    label = pair.label
    listener_peer = require_ready_peer(pair.listener, label, "listener")
    dialer_peer = require_ready_peer(pair.dialer, label, "dialer")
    summary = require_summary(pair.dialer, label, "dialer")
    require(
        pair.dialer.process.returncode == 2,
        f"scenario {label} dialer exited with {pair.dialer.process.returncode}, want refusal exit 2",
    )
    require(summary.get("connected") is False, f"scenario {label} unexpectedly connected")
    require(summary.get("refused") is True, f"scenario {label} was not a PICR refusal")
    require(
        summary.get("security") == "/noise",
        f"scenario {label} security was {summary.get('security')!r}",
    )
    require(
        summary.get("observed_suite") == SUITE_X25519,
        f"scenario {label} observed suite {summary.get('observed_suite')!r}, want 29",
    )
    require(
        summary.get("pin") is None,
        f"scenario {label} static refusal invented a learned pin: {summary.get('pin')!r}",
    )
    require(
        summary.get("remote_peer") == listener_peer,
        f"scenario {label} dialer remote peer mismatch",
    )
    require(
        summary.get("peer") == dialer_peer,
        f"scenario {label} dialer peer mismatch",
    )
    events = audit_events_for(pair.dialer, listener_peer)
    require(
        any(
            event.get("kind") == "finding"
            and event.get("finding") == "below_static_pin"
            and event.get("action") == "refuse"
            and event.get("pinned") == 3
            and event.get("actual") == 0
            and event.get("suite") == SUITE_X25519
            for event in events
        ),
        f"scenario {label} lacks a refused below_static_pin audit event for suite 0x001d",
    )
    print(
        f"scenario {label} checks: static pin refused classical Noise before use",
        flush=True,
    )


def assert_listener_refusal(pair: PairResult, pins_file: Path) -> None:
    label = pair.label
    dialer_peer = require_ready_peer(pair.dialer, label, "dialer")
    summary = require_summary(pair.listener, label, "listener")
    require(
        pair.listener.process.returncode == 2,
        f"scenario {label} listener exited with {pair.listener.process.returncode}, want refusal exit 2",
    )
    require(
        summary.get("connected") is False,
        f"scenario {label} listener unexpectedly registered the connection",
    )
    require(
        summary.get("refused") is True,
        f"scenario {label} listener did not make a PICR refusal",
    )
    require(
        summary.get("security") == "/noise",
        f"scenario {label} security was {summary.get('security')!r}",
    )
    require(
        summary.get("remote_peer") == dialer_peer,
        f"scenario {label} listener remote peer mismatch",
    )
    pin = summary.get("pin")
    require(
        isinstance(pin, dict) and pin.get("level") == 3,
        f"scenario {label} pin after refusal is {pin!r}, want level 3",
    )
    events = audit_events_for(pair.listener, dialer_peer)
    require(
        any(
            event.get("kind") == "finding"
            and event.get("finding") == "suite_weakened"
            and event.get("action") == "refuse"
            and event.get("pinned") == 3
            and event.get("actual") == 0
            and event.get("suite") == SUITE_X25519
            for event in events
        ),
        f"scenario {label} lacks a refused suite_weakened audit event for suite 0x001d",
    )
    assert_pin_file(pins_file, dialer_peer, label)
    # The dialer has no pin, so its own guard accepts the session. It finishes
    # the handshake first and may or may not see the connection before the
    # listener closes it, so "connected" is not asserted. It must still have
    # completed and reported that it did not refuse.
    require(
        pair.dialer.process.returncode == 0,
        f"scenario {label} dialer exited with {pair.dialer.process.returncode}, want 0",
    )
    dialer_summary = require_summary(pair.dialer, label, "dialer")
    require(
        dialer_summary.get("refused") is False,
        f"scenario {label} dialer refused, so the listener was not what stopped it",
    )
    print(
        f"scenario {label} checks: listener refused the inbound Noise downgrade with its pin intact",
        flush=True,
    )


def assert_normal_exit(pair: PairResult) -> None:
    for side_name, side in (("listener", pair.listener), ("dialer", pair.dialer)):
        require(
            side.process.returncode == 0,
            f"scenario {pair.label} {side_name} exited with {side.process.returncode}",
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-bin", required=True)
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--js-helper", required=True)
    parser.add_argument("--node-bin", default="node")
    parser.add_argument("--work-dir")
    return parser


def scenario_files(
    work: Path, label: str, listener_impl: str, dialer_impl: str
) -> tuple[Path, Path, Path]:
    return (
        work / f"{label}-{listener_impl}-listener.key",
        work / f"{label}-{dialer_impl}-dialer.key",
        work / f"{label}-{dialer_impl}-dialer.pins",
    )


def run_scenarios(commands: dict[str, list[str]], work: Path) -> None:
    initial_specs = [
        ("a", "Go listener, Rust dialer, TLS", "go", "rust"),
        ("b", "Rust listener, Go dialer, TLS", "rust", "go"),
        ("e", "Go listener, js dialer, TLS", "go", "js"),
        ("f", "js listener, Go dialer, TLS", "js", "go"),
        ("g", "Rust listener, js dialer, TLS", "rust", "js"),
        ("h", "js listener, Rust dialer, TLS", "js", "rust"),
    ]
    initial: dict[str, tuple[PairResult, tuple[Path, Path, Path], str, str]] = {}

    for label, description, listener_impl, dialer_impl in initial_specs:
        files = scenario_files(work, label, listener_impl, dialer_impl)
        pair = run_pair(
            label,
            description,
            listener_impl,
            dialer_impl,
            "tls",
            files[0],
            files[1],
            files[2],
            commands,
        )
        assert_normal_exit(pair)
        assert_tls_success(pair)
        listener_peer = require_ready_peer(pair.listener, label, "listener")
        assert_pin_file(files[2], listener_peer, label)
        initial[label] = (pair, files, listener_impl, dialer_impl)

    downgrade_specs = [
        ("c", "Go listener restarts Noise only, Rust dialer restores pins", "a"),
        ("d", "Rust listener restarts Noise only, Go dialer restores pins", "b"),
        ("i", "Go listener restarts Noise only, js dialer restores pins", "e"),
        ("j", "js listener restarts Noise only, Go dialer restores pins", "f"),
        ("k", "Rust listener restarts Noise only, js dialer restores pins", "g"),
        ("l", "js listener restarts Noise only, Rust dialer restores pins", "h"),
    ]
    for label, description, first_label in downgrade_specs:
        first, files, listener_impl, dialer_impl = initial[first_label]
        pair = run_pair(
            label,
            description,
            listener_impl,
            dialer_impl,
            "noise",
            files[0],
            files[1],
            files[2],
            commands,
        )
        require(
            pair.dialer.process.returncode == 2,
            f"scenario {label} dialer exited with {pair.dialer.process.returncode}, want refusal exit 2",
        )
        assert_downgrade_refusal(pair, first, files[2])

    static_specs = [
        (
            "m",
            "Go listener Noise only, js dialer has a static level 3 pin",
            "go",
            "js",
        ),
        (
            "n",
            "js listener Noise only, Rust dialer has a static level 3 pin",
            "js",
            "rust",
        ),
        (
            "o",
            "Rust listener Noise only, Go dialer has a static level 3 pin",
            "rust",
            "go",
        ),
    ]
    for label, description, listener_impl, dialer_impl in static_specs:
        files = scenario_files(work, label, listener_impl, dialer_impl)
        pair = run_pair(
            label,
            description,
            listener_impl,
            dialer_impl,
            "noise",
            files[0],
            files[1],
            None,
            commands,
            dialer_static_pin=3,
        )
        assert_static_pin_refusal(pair)

    # Listener-side enforcement: the Go listener learns the Rust dialer's
    # level over TLS, restarts with that pin, and refuses the same dialer when
    # it comes back with Noise only.
    listener_key, dialer_key, _ = scenario_files(work, "p", "go", "rust")
    listener_pins = work / "p-go-listener.pins"
    pair = run_pair(
        "p",
        "Go listener learns a Rust dialer over TLS",
        "go",
        "rust",
        "tls",
        listener_key,
        dialer_key,
        None,
        commands,
        listener_pins=listener_pins,
    )
    assert_normal_exit(pair)
    assert_tls_success(pair)
    assert_pin_file(listener_pins, require_ready_peer(pair.dialer, "p", "dialer"), "p")
    pair = run_pair(
        "q",
        "Go listener restores pins, the same Rust dialer returns Noise only",
        "go",
        "rust",
        "noise",
        listener_key,
        dialer_key,
        None,
        commands,
        listener_pins=listener_pins,
        coordinate_registration=False,
    )
    assert_listener_refusal(pair, listener_pins)

    print("all interop checks passed", flush=True)


def main() -> int:
    args = build_arg_parser().parse_args()
    go_binary = os.path.abspath(args.go_bin)
    rust_binary = os.path.abspath(args.rust_bin)
    js_helper = os.path.abspath(args.js_helper)

    try:
        require(os.path.isfile(go_binary), f"Go binary does not exist: {go_binary}")
        require(os.path.isfile(rust_binary), f"Rust binary does not exist: {rust_binary}")
        require(os.path.isfile(js_helper), f"js helper does not exist: {js_helper}")
        commands = {
            "go": [go_binary],
            "rust": [rust_binary],
            "js": [args.node_bin, js_helper],
        }
        if args.work_dir:
            work = Path(args.work_dir)
            work.mkdir(parents=True, exist_ok=True)
            run_scenarios(commands, work)
        else:
            with tempfile.TemporaryDirectory(prefix="picr-interop-run-") as directory:
                run_scenarios(commands, Path(directory))
    except CheckFailure as error:
        print(f"interop check failed: {error}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("interop check interrupted", file=sys.stderr, flush=True)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
