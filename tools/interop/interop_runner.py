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

SUITE_X25519MLKEM768 = 0x11EC
SUITE_X25519 = 0x001D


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

    def wait_ready(self, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        seen = 0
        while time.monotonic() < deadline:
            lines = self.lines("stdout")
            while seen < len(lines):
                line = lines[seen]
                seen += 1
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise CheckFailure(
                        f"{self.name} printed a non JSON stdout line: {line!r}"
                    ) from error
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

    def wait_exit(self, timeout: float) -> int:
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


def parse_records(result: ProcessResult) -> list[dict]:
    records = []
    for line in result.stdout_lines:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise CheckFailure(
                f"{result.name} printed a non JSON stdout line: {line!r}"
            ) from error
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
    binary: str,
    role: str,
    mode: str,
    key_file: Path,
    pins_file: Path | None,
    dial: str | None,
    implementation: str,
    registered_file: Path | None = None,
    on_weakened: str | None = None,
) -> list[str]:
    timeout = "12s" if implementation == "go" else "12"
    command = [
        binary,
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
    return command


def run_pair(
    label: str,
    description: str,
    listener_impl: str,
    dialer_impl: str,
    mode: str,
    listener_key: Path,
    dialer_key: Path,
    dialer_pins: Path,
    go_binary: str,
    rust_binary: str,
) -> PairResult:
    binaries = {"go": go_binary, "rust": rust_binary}
    registered_file = dialer_pins.parent / f"{label}.registered"
    registered_file.unlink(missing_ok=True)
    listener_command = command_for(
        binaries[listener_impl],
        "listener",
        mode,
        listener_key,
        None,
        None,
        listener_impl,
        registered_file,
    )
    listener = Process(f"{label} listener", listener_command)
    dialer = None
    try:
        ready = listener.wait_ready(5.0)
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
            binaries[dialer_impl],
            "dialer",
            mode,
            dialer_key,
            dialer_pins,
            address,
            dialer_impl,
            registered_file,
        )
        dialer = Process(f"{label} dialer", dialer_command)
        dialer_rc = dialer.wait_exit(15.0)

        if mode == "tls":
            listener_rc = listener.wait_exit(8.0)
        else:
            time.sleep(0.2)
            listener.stop()
            listener_rc = listener.proc.returncode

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


def assert_tls_success(pair: PairResult) -> None:
    label = pair.label
    listener_summary = require_summary(pair.listener, label, "listener")
    dialer_summary = require_summary(pair.dialer, label, "dialer")
    listener_peer = listener_summary.get("peer")
    dialer_peer = dialer_summary.get("peer")
    require(isinstance(listener_peer, str) and listener_peer, f"scenario {label} listener peer missing")
    require(isinstance(dialer_peer, str) and dialer_peer, f"scenario {label} dialer peer missing")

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
            summary.get("observed_suite") == SUITE_X25519MLKEM768,
            f"scenario {label} {side_name} observed suite {summary.get('observed_suite')!r}, want 4588",
        )
        require(
            summary.get("remote_peer") == remote_peer,
            f"scenario {label} {side_name} remote peer mismatch",
        )
        require(
            summary.get("peer") == local_peer,
            f"scenario {label} {side_name} local peer mismatch",
        )
        pin = summary.get("pin")
        require(
            isinstance(pin, dict) and pin.get("level") == 3,
            f"scenario {label} {side_name} pin is {pin!r}, want level 3",
        )

    for side_name, side, remote_peer in (
        ("listener", pair.listener, dialer_peer),
        ("dialer", pair.dialer, listener_peer),
    ):
        events = audit_events_for(side, remote_peer)
        require(
            any(event.get("suite") == SUITE_X25519MLKEM768 for event in events),
            f"scenario {label} {side_name} has no audit event for suite 0x11ec",
        )
    print(f"scenario {label} checks: TLS suite 0x11ec and level 3 pins confirmed", flush=True)


def assert_pin_file(path: Path, peer: str, label: str) -> None:
    require(path.exists(), f"scenario {label} pin file {path} does not exist")
    lines = path.read_text().splitlines()
    require(
        bool(lines) and lines[0] == "picr-pins-v1",
        f"scenario {label} pin file has a bad header",
    )
    for line in lines[1:]:
        fields = line.split()
        if len(fields) == 4 and fields[0] == peer:
            require(
                fields[1] == "3",
                f"scenario {label} persisted pin level is {fields[1]}, want 3",
            )
            return
    raise CheckFailure(f"scenario {label} pin file has no record for {peer}")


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
    # Both guards negotiate the security protocol before observing the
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
    parser.add_argument("--work-dir")
    return parser


def run_scenarios(go_binary: str, rust_binary: str, work: Path) -> None:
    keys = {
        "a_listener": work / "a-go-listener.key",
        "a_dialer": work / "a-rust-dialer.key",
        "a_pins": work / "a-rust-dialer.pins",
        "b_listener": work / "b-rust-listener.key",
        "b_dialer": work / "b-go-dialer.key",
        "b_pins": work / "b-go-dialer.pins",
    }

    scenario_a = run_pair(
        "a",
        "Go listener, Rust dialer, TLS",
        "go",
        "rust",
        "tls",
        keys["a_listener"],
        keys["a_dialer"],
        keys["a_pins"],
        go_binary,
        rust_binary,
    )
    assert_normal_exit(scenario_a)
    assert_tls_success(scenario_a)

    scenario_b = run_pair(
        "b",
        "Rust listener, Go dialer, TLS",
        "rust",
        "go",
        "tls",
        keys["b_listener"],
        keys["b_dialer"],
        keys["b_pins"],
        go_binary,
        rust_binary,
    )
    assert_normal_exit(scenario_b)
    assert_tls_success(scenario_b)

    scenario_c = run_pair(
        "c",
        "Go listener restarts Noise only, Rust dialer restores pins",
        "go",
        "rust",
        "noise",
        keys["a_listener"],
        keys["a_dialer"],
        keys["a_pins"],
        go_binary,
        rust_binary,
    )
    require(
        scenario_c.dialer.process.returncode == 2,
        f"scenario c dialer exited with {scenario_c.dialer.process.returncode}, want refusal exit 2",
    )
    assert_downgrade_refusal(scenario_c, scenario_a, keys["a_pins"])

    scenario_d = run_pair(
        "d",
        "Rust listener restarts Noise only, Go dialer restores pins",
        "rust",
        "go",
        "noise",
        keys["b_listener"],
        keys["b_dialer"],
        keys["b_pins"],
        go_binary,
        rust_binary,
    )
    require(
        scenario_d.dialer.process.returncode == 2,
        f"scenario d dialer exited with {scenario_d.dialer.process.returncode}, want refusal exit 2",
    )
    assert_downgrade_refusal(scenario_d, scenario_b, keys["b_pins"])

    print("all interop checks passed", flush=True)


def main() -> int:
    args = build_arg_parser().parse_args()
    go_binary = os.path.abspath(args.go_bin)
    rust_binary = os.path.abspath(args.rust_bin)

    try:
        require(os.path.isfile(go_binary), f"Go binary does not exist: {go_binary}")
        require(os.path.isfile(rust_binary), f"Rust binary does not exist: {rust_binary}")
        if args.work_dir:
            work = Path(args.work_dir)
            work.mkdir(parents=True, exist_ok=True)
            run_scenarios(go_binary, rust_binary, work)
        else:
            with tempfile.TemporaryDirectory(prefix="picr-interop-run-") as directory:
                run_scenarios(go_binary, rust_binary, Path(directory))
    except CheckFailure as error:
        print(f"interop check failed: {error}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("interop check interrupted", file=sys.stderr, flush=True)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
