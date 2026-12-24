#!/usr/bin/env python3
"""Runs the experimental negotiation check of spec/bp-c-libp2p.md between
every two implementations, on loopback TCP. README.md describes the cases."""

import argparse
import contextlib
import itertools
import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import interop_runner as interop
from interop_runner import CheckFailure, PairResult, SideResult, require

ROOT = Path(__file__).resolve().parents[2]
PROXY = ROOT / "tools/mitm/multistream_strip.py"
JS_HELPER = ROOT / "impl/picr-libp2p-js/test-support/interop.ts"
PYTHON_HELPER = ROOT / "impl/picr-libp2p-py/tests/interop.py"
TLS = "/tls/1.0.0"
NOISE = "/noise"
RESULTS = ("verified", "absent", "refused")
# js-libp2p 3.5.6 rejects the TLS certificates of py-libp2p 0.8.3. It reads only
# the first certificate extension, and that is not the one with the peer's key.
NO_TLS = {"js", "python"}


@dataclass(frozen=True)
class Case:
    name: str
    # The protocol that secures the connection.
    security: str
    # What the check of each peer finds, or None for a peer without the check.
    dialer: str | None
    listener: str | None
    # The dialer always has TLS and Noise, in this order.
    listener_mode: str = "both"
    # The proxy removes TLS from the negotiation.
    attacked: bool = False


CASES = (
    Case("honest", TLS, "verified", "verified"),
    Case("noise-only-listener", NOISE, "verified", "verified", listener_mode="noise"),
    Case("unchecked-listener", TLS, "absent", None),
    Case("unchecked-dialer", TLS, None, "absent"),
    Case("attacked", NOISE, "refused", "refused", attacked=True),
    Case("attacked-unchecked-listener", NOISE, "absent", None, attacked=True),
    Case("attacked-unchecked-dialer", NOISE, None, "absent", attacked=True),
)


def connect(
    case: Case, listener_impl: str, dialer_impl: str, commands: dict[str, list[str]], work: Path
) -> PairResult:
    directory = work / f"{case.name}-{listener_impl}-{dialer_impl}"
    directory.mkdir()

    with contextlib.ExitStack() as running:

        def start(name: str, command: list[str]) -> interop.Process:
            process = interop.Process(name, command)
            running.callback(process.stop)
            return process

        def start_helper(
            implementation: str, role: str, mode: str, checks: bool, dial: str | None = None
        ) -> interop.Process:
            command = interop.command_for(
                commands[implementation],
                role,
                mode,
                directory / f"{role}.key",
                None,
                dial,
                implementation,
                directory / "registered",
                ping=role == "dialer",
            )
            if checks:
                command.append("--negotiation-check")
            return start(f"{implementation} {role}", command)

        listener = start_helper(
            listener_impl, "listener", case.listener_mode, case.listener is not None
        )
        address = listener.wait_ready()["addr"]
        if case.attacked:
            [port] = re.findall(r"^/ip4/127\.0\.0\.1/tcp/(\d+)/p2p/", address)
            proxy = [sys.executable, str(PROXY), "--mode", "strip"]
            proxy += ["--target-host", "127.0.0.1", "--target-port", port]
            proxy += ["--timeout", str(interop.SESSION_TIMEOUT)]
            attacker = start("attacker", proxy).wait_ready()
            address = address.replace(f"/tcp/{port}/", f"/tcp/{attacker['listen_port']}/")
        dialer = start_helper(dialer_impl, "dialer", "both", case.dialer is not None, address)
        dialer.wait_exit()
        listener.wait_exit()
        return PairResult(
            case.name, interop.side_result(listener.finish()), interop.side_result(dialer.finish())
        )


def check_side(case: Case, found: str | None, local: SideResult, remote: SideResult) -> None:
    name = local.process.name
    require(local.ready is not None and remote.ready is not None, f"{name}: no ready line")
    require(local.summary is not None, f"{name}: no summary")
    refused = found == "refused"
    remote_peer = remote.ready["peer"]
    pinged = True if local.ready["role"] == "dialer" and not refused else None
    expected = {
        "connected": not refused,
        "pinged": pinged,
        "refused": refused,
        "security": case.security,
        "remote_peer": remote_peer,
        "negotiation": {result: int(result == found) for result in RESULTS},
    }
    actual = {field: local.summary.get(field) for field in expected}
    require(actual == expected, f"{name}: {actual} instead of {expected}")
    exit_code = local.process.returncode
    require(exit_code == (2 if refused else 0), f"{name}: exit code {exit_code}")
    if refused:
        reason = (
            f"picr negotiation check refused connection with {remote_peer}: "
            f"both peers support {TLS}, but the connection was secured with {case.security}"
        )
        require(reason in local.summary.get("error", ""), f"{name}: the error is not {reason!r}")
        # The pin store never sees a refused session.
        require(local.summary.get("pin") is None, f"{name}: a refused session made a pin")


def run_case(
    case: Case, listener_impl: str, dialer_impl: str, commands: dict[str, list[str]], work: Path
) -> str | None:
    """Returns what went wrong, or None."""
    try:
        pair = connect(case, listener_impl, dialer_impl, commands, work)
    except CheckFailure as error:
        return str(error)
    try:
        check_side(case, case.dialer, pair.dialer, pair.listener)
        check_side(case, case.listener, pair.listener, pair.dialer)
    except CheckFailure as error:
        lines = [str(error)]
        for side in (pair.listener, pair.dialer):
            process = side.process
            output = process.stdout_lines + process.stderr_lines
            lines += [f"{process.name}: {line}" for line in output]
        return "\n".join(lines)
    return None


def add_helper_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--go-bin", required=True)
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--node-bin", default="node")
    parser.add_argument(
        "--python-bin", help="a Python with py-libp2p; without it, Python is left out"
    )
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 8))


def helper_commands(options: argparse.Namespace) -> dict[str, list[str]]:
    commands = {
        "go": [os.path.abspath(options.go_bin)],
        "rust": [os.path.abspath(options.rust_bin)],
        "js": [options.node_bin, str(JS_HELPER)],
    }
    if options.python_bin:
        commands["python"] = [options.python_bin, str(PYTHON_HELPER)]
    else:
        print("no --python-bin: Python is left out", flush=True)
    return commands


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_helper_options(parser)
    options = parser.parse_args()
    commands = helper_commands(options)

    failures = 0
    with (
        tempfile.TemporaryDirectory(prefix="picr-negotiation-run-") as work,
        ThreadPoolExecutor(options.jobs) as pool,
    ):
        runs = [
            (
                f"{case.name}: {dialer} dials {listener}",
                pool.submit(run_case, case, listener, dialer, commands, Path(work)),
            )
            for case in CASES
            for dialer, listener in itertools.permutations(commands, 2)
            if case.security != TLS or {dialer, listener} != NO_TLS
        ]
        for label, run in runs:
            problem = run.result()
            print(f"{'FAIL' if problem else 'PASS'} {label}", flush=True)
            if problem:
                failures += 1
                print(problem, flush=True)
    print(f"negotiation checks passed: {len(runs) - failures}/{len(runs)}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
