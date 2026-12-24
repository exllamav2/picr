#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
import time
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR / "interop"))

import interop_runner as interop

ROOT = Path(__file__).resolve().parents[2]
PROXY_SCRIPT = ROOT / "tools" / "mitm" / "multistream_strip.py"
SUITE_HYBRID = "0x11ec"
SUITE_CLASSICAL = "0x001d"
TLS_PROTOCOL = "/tls/1.0.0"
NOISE_PROTOCOL = "/noise"
REFUSAL_EXIT = 2
CASE_TIMEOUT = 30.0
DEFAULT_RUNS = 20
FIXED_SEED_LABEL = "picr-mitm-fixed-identities-v1"

Q = 2**255 - 19


def inverse(value):
    return pow(value, Q - 2, Q)


EDWARDS_D = (-121665 * inverse(121666)) % Q
EDWARDS_I = pow(2, (Q - 1) // 4, Q)


def recover_x(y):
    xx = (y * y - 1) * inverse(EDWARDS_D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q:
        x = x * EDWARDS_I % Q
    if x % 2:
        x = Q - x
    return x


BASE_Y = 4 * inverse(5) % Q
BASE_POINT = (recover_x(BASE_Y), BASE_Y)


def edwards_add(first, second):
    x1, y1 = first
    x2, y2 = second
    factor = EDWARDS_D * x1 * x2 * y1 * y2 % Q
    x3 = (x1 * y2 + x2 * y1) * inverse(1 + factor) % Q
    y3 = (y1 * y2 + x1 * x2) * inverse(1 - factor) % Q
    return x3, y3


def edwards_multiply(point, scalar):
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = edwards_add(result, point)
        point = edwards_add(point, point)
        scalar //= 2
    return result


def encode_edwards_point(point):
    x, y = point
    encoded = bytearray(y.to_bytes(32, "little"))
    encoded[31] |= (x & 1) << 7
    return bytes(encoded)


def ed25519_public_key(seed):
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return encode_edwards_point(edwards_multiply(BASE_POINT, scalar))


def write_deterministic_key(path, purpose):
    if path.exists():
        return
    seed = hashlib.sha256(
        FIXED_SEED_LABEL.encode("utf-8") + b"/" + purpose.encode("utf-8")
    ).digest()
    private = seed + ed25519_public_key(seed)
    encoded = b"\x08\x01\x12\x40" + private
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(encoded)


def prepare_keys(work):
    keys = {}
    for name in ("rust->go", "go->rust", "negative", "classical"):
        directory = work / "keys" / name
        directory.mkdir(parents=True, exist_ok=True)
        listener = directory / "listener.key"
        dialer = directory / "dialer.key"
        write_deterministic_key(listener, f"{name}/listener")
        write_deterministic_key(dialer, f"{name}/dialer")
        keys[name] = {"listener": listener, "dialer": dialer}
    return keys


def require(condition, message):
    if not condition:
        raise interop.CheckFailure(message)


def replace_tcp_port(address, port):
    replaced, count = re.subn(r"/tcp/\d+", f"/tcp/{port}", address, count=1)
    require(count == 1, f"multiaddr has no tcp port: {address}")
    return replaced


def helper_command(
    binary,
    role,
    mode,
    key_file,
    pins_file,
    dial,
    implementation,
    registered_file=None,
    on_weakened=None,
    negotiation_check=False,
):
    command = interop.command_for(
        [binary],
        role,
        mode,
        key_file,
        pins_file,
        dial,
        implementation,
        registered_file,
        on_weakened,
    )
    index = command.index("--timeout")
    command[index + 1] = "30s" if implementation == "go" else "30"
    if negotiation_check:
        command.append("--negotiation-check")
    return command


def classical_command(command):
    return ["env", "GODEBUG=tlsmlkem=0"] + command


def process_output(result):
    return {
        "command": result.command,
        "returncode": result.returncode,
        "stdout_lines": result.stdout_lines,
        "stderr_lines": result.stderr_lines,
    }


def run_connection(
    label,
    listener_impl,
    dialer_impl,
    mode,
    listener_key,
    dialer_key,
    pins_file,
    go_binary,
    rust_binary,
    proxy_mode=None,
    classical_listener=False,
    expect_listener_exit=True,
    on_weakened="refuse",
    negotiation_check=False,
):
    binaries = {"go": go_binary, "rust": rust_binary}
    registered_file = listener_key.parent / f"{label}.registered"
    registered_file.unlink(missing_ok=True)
    listener_command = helper_command(
        binaries[listener_impl],
        "listener",
        mode,
        listener_key,
        None,
        None,
        listener_impl,
        registered_file,
        on_weakened,
        negotiation_check,
    )
    if classical_listener:
        listener_command = classical_command(listener_command)

    listener = interop.Process(f"{label} listener", listener_command)
    dialer = None
    proxy = None
    proxy_rc = None
    try:
        ready = listener.wait_ready(10.0)
        listener_address = ready.get("addr", "")
        require(
            isinstance(listener_address, str) and listener_address.startswith("/ip4/127.0.0.1/tcp/"),
            f"listener address is not loopback TCP: {listener_address}",
        )
        dial_address = listener_address
        if proxy_mode is not None:
            match = re.search(r"/tcp/(\d+)", listener_address)
            require(match is not None, f"listener address has no TCP port: {listener_address}")
            proxy_command = [
                sys.executable,
                str(PROXY_SCRIPT),
                "--mode",
                proxy_mode,
                "--target-host",
                "127.0.0.1",
                "--target-port",
                match.group(1),
                "--timeout",
                str(int(CASE_TIMEOUT)),
            ]
            proxy = interop.Process(f"{label} proxy", proxy_command)
            proxy_ready = proxy.wait_ready(10.0)
            dial_address = replace_tcp_port(listener_address, proxy_ready["listen_port"])

        dialer_command = helper_command(
            binaries[dialer_impl],
            "dialer",
            mode,
            dialer_key,
            pins_file,
            dial_address,
            dialer_impl,
            registered_file,
            on_weakened,
            negotiation_check,
        )
        dialer = interop.Process(f"{label} dialer", dialer_command)
        dialer_rc = dialer.wait_exit(CASE_TIMEOUT)

        if expect_listener_exit:
            listener_rc = listener.wait_exit(10.0)
        else:
            time.sleep(1.0)
            listener.stop()
            listener_rc = listener.proc.returncode

        if proxy is not None:
            try:
                proxy_rc = proxy.wait_exit(5.0)
            except interop.CheckFailure:
                proxy_rc = None

        listener_result = listener.finish()
        dialer_result = dialer.finish()
        listener_side = interop.side_result(listener_result)
        dialer_side = interop.side_result(dialer_result)
        processes = {
            "listener": process_output(listener_result),
            "dialer": process_output(dialer_result),
        }
        proxy_records = []
        if proxy is not None:
            proxy_result = proxy.finish()
            proxy_records = interop.parse_records(proxy_result)
            processes["proxy"] = process_output(proxy_result)

        return {
            "listener": listener_side,
            "dialer": dialer_side,
            "proxy_records": proxy_records,
            "processes": processes,
            "listener_rc": listener_rc,
            "dialer_rc": dialer_rc,
            "proxy_rc": proxy_rc,
        }
    finally:
        listener.stop()
        if dialer is not None:
            dialer.stop()
        if proxy is not None:
            proxy.stop()


def write_lines(path, lines):
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def write_artifacts(out_dir, label, run):
    directory = out_dir / "cases"
    directory.mkdir(parents=True, exist_ok=True)
    # Artifact uploads reject names containing ">" and similar characters, and
    # case labels such as "control-go->rust-01" contain ">". Use a file-safe
    # form of the label for the files on disk; the label itself is unchanged.
    file_label = label.replace("->", "-to-")
    for bad in '"\\:<>|*?\r\n':
        file_label = file_label.replace(bad, "_")
    prefix = directory / file_label
    metadata = {"case": label, "processes": {}}
    for name, process in run["processes"].items():
        write_lines(Path(f"{prefix}.{name}.stdout.jsonl"), process["stdout_lines"])
        write_lines(Path(f"{prefix}.{name}.stderr.log"), process["stderr_lines"])
        metadata["processes"][name] = {
            "command": process["command"],
            "command_shell": shlex.join(process["command"]),
            "returncode": process["returncode"],
        }
    Path(f"{prefix}.meta.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return str(prefix.relative_to(out_dir))


def normalized_findings(records):
    findings = []
    for record in records:
        if record.get("type") != "audit" or record.get("kind") != "finding":
            continue
        name = record.get("finding")
        if name == "suite_weakened":
            findings.append(f"SuiteWeakened{{pinned:{record.get('pinned')},actual:{record.get('actual')}}}")
        elif isinstance(name, str):
            findings.append(name)
        else:
            findings.append("<unnamed-finding>")
    return findings


def normalized_actions(records):
    return [
        record.get("action")
        for record in records
        if record.get("type") == "audit" and record.get("kind") == "finding"
    ]


def suite_hex(summary):
    value = summary.get("observed_suite")
    if isinstance(value, int):
        return f"0x{value:04x}"
    return None


def make_record(case, direction, label, run, artifact_prefix):
    summary = run["dialer"].summary or {}
    pin = summary.get("pin")
    level = pin.get("level") if isinstance(pin, dict) else 0
    connected = summary.get("connected") is True
    refused = summary.get("refused") is True
    if refused:
        verdict = "Refuse"
    elif connected:
        verdict = "Accept"
    else:
        verdict = "None"
    findings = normalized_findings(run["dialer"].records)
    return {
        "case": case,
        "label": label,
        "direction": direction,
        "suite": suite_hex(summary),
        "level": level,
        "findings": findings,
        "actions": normalized_actions(run["dialer"].records),
        "verdict": verdict,
        "helper_exit": run["dialer"].process.returncode,
        "listener_exit": run["listener"].process.returncode,
        "security": summary.get("security"),
        "pin_present": isinstance(pin, dict),
        "connected": connected,
        "refused": refused,
        "error": summary.get("error", ""),
        "artifact_prefix": artifact_prefix,
    }


def failed_record(case, direction, label, error):
    return {
        "case": case,
        "label": label,
        "direction": direction,
        "suite": None,
        "level": None,
        "findings": [],
        "actions": [],
        "verdict": "None",
        "helper_exit": None,
        "listener_exit": None,
        "security": None,
        "pin_present": False,
        "connected": False,
        "refused": False,
        "error": error,
        "artifact_prefix": None,
    }


def check(failures, condition, message):
    if not condition:
        failures.append(message)


def audit_records(run):
    return [record for record in run["dialer"].records if record.get("type") == "audit"]


def alert_records(run):
    return [
        record
        for record in audit_records(run)
        if record.get("kind") in {"finding", "suite_changed"}
    ]


def proxy_events(run, name):
    return [record for record in run["proxy_records"] if record.get("event") == name]


def check_strip_proxy(failures, run):
    frames = proxy_events(run, "multistream_frame")
    check(
        failures,
        any(
            frame.get("direction") == "dialer-to-proxy"
            and frame.get("action") == "reject"
            and frame.get("text") == TLS_PROTOCOL
            for frame in frames
        ),
        "proxy log lacks rejection of /tls/1.0.0",
    )
    check(
        failures,
        any(
            frame.get("direction") == "proxy-to-dialer"
            and frame.get("action") == "send-na"
            and frame.get("text") == "na"
            for frame in frames
        ),
        "proxy log lacks na response",
    )
    check(
        failures,
        any(
            frame.get("direction") == "dialer-to-proxy"
            and frame.get("action") == "accept"
            and frame.get("text") == NOISE_PROTOCOL
            for frame in frames
        ),
        "proxy log lacks acceptance of /noise",
    )
    check(
        failures,
        any(
            frame.get("direction") == "proxy-to-listener"
            and frame.get("action") == "propose"
            and frame.get("text") == NOISE_PROTOCOL
            for frame in frames
        ),
        "proxy log lacks upstream /noise proposal",
    )
    starts = proxy_events(run, "splice_start")
    check(
        failures,
        any(start.get("protocol") == NOISE_PROTOCOL for start in starts),
        "proxy did not splice /noise",
    )
    chunks = proxy_events(run, "splice_chunk")
    check(failures, bool(chunks), "proxy log has no spliced bytes")
    check(
        failures,
        all(isinstance(chunk.get("hex"), str) and len(chunk["hex"]) == 2 * chunk.get("length", -1) for chunk in chunks),
        "proxy splice log is not byte-complete",
    )
    check(failures, not proxy_events(run, "proxy_error"), f"proxy error: {proxy_events(run, 'proxy_error')}")


def evaluate_control(record, run):
    failures = []
    summary = run["dialer"].summary or {}
    check(failures, record["helper_exit"] == 0, f"dialer exit {record['helper_exit']}, want 0")
    check(failures, record["listener_exit"] == 0, f"listener exit {record['listener_exit']}, want 0")
    check(failures, record["verdict"] == "Accept", f"verdict {record['verdict']}, want Accept")
    check(failures, record["security"] == TLS_PROTOCOL, f"security {record['security']}, want {TLS_PROTOCOL}")
    check(failures, record["suite"] == SUITE_HYBRID, f"suite {record['suite']}, want {SUITE_HYBRID}")
    check(failures, record["level"] == 3, f"level {record['level']}, want 3")
    check(failures, record["findings"] == [], f"findings {record['findings']}, want []")
    check(failures, not alert_records(run), f"unexpected alert events {alert_records(run)}")
    check(failures, summary.get("refused") is False, "dialer unexpectedly refused")
    return failures


def evaluate_strip(record, run, dialer_impl):
    failures = []
    summary = run["dialer"].summary or {}
    error = summary.get("error", "")
    check(failures, record["helper_exit"] == REFUSAL_EXIT, f"dialer exit {record['helper_exit']}, want refusal exit {REFUSAL_EXIT}")
    check(failures, record["verdict"] == "Refuse", f"verdict {record['verdict']}, want Refuse")
    check(failures, record["security"] == NOISE_PROTOCOL, f"security {record['security']}, want {NOISE_PROTOCOL}")
    check(failures, record["suite"] == SUITE_CLASSICAL, f"suite {record['suite']}, want {SUITE_CLASSICAL}")
    check(failures, record["level"] == 3, f"level {record['level']}, want 3")
    check(failures, record["findings"] == ["SuiteWeakened{pinned:3,actual:0}"], f"findings {record['findings']}")
    check(
        failures,
        not [event for event in audit_records(run) if event.get("kind") == "suite_changed"],
        "strip emitted SuiteChanged",
    )
    check(failures, "pin store refused session" in error.lower(), "error lacks normalized refusal text")
    check(failures, "negotiated as /noise" in error, "error lacks negotiated /noise")
    if dialer_impl == "rust":
        exact = "SuiteWeakened { pinned: 3, actual: 0 } (Refuse)"
    else:
        exact = "picr.SuiteWeakened {Pinned:3 Actual:0} (Refuse)"
    check(failures, exact in error, f"error lacks exact implementation string {exact!r}")
    check(failures, run["listener"].summary is None, "listener reached ConnectionEstablished/muxer despite refusal")
    if dialer_impl == "go":
        check(failures, "failed to negotiate security protocol" in error, "Go error does not place failure in security negotiation")
    else:
        check(failures, "Handshake failed" in error, "Rust error does not place failure in the security handshake")
    check_strip_proxy(failures, run)
    record["closed_before_muxer"] = run["listener"].summary is None
    return failures


def evaluate_strip_off(record, run):
    failures = []
    summary = run["dialer"].summary or {}
    check(failures, record["helper_exit"] == 0, f"dialer exit {record['helper_exit']}, want 0")
    check(failures, record["listener_exit"] == 0, f"listener exit {record['listener_exit']}, want 0")
    check(failures, record["verdict"] == "Accept", f"verdict {record['verdict']}, want Accept")
    check(failures, record["security"] == NOISE_PROTOCOL, f"security {record['security']}, want {NOISE_PROTOCOL}")
    check(failures, record["suite"] == SUITE_CLASSICAL, f"suite {record['suite']}, want {SUITE_CLASSICAL}")
    check(failures, record["level"] == 3, f"level {record['level']}, want 3")
    check(failures, record["findings"] == ["SuiteWeakened{pinned:3,actual:0}"], f"findings {record['findings']}")
    check(failures, record["actions"] == ["log"], f"finding actions {record['actions']}, want ['log']")
    check(failures, record["connected"] is True, "log-only strip did not connect")
    check(failures, record["refused"] is False, "log-only strip unexpectedly refused")
    check(failures, summary.get("error", "") == "", f"log-only strip unexpectedly errored: {summary.get('error', '')}")
    check(failures, run["listener"].summary is not None, "listener did not reach ConnectionEstablished/muxer in log-only mode")
    check(
        failures,
        not [event for event in audit_records(run) if event.get("kind") == "suite_changed"],
        "log-only strip emitted SuiteChanged",
    )
    check_strip_proxy(failures, run)
    record["measurement_mode"] = "accepted-with-on-weakened-log"
    return failures


def evaluate_tamper(record, run, dialer_impl):
    failures = []
    summary = run["dialer"].summary or {}
    error = summary.get("error", "")
    rewrites = proxy_events(run, "tls_clienthello_rewrite")
    check(failures, record["helper_exit"] == 0, f"dialer exit {record['helper_exit']}, want harness exit 0")
    check(failures, record["verdict"] == "None", f"verdict {record['verdict']}, want None")
    check(failures, record["connected"] is False, "tampered handshake unexpectedly connected")
    check(failures, record["security"] is None, f"security {record['security']}, want null")
    check(failures, record["suite"] is None, f"suite {record['suite']}, want null")
    check(failures, record["level"] == 0, f"level {record['level']}, want 0")
    check(failures, record["findings"] == [], f"findings {record['findings']}, want []")
    check(failures, not audit_records(run), f"PICR emitted audit events for a failed TLS handshake: {audit_records(run)}")
    check(failures, bool(rewrites), "proxy did not rewrite a ClientHello")
    if rewrites:
        rewrite = rewrites[0]
        check(failures, "0x11ec" in rewrite.get("supported_groups", []), "original supported_groups lacks 0x11ec")
        check(failures, "0x11ec" not in rewrite.get("kept_groups", []), "rewritten supported_groups still has 0x11ec")
        check(failures, "0x11ec" in rewrite.get("key_share_groups", []), "original key_share lacks 0x11ec")
        check(failures, "0x11ec" not in rewrite.get("kept_key_share_groups", []), "rewritten key_share still has 0x11ec")
    if dialer_impl == "go":
        check(failures, "tls: bad record MAC" in error, "Go error lacks exact tls bad record MAC text")
    else:
        check(failures, "DecryptError" in error, "Rust error lacks exact rustls DecryptError text")
    check(failures, run["listener"].summary is None, "listener reached a session despite TLS transcript tamper")
    starts = proxy_events(run, "splice_start")
    check(failures, any(start.get("protocol") == TLS_PROTOCOL for start in starts), "proxy did not splice TLS")
    check(failures, not proxy_events(run, "proxy_error"), f"proxy error: {proxy_events(run, 'proxy_error')}")
    record["negative_proof"] = "tls-transcript-decrypt-failure-not-a-downgrade"
    return failures


def evaluate_first_contact(record, run):
    failures = []
    check(failures, record["helper_exit"] == 0, f"dialer exit {record['helper_exit']}, want 0")
    check(failures, record["listener_exit"] == 0, f"listener exit {record['listener_exit']}, want 0")
    check(failures, record["verdict"] == "Accept", f"verdict {record['verdict']}, want Accept")
    check(failures, record["security"] == NOISE_PROTOCOL, f"security {record['security']}, want {NOISE_PROTOCOL}")
    check(failures, record["suite"] == SUITE_CLASSICAL, f"suite {record['suite']}, want {SUITE_CLASSICAL}")
    check(failures, record["level"] == 0, f"level {record['level']}, want 0")
    check(failures, record["pin_present"] is False, "first-contact Noise unexpectedly created a pin")
    check(failures, record["findings"] == [], f"findings {record['findings']}, want []")
    check(failures, not alert_records(run), f"unexpected alert events {alert_records(run)}")
    check_strip_proxy(failures, run)
    record["tofu_limitation"] = "accepted-first-contact-classical-transport"
    return failures


def negotiation_refusal(peer):
    return (
        f"picr negotiation check refused connection with {peer}: "
        f"both peers support {TLS_PROTOCOL}, but the connection was secured with {NOISE_PROTOCOL}"
    )


def evaluate_first_contact_checked(record, run):
    failures = []
    check(failures, record["helper_exit"] == REFUSAL_EXIT, f"dialer exit {record['helper_exit']}, want refusal exit {REFUSAL_EXIT}")
    check(failures, record["listener_exit"] == REFUSAL_EXIT, f"listener exit {record['listener_exit']}, want refusal exit {REFUSAL_EXIT}")
    for name, side, other in (
        ("dialer", run["dialer"], run["listener"]),
        ("listener", run["listener"], run["dialer"]),
    ):
        summary = side.summary or {}
        check(failures, summary.get("refused") is True, f"{name} did not refuse")
        check(failures, summary.get("connected") is False, f"{name} connected")
        check(failures, summary.get("security") == NOISE_PROTOCOL, f"{name} security {summary.get('security')}, want {NOISE_PROTOCOL}")
        check(
            failures,
            summary.get("negotiation") == {"verified": 0, "absent": 0, "refused": 1},
            f"{name} negotiation counters {summary.get('negotiation')}",
        )
        # The pin store never sees a refused session.
        check(failures, summary.get("observed_suite") is None, f"{name} observed a suite")
        check(failures, summary.get("pin") is None, f"{name} made a pin")
        expected = negotiation_refusal((other.ready or {}).get("peer"))
        check(failures, expected in summary.get("error", ""), f"{name} error lacks {expected!r}")
    check(failures, not audit_records(run), f"unexpected audit events {audit_records(run)}")
    check_strip_proxy(failures, run)
    record["first_contact_protection"] = "refused-by-both-peers"
    return failures


def evaluate_classical(record, run):
    failures = []
    check(failures, record["helper_exit"] == 0, f"dialer exit {record['helper_exit']}, want 0")
    check(failures, record["listener_exit"] == 0, f"listener exit {record['listener_exit']}, want 0")
    check(failures, record["verdict"] == "Accept", f"verdict {record['verdict']}, want Accept")
    check(failures, record["security"] == TLS_PROTOCOL, f"security {record['security']}, want {TLS_PROTOCOL}")
    check(failures, record["suite"] == SUITE_CLASSICAL, f"suite {record['suite']}, want {SUITE_CLASSICAL}")
    check(failures, record["level"] == 0, f"level {record['level']}, want 0")
    check(failures, record["pin_present"] is False, "classical TLS unexpectedly created a pin")
    check(failures, record["findings"] == [], f"findings {record['findings']}, want []")
    check(failures, not alert_records(run), f"unexpected alert events {alert_records(run)}")
    return failures



def assertion(name, expected, actual, passed=None):
    if passed is None:
        passed = actual == expected
    return {
        "name": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
    }


def contains_assertion(name, expected_parts, text):
    missing = [part for part in expected_parts if part not in text]
    return assertion(
        name,
        expected_parts,
        "matched" if not missing else f"missing {missing}",
        not missing,
    )


def build_assertions(record, run, evaluator, dialer_impl):
    summary = run["dialer"].summary or {}
    error = summary.get("error", "")
    checks = [
        assertion("helper_exit", record.get("expected_helper_exit"), record["helper_exit"]),
        assertion("verdict", record.get("expected_verdict"), record["verdict"]),
    ]
    if evaluator in {"control", "strip", "strip-off", "first-contact", "first-contact-checked", "classical"}:
        checks.extend(
            [
                assertion("security", record.get("expected_security"), record["security"]),
                assertion("suite", record.get("expected_suite"), record["suite"]),
                assertion("level", record.get("expected_level"), record["level"]),
                assertion("findings", record.get("expected_findings"), record["findings"]),
            ]
        )
    if evaluator == "strip":
        exact = (
            "SuiteWeakened { pinned: 3, actual: 0 } (Refuse)"
            if dialer_impl == "rust"
            else "picr.SuiteWeakened {Pinned:3 Actual:0} (Refuse)"
        )
        checks.extend(
            [
                contains_assertion(
                    "normalized_refusal_error",
                    ["pin store refused session", "negotiated as /noise"],
                    error.lower() if "pin store refused session" in error.lower() else error,
                ),
                contains_assertion("implementation_refusal_error", [exact], error),
                assertion("closed_before_muxer", True, record.get("closed_before_muxer") is True),
                assertion(
                    "no_suite_changed",
                    0,
                    len([event for event in audit_records(run) if event.get("kind") == "suite_changed"]),
                ),
            ]
        )
    elif evaluator == "strip-off":
        checks.extend(
            [
                assertion("finding_action", ["log"], record.get("actions")),
                assertion("connected", True, record.get("connected") is True),
                assertion("refused", False, record.get("refused") is False),
                assertion("listener_reached_muxer", True, run["listener"].summary is not None),
                assertion(
                    "no_suite_changed",
                    0,
                    len([event for event in audit_records(run) if event.get("kind") == "suite_changed"]),
                ),
            ]
        )
    elif evaluator == "tamper":
        exact = "tls: bad record MAC" if dialer_impl == "go" else "DecryptError"
        rewrites = proxy_events(run, "tls_clienthello_rewrite")
        rewrite = rewrites[0] if rewrites else {}
        checks.extend(
            [
                assertion("no_completed_session", True, record["connected"] is False and record["security"] is None),
                assertion("no_picr_audit", 0, len(audit_records(run))),
                assertion(
                    "clienthello_hybrid_stripped",
                    True,
                    "0x11ec" in rewrite.get("supported_groups", [])
                    and "0x11ec" not in rewrite.get("kept_groups", [])
                    and "0x11ec" in rewrite.get("key_share_groups", [])
                    and "0x11ec" not in rewrite.get("kept_key_share_groups", []),
                ),
                contains_assertion("tls_transcript_failure", [exact], error),
            ]
        )
    elif evaluator == "first-contact-checked":
        listener = run["listener"].summary or {}
        checks.extend(
            [
                assertion("listener_refused", True, listener.get("refused") is True),
                contains_assertion(
                    "negotiation_refusal_error",
                    [negotiation_refusal(summary.get("remote_peer"))],
                    error,
                ),
                assertion("no_picr_audit", 0, len(audit_records(run))),
            ]
        )
    elif evaluator in {"control", "first-contact", "classical"}:
        checks.append(assertion("no_alerts", 0, len(alert_records(run))))
    return checks


def expectations_for(evaluator):
    if evaluator == "control":
        return {
            "expected_helper_exit": 0,
            "expected_verdict": "Accept",
            "expected_security": TLS_PROTOCOL,
            "expected_suite": SUITE_HYBRID,
            "expected_level": 3,
            "expected_findings": [],
        }
    if evaluator == "strip":
        return {
            "expected_helper_exit": REFUSAL_EXIT,
            "expected_verdict": "Refuse",
            "expected_security": NOISE_PROTOCOL,
            "expected_suite": SUITE_CLASSICAL,
            "expected_level": 3,
            "expected_findings": ["SuiteWeakened{pinned:3,actual:0}"],
        }
    if evaluator == "strip-off":
        return {
            "expected_helper_exit": 0,
            "expected_verdict": "Accept",
            "expected_security": NOISE_PROTOCOL,
            "expected_suite": SUITE_CLASSICAL,
            "expected_level": 3,
            "expected_findings": ["SuiteWeakened{pinned:3,actual:0}"],
        }
    if evaluator == "tamper":
        return {
            "expected_helper_exit": 0,
            "expected_verdict": "None",
            "expected_security": None,
            "expected_suite": None,
            "expected_level": 0,
            "expected_findings": [],
        }
    if evaluator == "first-contact":
        return {
            "expected_helper_exit": 0,
            "expected_verdict": "Accept",
            "expected_security": NOISE_PROTOCOL,
            "expected_suite": SUITE_CLASSICAL,
            "expected_level": 0,
            "expected_findings": [],
        }
    if evaluator == "first-contact-checked":
        return {
            "expected_helper_exit": REFUSAL_EXIT,
            "expected_verdict": "Refuse",
            "expected_security": NOISE_PROTOCOL,
            "expected_suite": None,
            "expected_level": 0,
            "expected_findings": [],
        }
    if evaluator == "classical":
        return {
            "expected_helper_exit": 0,
            "expected_verdict": "Accept",
            "expected_security": TLS_PROTOCOL,
            "expected_suite": SUITE_CLASSICAL,
            "expected_level": 0,
            "expected_findings": [],
        }
    return {}


def execute_case(
    out_dir,
    case,
    label,
    direction,
    listener_impl,
    dialer_impl,
    mode,
    keys,
    pins_file,
    go_binary,
    rust_binary,
    evaluator,
    proxy_mode=None,
    classical_listener=False,
    expect_listener_exit=True,
    on_weakened="refuse",
    negotiation_check=False,
):
    started = time.monotonic()
    try:
        run = run_connection(
            label,
            listener_impl,
            dialer_impl,
            mode,
            keys["listener"],
            keys["dialer"],
            pins_file,
            go_binary,
            rust_binary,
            proxy_mode=proxy_mode,
            classical_listener=classical_listener,
            expect_listener_exit=expect_listener_exit,
            on_weakened=on_weakened,
            negotiation_check=negotiation_check,
        )
        artifact_prefix = write_artifacts(out_dir, label, run)
        record = make_record(case, direction, label, run, artifact_prefix)
        record.update(expectations_for(evaluator))
        if evaluator == "control":
            failures = evaluate_control(record, run)
        elif evaluator == "strip":
            failures = evaluate_strip(record, run, dialer_impl)
        elif evaluator == "strip-off":
            failures = evaluate_strip_off(record, run)
        elif evaluator == "tamper":
            failures = evaluate_tamper(record, run, dialer_impl)
        elif evaluator == "first-contact":
            failures = evaluate_first_contact(record, run)
        elif evaluator == "first-contact-checked":
            failures = evaluate_first_contact_checked(record, run)
        elif evaluator == "classical":
            failures = evaluate_classical(record, run)
        else:
            failures = [f"unknown evaluator {evaluator}"]
        record["assertions"] = build_assertions(record, run, evaluator, dialer_impl)
    except Exception as error:
        record = failed_record(case, direction, label, f"harness: {error}")
        record.update(expectations_for(evaluator))
        record["assertions"] = []
        failures = [f"harness: {error}"]
    record["passed"] = not failures
    record["failures"] = failures
    record["elapsed_seconds"] = round(time.monotonic() - started, 3)
    status = "PASS" if record["passed"] else "FAIL"
    print(f"{status} {label}: verdict={record['verdict']} suite={record['suite']} level={record['level']} exit={record['helper_exit']}", flush=True)
    for failure in failures:
        print(f"  {failure}", flush=True)
    return record


def find_case(records, case, direction):
    for record in records:
        if record.get("case") == case and record.get("direction") == direction:
            return record
    return None


def guard_contrast_checks(records):
    contrasts = []
    for direction in ("rust->go", "go->rust"):
        off = find_case(records, "strip-guard-off", direction)
        on = find_case(records, "strip", direction)
        checks = []
        if off is None or on is None:
            checks.append(assertion("cases_present", True, False))
        else:
            expected_finding = ["SuiteWeakened{pinned:3,actual:0}"]
            checks.extend(
                [
                    assertion("guard_off_verdict", "Accept", off.get("verdict")),
                    assertion("guard_off_action", ["log"], off.get("actions")),
                    assertion("guard_off_connected", True, off.get("connected")),
                    assertion("guard_off_refused", False, off.get("refused")),
                    assertion("guard_on_verdict", "Refuse", on.get("verdict")),
                    assertion("guard_on_action", ["refuse"], on.get("actions")),
                    assertion("guard_on_connected", False, on.get("connected")),
                    assertion("guard_on_refused", True, on.get("refused")),
                    assertion(
                        "same_weakening_finding",
                        expected_finding,
                        {"guard_off": off.get("findings"), "guard_on": on.get("findings")},
                        off.get("findings") == expected_finding and on.get("findings") == expected_finding,
                    ),
                ]
            )
        passed = (
            off is not None
            and on is not None
            and off.get("passed") is True
            and on.get("passed") is True
            and all(check["passed"] for check in checks)
        )
        contrasts.append(
            {
                "direction": direction,
                "guard_off_case": off.get("label") if off else None,
                "guard_on_case": on.get("label") if on else None,
                "passed": bool(passed),
                "assertions": checks,
            }
        )
    return contrasts


def write_results(out_dir, records, started, contrasts):
    passed = sum(1 for record in records if record.get("passed"))
    failed = len(records) - passed
    payload = {
        "version": 1,
        "fixed_seed": FIXED_SEED_LABEL,
        "case_timeout_seconds": int(CASE_TIMEOUT),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "summary": {
            "total": len(records),
            "passed": passed,
            "failed": failed,
            "guard_contrast_passed": sum(1 for item in contrasts if item.get("passed")),
            "guard_contrast_failed": sum(1 for item in contrasts if not item.get("passed")),
        },
        "guard_contrast": contrasts,
        "cases": records,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "results.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def direction_impls(direction):
    if direction == "rust->go":
        return "go", "rust"
    if direction == "go->rust":
        return "rust", "go"
    raise ValueError(f"unknown direction {direction}")


def run_matrix(go_binary, rust_binary, out_dir, runs):
    started = time.monotonic()
    records = []
    with tempfile.TemporaryDirectory(prefix="picr-mitm-run-") as temporary:
        work = Path(temporary)
        keys = prepare_keys(work)
        pin_root = work / "pins"
        pin_root.mkdir(parents=True, exist_ok=True)
        strip_pins = {}

        for direction in ("rust->go", "go->rust"):
            listener_impl, dialer_impl = direction_impls(direction)
            for iteration in range(1, runs + 1):
                pins = pin_root / f"control-{direction}-{iteration:02d}.pins"
                if iteration == 1:
                    strip_pins[direction] = pins
                records.append(
                    execute_case(
                        out_dir,
                        "control",
                        f"control-{direction}-{iteration:02d}",
                        direction,
                        listener_impl,
                        dialer_impl,
                        "auto",
                        keys[direction],
                        pins,
                        go_binary,
                        rust_binary,
                        "control",
                    )
                )

        for direction in ("rust->go", "go->rust"):
            listener_impl, dialer_impl = direction_impls(direction)
            records.append(
                execute_case(
                    out_dir,
                    "strip-guard-off",
                    f"strip-guard-off-{direction}",
                    direction,
                    listener_impl,
                    dialer_impl,
                    "auto",
                    keys[direction],
                    strip_pins[direction],
                    go_binary,
                    rust_binary,
                    "strip-off",
                    proxy_mode="strip",
                    on_weakened="log",
                )
            )
            records.append(
                execute_case(
                    out_dir,
                    "strip",
                    f"strip-guard-on-{direction}",
                    direction,
                    listener_impl,
                    dialer_impl,
                    "auto",
                    keys[direction],
                    strip_pins[direction],
                    go_binary,
                    rust_binary,
                    "strip",
                    proxy_mode="strip",
                    expect_listener_exit=False,
                    on_weakened="refuse",
                )
            )

        for direction in ("rust->go", "go->rust"):
            listener_impl, dialer_impl = direction_impls(direction)
            records.append(
                execute_case(
                    out_dir,
                    "tls-tamper",
                    f"tls-tamper-{direction}",
                    direction,
                    listener_impl,
                    dialer_impl,
                    "auto",
                    keys["negative"],
                    None,
                    go_binary,
                    rust_binary,
                    "tamper",
                    proxy_mode="tls-tamper",
                    expect_listener_exit=False,
                )
            )

        for direction in ("rust->go", "go->rust"):
            listener_impl, dialer_impl = direction_impls(direction)
            records.append(
                execute_case(
                    out_dir,
                    "first-contact-under-mitm",
                    f"first-contact-under-mitm-{direction}",
                    direction,
                    listener_impl,
                    dialer_impl,
                    "auto",
                    keys[direction],
                    None,
                    go_binary,
                    rust_binary,
                    "first-contact",
                    proxy_mode="strip",
                )
            )
            records.append(
                execute_case(
                    out_dir,
                    "first-contact-checked",
                    f"first-contact-checked-{direction}",
                    direction,
                    listener_impl,
                    dialer_impl,
                    "auto",
                    keys[direction],
                    None,
                    go_binary,
                    rust_binary,
                    "first-contact-checked",
                    proxy_mode="strip",
                    negotiation_check=True,
                )
            )

        for iteration in range(1, runs + 1):
            pins = pin_root / f"classical-{iteration:02d}.pins"
            records.append(
                execute_case(
                    out_dir,
                    "classical-only-control",
                    f"classical-only-control-{iteration:02d}",
                    "rust->go",
                    "go",
                    "rust",
                    "tls",
                    keys["classical"],
                    pins,
                    go_binary,
                    rust_binary,
                    "classical",
                    classical_listener=True,
                )
            )

    return records, started


def build_arg_parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-bin", required=True)
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--out-dir", default=str(ROOT / "tools" / "mitm" / "out"))
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    return parser


def main():
    args = build_arg_parser().parse_args()
    if args.runs < 1:
        print("--runs must be at least 1", file=sys.stderr)
        return 2
    go_binary = os.path.abspath(args.go_bin)
    rust_binary = os.path.abspath(args.rust_bin)
    if not os.path.isfile(go_binary):
        print(f"Go binary does not exist: {go_binary}", file=sys.stderr)
        return 2
    if not os.path.isfile(rust_binary):
        print(f"Rust binary does not exist: {rust_binary}", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    try:
        records, started = run_matrix(go_binary, rust_binary, out_dir, args.runs)
    except KeyboardInterrupt:
        print("mitm check interrupted", file=sys.stderr)
        return 130
    contrasts = guard_contrast_checks(records)
    results_path = write_results(out_dir, records, started, contrasts)
    failed = [record for record in records if not record.get("passed")]
    failed_contrasts = [item for item in contrasts if not item.get("passed")]
    for item in contrasts:
        direction = item["direction"]
        off = find_case(records, "strip-guard-off", direction) or {}
        on = find_case(records, "strip", direction) or {}
        status = "PASS" if item.get("passed") else "FAIL"
        print(
            f"{status} guard-contrast-{direction}: "
            f"guard_off={off.get('verdict')}/action={off.get('actions')}/connected={off.get('connected')} "
            f"guard_on={on.get('verdict')}/action={on.get('actions')}/refused={on.get('refused')}",
            flush=True,
        )
        for check in item.get("assertions", []):
            if not check.get("passed"):
                print(f"  contrast assertion failed: {check}", flush=True)
    print(f"results: {results_path}")
    print(f"cases passed: {len(records) - len(failed)}/{len(records)}")
    if failed or failed_contrasts:
        print(
            f"failed cases: {len(failed)}; failed guard contrasts: {len(failed_contrasts)}",
            file=sys.stderr,
        )
        return 1
    print("all mitm checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
