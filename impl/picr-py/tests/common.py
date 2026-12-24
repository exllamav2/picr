"""Shared helpers of the tests.

Loads the language neutral JSON vectors the Rust reference crate is
also checked against (tests/vectors/*.json at the repo root) and
compares errors and audit events against their recorded JSON forms.
"""

import json
import os
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr

PY_ROOT = Path(__file__).resolve().parents[1]
VECTORS = PY_ROOT.parents[1] / "tests" / "vectors"


# Windows has no such modes, and root may do everything.
HAS_FILE_MODES = os.name == "posix" and os.geteuid() != 0


@contextmanager
def saves_fail(path: Any) -> Iterator[None]:
    """Every save to path fails: on Unix its directory is read-only, and on
    Windows another program has the file open."""
    if os.name == "nt":
        with open(path, "rb"):
            yield
        return
    directory = os.path.dirname(path)
    os.chmod(directory, 0o500)
    try:
        yield
    finally:
        os.chmod(directory, 0o700)


def load(name: str) -> Any:
    path = VECTORS / name
    return json.loads(path.read_text(encoding="utf-8"))


_LOWER_HEX = frozenset("0123456789abcdef")


def suite_id(v: Any) -> picr.SuiteId:
    """A suite id as the vectors write it: "0x" and 4 lowercase hex
    digits. Stricter than int(v, 16) so all three replays agree."""
    if not isinstance(v, str) or not v.startswith("0x") or len(v) != 6:
        raise AssertionError(f"bad suite id {v!r}")
    if not set(v[2:]) <= _LOWER_HEX:
        raise AssertionError(f"suite id must be lowercase hex: {v!r}")
    return int(v[2:], 16)


def hex_bytes(v: Any) -> bytes:
    """Bytes written as even length lowercase hex, as in the vectors."""
    if not isinstance(v, str) or len(v) % 2 != 0:
        raise AssertionError(f"bad hex {v!r}")
    if not set(v) <= _LOWER_HEX:
        raise AssertionError(f"hex must be lowercase: {v!r}")
    return bytes.fromhex(v)


def suite_list(v: Any) -> list:
    return [suite_id(s) for s in v]


def registry_from_json(entries: Any) -> picr.SuiteRegistry:
    suites = []
    for e in entries:
        sid = suite_id(e["id"])
        # Not with the functions that the standard registry uses, or a fault
        # in one of them would be on both sides.
        info = picr.SuiteInfo(pq_level=e["pq_level"], is_hybrid=e["hybrid"])
        suites.append((sid, info))
    return picr.SuiteRegistry(suites)


def vector_registry() -> picr.SuiteRegistry:
    return registry_from_json(load("registry.json"))


def nego_offer(v: Any) -> picr.Offer:
    return picr.Offer.new(v["min_pq_level"], suite_list(v["suites"]))


# The error kinds of the vectors and the exceptions of this package.
_ERROR_KINDS = {
    "Truncated": picr.OfferTruncatedError,
    "TrailingBytes": picr.OfferTrailingBytesError,
    "UnsupportedVersion": picr.OfferUnsupportedVersionError,
    "NoSuites": picr.OfferNoSuitesError,
    "TooManySuites": picr.OfferTooManySuitesError,
    "DuplicateSuite": picr.OfferDuplicateSuiteError,
    "MinPqLevelOutOfRange": picr.OfferMinPqLevelOutOfRangeError,
    "InitiatorMalformed": picr.InitiatorMalformedError,
    "ResponderMalformed": picr.ResponderMalformedError,
    "NoMutualSuite": picr.NoMutualSuiteError,
    "Mismatch": picr.MismatchError,
}


def check_offer_error(
    tc: unittest.TestCase, err_json: Dict[str, Any], exc: BaseException
) -> None:
    kind = err_json["kind"]
    tc.assertIsInstance(exc, picr.OfferError)
    tc.assertIs(type(exc), _ERROR_KINDS[kind])
    if "version" in err_json:
        tc.assertEqual(exc.version, err_json["version"])
    if "level" in err_json:
        tc.assertEqual(exc.level, err_json["level"])
    if "count" in err_json:
        tc.assertEqual(exc.count, err_json["count"])
    if "suite" in err_json:
        tc.assertEqual(exc.suite, suite_id(err_json["suite"]))


def check_nego_error(
    tc: unittest.TestCase, err_json: Dict[str, Any], exc: BaseException
) -> None:
    kind = err_json["kind"]
    tc.assertIsInstance(exc, picr.NegoError)
    tc.assertIs(type(exc), _ERROR_KINDS[kind])
    if kind == "Mismatch":
        tc.assertEqual(exc.expected, suite_id(err_json["expected"]))
        tc.assertEqual(exc.actual, suite_id(err_json["actual"]))
    if kind in ("InitiatorMalformed", "ResponderMalformed"):
        check_offer_error(tc, err_json["error"], exc.error)


_EVENT_KIND_NAMES = {
    picr.FindingEvent: "Finding",
    picr.Raised: "Raised",
    picr.BindingPinned: "BindingPinned",
    picr.SuiteChanged: "SuiteChanged",
    picr.Expired: "Expired",
    picr.Reset: "Reset",
    picr.StoreFull: "StoreFull",
    picr.Unauthenticated: "Unauthenticated",
    picr.TransportUnobserved: "TransportUnobserved",
}


def check_event(
    tc: unittest.TestCase, spec: Dict[str, Any], ev: picr.AuditEvent
) -> None:
    """Compare one audit event against its JSON form. Every field is
    compared: peer, time, suite and binding_verified are required keys
    on every event spec. pin.json and the generated differential
    traces record them on every event."""
    tc.assertEqual(ev.peer, spec["peer"])
    tc.assertEqual(ev.time, spec["time"])
    want_suite = spec["suite"]
    tc.assertEqual(
        ev.suite, None if want_suite is None else suite_id(want_suite)
    )
    tc.assertEqual(ev.binding_verified, spec["binding_verified"])
    kind = spec["kind"]
    tc.assertEqual(_EVENT_KIND_NAMES[type(ev.kind)], kind)
    k = ev.kind
    if kind == "Finding":
        tc.assertEqual(type(k.finding).__name__, spec["finding"])
        tc.assertEqual(k.action.name, spec["action"])
        for field in ("floor", "actual", "pinned", "prior"):
            if field in spec:
                tc.assertEqual(getattr(k.finding, field), spec[field])
    elif kind == "Raised":
        tc.assertEqual(k.from_, spec["from"])
        tc.assertEqual(k.to, spec["to"])
    elif kind == "SuiteChanged":
        tc.assertEqual(k.from_, suite_id(spec["from"]))
    elif kind in ("Expired", "Reset"):
        tc.assertEqual(k.level, spec["level"])
        tc.assertEqual(k.binding, spec["binding"])


def _expired_spec_key(spec: Dict[str, Any]) -> tuple:
    suite = spec["suite"]
    return (
        spec["peer"],
        spec["time"],
        suite is not None,
        0 if suite is None else suite_id(suite),
        spec["binding_verified"],
        spec["level"],
        spec["binding"],
    )


def _expired_event_key(ev: picr.AuditEvent) -> tuple:
    return (
        ev.peer,
        ev.time,
        ev.suite is not None,
        0 if ev.suite is None else ev.suite,
        ev.binding_verified,
        ev.kind.level,
        ev.kind.binding,
    )


def _canonical_expired_runs(items: list, is_expired, key) -> list:
    """Sort each consecutive run of Expired entries by a stable key.

    One capacity purge can expire several records in a single scan;
    those events are simultaneous and their relative order is
    unspecified, so both sides are canonicalized before comparing."""
    out = []
    index = 0
    while index < len(items):
        if not is_expired(items[index]):
            out.append(items[index])
            index += 1
            continue
        end = index
        while end < len(items) and is_expired(items[end]):
            end += 1
        out.extend(sorted(items[index:end], key=key))
        index = end
    return out


def check_events(
    tc: unittest.TestCase, specs: Any, events: Any
) -> None:
    specs = _canonical_expired_runs(
        list(specs),
        lambda spec: spec["kind"] == "Expired",
        _expired_spec_key,
    )
    events = _canonical_expired_runs(
        list(events),
        lambda ev: isinstance(ev.kind, picr.Expired),
        _expired_event_key,
    )
    tc.assertEqual(len(events), len(specs))
    for spec, ev in zip(specs, events):
        check_event(tc, spec, ev)
