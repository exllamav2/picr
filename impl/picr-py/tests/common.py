"""Shared helpers for the conformance vector tests.

Loads the language neutral JSON vectors the Rust reference crate is
also checked against (tests/vectors/*.json at the repo root) and
compares errors and audit events against their recorded JSON forms.
"""

import json
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr

PY_ROOT = Path(__file__).resolve().parents[1]
VECTORS = PY_ROOT.parents[1] / "tests" / "vectors"


def load(name: str) -> Any:
    path = VECTORS / name
    return json.loads(path.read_text())


def suite_id(v: Any) -> picr.SuiteId:
    assert isinstance(v, str)
    assert v.startswith("0x") and len(v) == 6, f"bad suite id {v!r}"
    return int(v[2:], 16)


def suite_list(v: Any) -> list:
    return [suite_id(s) for s in v]


def registry_from_json(entries: Any) -> picr.SuiteRegistry:
    suites = []
    for e in entries:
        sid = suite_id(e["id"])
        if e["hybrid"]:
            info = picr.SuiteInfo.hybrid(e["pq_level"])
        else:
            info = picr.SuiteInfo.pq_only(e["pq_level"])
        suites.append((sid, info))
    return picr.SuiteRegistry(suites)


def vector_registry() -> picr.SuiteRegistry:
    return registry_from_json(load("registry.json"))


def nego_offer(v: Any) -> picr.Offer:
    return picr.Offer.new(v["min_pq_level"], suite_list(v["suites"]))


def check_offer_error(
    tc: unittest.TestCase, err_json: Dict[str, Any], exc: BaseException
) -> None:
    kind = err_json["kind"]
    tc.assertIsInstance(exc, picr.OfferError)
    tc.assertEqual(type(exc).__name__, kind)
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
    tc.assertEqual(type(exc).__name__, kind)
    if kind == "Mismatch":
        tc.assertEqual(exc.expected, suite_id(err_json["expected"]))
        tc.assertEqual(exc.actual, suite_id(err_json["actual"]))
    if kind in ("InitiatorMalformed", "ResponderMalformed"):
        check_offer_error(tc, err_json["error"], exc.error)


_EVENT_KIND_NAMES = {
    picr.FindingEvent: "Finding",
    picr.Raised: "Raised",
    picr.BindingPinned: "BindingPinned",
    picr.Expired: "Expired",
    picr.Reset: "Reset",
    picr.StoreFull: "StoreFull",
    picr.Unauthenticated: "Unauthenticated",
}


def check_event(
    tc: unittest.TestCase, spec: Dict[str, Any], ev: picr.AuditEvent
) -> None:
    """Compare one audit event against its JSON form. Only peer, kind
    and the kind's own fields are compared; the vector format ignores
    the AuditEvent time, suite and binding_verified fields."""
    tc.assertEqual(ev.peer, spec["peer"])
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
    elif kind in ("Expired", "Reset"):
        tc.assertEqual(k.level, spec["level"])
        tc.assertEqual(k.binding, spec["binding"])


def check_events(
    tc: unittest.TestCase, specs: Any, events: Any
) -> None:
    tc.assertEqual(len(events), len(specs))
    for spec, ev in zip(specs, events):
        check_event(tc, spec, ev)
