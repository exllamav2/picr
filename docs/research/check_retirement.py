"""Bounded suite-retirement policy experiment. Run with Python 3.11+."""

import sys
from itertools import permutations, product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "impl/picr-py"))
from picr import (
    NoMutualSuiteError, Offer, Pin, PinPolicy, PinStore, Session, Verdict,
    expected, verify_binding,
)
from picr.suite import SuiteInfo, SuiteRegistry, group

# Two synthetic uses of a withdrawn component. No claim about real groups.
OLD, OTHER, NEW, TOP, LOWER = range(0xFE00, 0xFE05)
CLASSICAL = group.X25519
UNREVIEWED = group.MLKEM768  # registry support alone cannot authorize use
REVIEWED = {OLD, OTHER, NEW, TOP, LOWER, CLASSICAL}
DENIED = {OLD, OTHER}
REG = SuiteRegistry.standard_with([
    (OLD, SuiteInfo.hybrid(3)), (OTHER, SuiteInfo.pq_only(5)),
    (NEW, SuiteInfo.hybrid(3)), (TOP, SuiteInfo.hybrid(5)),
    (LOWER, SuiteInfo.hybrid(1)),
])
AGE = 3
PEER = "peer"


def bound_session(time, suite):
    """A session with a real proof: both peers offer only this suite."""
    offer = Offer.new(0, [suite])
    return Session.bound(time, verify_binding(offer, offer, suite, REG))


def store_with(pin=None, static=0):
    store = PinStore(PinPolicy(max_age=AGE))
    store.set_static_pin(PEER, static)
    if pin is not None:
        assert store.restore(PEER, pin)
    return store


def enabled(suite):
    # Freeze the reviewed set during the incident even if the registry grows.
    return suite in REVIEWED and suite not in DENIED and REG.pq_level(suite) is not None


def admit(store, s):
    """Proposed hard gate for an affected path. All sessions here authenticated."""
    if not enabled(s.suite):
        return False
    if REG.pq_level(s.suite) < store.required_pq_level(PEER, s.time):
        return False
    return store.observe(PEER, s, REG).verdict == Verdict.Accept


def history(ids):
    store = store_with()
    for time, suite in enumerate(ids):
        out = store.observe(PEER, Session.unbound(time, suite), REG)
        assert out.verdict == Verdict.Accept
    return store.pin(PEER, len(ids) - 1)


def witnesses():
    # Same persisted fields, different dependency on a now withdrawn suite.
    seen = {}
    for ids in product((OLD, NEW), repeat=2):
        pin = history(ids)
        if pin in seen and (OLD in ids) != (OLD in seen[pin]):
            print("Same record:", seen[pin], ids, pin)
            break
        seen[pin] = ids
    else:
        raise AssertionError("expected ambiguous provenance")

    store = store_with()
    store.observe(PEER, Session.unbound(0, OLD), REG)
    out = store.observe(PEER, Session.unbound(1, OLD), REG)
    assert out.verdict == Verdict.Accept and not out.events
    assert store.pin(PEER, 1) == Pin(3, False, 1, OLD)
    print("v2 after local withdrawal with no gate:", out, store.pin(PEER, 1))
    store.reset(PEER, 1)
    assert store.observe(PEER, Session.unbound(2, CLASSICAL), REG).verdict == Verdict.Accept

    # No numerical floor can separate OLD and NEW, nor exclude OTHER at 5.
    for floor in range(6):
        assert (REG.pq_level(OLD) >= floor) == (REG.pq_level(NEW) >= floor)
        assert REG.pq_level(OTHER) >= floor

    # A binding does not help below a live pin, with the gate or without it.
    pin = history([OLD])
    weak = bound_session(1, CLASSICAL)
    assert store_with(pin).observe(PEER, weak, REG).verdict == Verdict.Refuse
    assert not admit(store_with(pin), weak)
    print("Reset permits classical. Bound classical below a live pin is refused.")


def offer_matrix():
    # One updated endpoint filters its own offer. Both roles, all nonempty
    # ordered subsets and independently chosen floors, including no overlap.
    ids = (OLD, NEW, CLASSICAL, UNREVIEWED)
    lists = [p for size in range(1, len(ids) + 1) for p in permutations(ids, size)]
    count = 0
    for a, b, fa, fb, local_first in product(lists, lists, (0, 3, 5), (0, 3, 5), (False, True)):
        filtered = [x for x in a if enabled(x)]
        if not filtered:
            continue  # local configuration blocks the path before encoding
        local, remote = Offer.new(fa, filtered), Offer.new(fb, list(b))
        i, r = (local, remote) if local_first else (remote, local)
        answer = next((x for x in i.suites if x in r.suites
                       and REG.pq_level(x) >= max(fa, fb)), None)
        try:
            chosen = expected(i, r, REG)
        except NoMutualSuiteError:
            chosen = None
        assert chosen == answer and chosen not in DENIED and chosen != UNREVIEWED
        count += 1
    print("Filtered offer pairs including role and floor choices:", count)


def admission_matrix():
    # Enumerate representative stored states directly, including missing or
    # inconsistent last_suite values (restore does not authenticate them).
    pins = [None] + [
        Pin(level, binding, 0, trail)
        for level, binding, trail in product((0, 3, 5), (False, True), (None, OLD, NEW, 0xFFFF))
        if level or binding
    ]
    inputs = [(x, b, False) for x, b in product(
        (OLD, OTHER, NEW, TOP, LOWER, CLASSICAL, UNREVIEWED), (False, True)
    )] + [(0xFFFF, False, False), (None, False, False), (None, False, True)]
    count = accepted = 0
    for pin, static, t, (x, bound, blind) in product(pins, (0, 3, 5), (1, AGE), inputs):
        store = store_with(pin, static)
        if blind:
            session = Session.unobservable(t)
        else:
            session = bound_session(t, x) if bound else Session.unbound(t, x)
        ok = admit(store, session)
        floor = max(static, pin.level if pin and t < AGE else 0)
        # Independent positive allow table for this reduced universe.
        allowed = {NEW: 3, TOP: 5, LOWER: 1, CLASSICAL: 0}
        assert ok == (x in allowed and allowed[x] >= floor), (pin, static, t, x, bound)
        if not ok:
            assert dict(store.iter()).get(PEER) == pin
        elif x != CLASSICAL or bound:
            result = store.pin(PEER, t)
            assert (result.level, result.last_suite, result.last_refreshed) == (allowed[x], x, t)
            assert result.binding == (bound or bool(pin and t < AGE and pin.binding))
        accepted += ok
        count += 1
    print("Gated transitions:", count, "accepted:", accepted)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    witnesses()
    offer_matrix()
    admission_matrix()
