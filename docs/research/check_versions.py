"""Finite model of version continuity. No v3 encoder or cryptography."""

import sys
from collections import deque
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "impl/picr-py"))
from picr import (
    Offer, OfferUnsupportedVersionError, PinPolicy, PinStore, Session, Verdict,
    verify_binding,
)
from picr.suite import SuiteRegistry, group


class Mode(NamedTuple):
    family: str
    wire: int
    profile: int


MODES = tuple(Mode("A", w, p) for w, p in product((2, 3), (1, 2))) + (Mode("B", 3, 2),)
AGE = 2


def extends(new, old):
    # Hypothetical compatibility table. Real releases require explicit review.
    return (new.family == old.family and new.wire >= old.wire
            and new.profile >= old.profile)


# Explicit independent successor oracle in MODES order A21,A22,A31,A32,B32.
SUCCESSORS = dict(zip(MODES, (
    set(MODES[:4]), {MODES[1], MODES[3]}, {MODES[2], MODES[3]},
    {MODES[3]}, {MODES[4]},
), strict=True))


def projection():
    reg = SuiteRegistry.standard()
    try:
        Offer.decode(bytes.fromhex("00030001001d"))
    except OfferUnsupportedVersionError:
        pass
    else:
        raise AssertionError("the baseline expects a v2-only decoder")

    offer = Offer.new(0, [group.X25519])
    proof = verify_binding(offer, offer, group.X25519, reg)

    # Only the projection into v2 is real. The labels are hypothetical.
    def observe(labels):
        store = PinStore(PinPolicy())
        for t, _label in enumerate(labels):
            out = store.observe("p", Session.bound(t, proof), reg)
            assert out.verdict == Verdict.Accept
        return store.pin("p", 1), out.events

    for first, second in product(MODES, repeat=2):
        if first.family == second.family and first.wire > second.wire:
            baseline = observe([second, second])
            assert observe([first, second]) == baseline and not baseline[1]
            print("v2 projection collision:", first, "then", second, "vs repeat", baseline)
            break
    else:
        raise AssertionError("no rollback witness")


def shortcuts():
    pairs = list(product(MODES, repeat=2))
    for title, passes in [
        ("wire only", lambda a, b: b.wire >= a.wire),
        ("lexicographic", lambda a, b: b[1:] >= a[1:]),
        ("ignore family", lambda a, b: b.wire >= a.wire and b.profile >= a.profile),
    ]:
        a, b = next((a, b) for a, b in pairs if passes(a, b)
                    and not extends(b, a) and (a.family == b.family or title == "ignore family"))
        print(title, "misses", a, "->", b)
    a, b = next((a, b) for a, b in pairs if a.family == b.family
                and a.wire > b.wire and a.profile < b.profile)
    combined = Mode(a.family, max(a.wire, b.wire), max(a.profile, b.profile))
    assert combined not in (a, b)
    print("Independent maxima after logging", a, b, "reject both:", combined)


@dataclass(frozen=True)
class State:
    # Only equal-level observable sessions, all sufficient for refresh on
    # acceptance. Time advances solely by tick. None means no stored pin.
    mark: Mode | None = None
    age: int = 0


EMPTY = State()
ACTIONS = MODES + ("unbound", "blind", "bad", "unauth", "floor-fail",
                   "full-new", "tick", "reset")


def step(s, action, strict):
    if action == "tick":
        return (State(s.mark, min(AGE, s.age + 1)) if s.mark else s), "time"
    if action == "reset":
        return EMPTY, "reset"
    if action in ("bad", "unauth", "floor-fail"):
        return s, "abort"
    if action == "full-new":
        assert s == EMPTY
        return s, "refuse-full" if strict else "log-full"
    if action == "blind":
        return s, "refuse-path" if strict else "unobserved"
    stale = s.age == AGE
    live = None if stale else s.mark
    if action == "unbound":
        if strict:
            return s, "refuse-absent"
        return State(live), "lost" if live else "absent"
    if live and not extends(action, live):
        return (s, "refuse-version") if strict else (State(live), "log-version")
    warning = stale and not extends(action, s.mark)
    return State(action), "post-expiry" if warning else "bind"


def search(strict):
    # Reference history consists of the distinct accepted bindings in a
    # record lifetime. Strict admission must dominate EVERY one of them.
    # In monitor mode the mark must at least have been observed.
    start = (EMPTY, frozenset())
    paths = {start: ()}
    queue = deque([start])
    counts = {}
    witness = {}
    while queue:
        s, history = key = queue.popleft()
        path = paths[key]
        for a in ACTIONS:
            if a == "full-new" and s != EMPTY:
                continue
            after, result = step(s, a, strict)
            counts[result] = counts.get(result, 0) + 1
            trace = path + (a,)
            active = history if s.age < AGE else frozenset()
            if isinstance(a, Mode):
                # Independent relation as the set of permitted successors.
                allowed = set(MODES).intersection(*(SUCCESSORS[h] for h in active))
                if strict:
                    if a in allowed:
                        assert result in ("bind", "post-expiry"), trace
                    else:
                        assert result == "refuse-version", trace
                if active and a not in SUCCESSORS[s.mark]:
                    assert result == ("refuse-version" if strict else "log-version"), trace
                else:
                    historical = s.mark is not None and not active and a not in SUCCESSORS[s.mark]
                    assert result == ("post-expiry" if historical else "bind"), trace
                    assert after.mark == a, trace
                if result == "post-expiry" and a.family == s.mark.family and a.wire < s.mark.wire:
                    witness.setdefault("expiry", trace)
                if (not strict and result == "bind" and a not in allowed
                        and all(h.family == a.family for h in active)):
                    witness.setdefault("monitor limit", trace)
            if a == "tick":
                assert result == "time" and after.mark == s.mark, trace
                assert after.age == ((1, 2, 2)[s.age] if history else 0), trace
            if a == "reset":
                assert result == "reset" and after == EMPTY, trace
            if a == "blind":
                assert result == ("refuse-path" if strict else "unobserved"), trace
                assert after == s, trace
            if a == "full-new":
                assert result == ("refuse-full" if strict else "log-full") and after == s, trace
            if a == "unbound":
                assert result == ("refuse-absent" if strict else "lost" if active else "absent"), trace
                if not strict:
                    assert after.age == 0, trace
            if a in ("bad", "unauth", "floor-fail"):
                assert result == "abort", trace
            if result.startswith("refuse") or result == "abort":
                assert after == s, trace
                updated = history
            elif a == "reset":
                updated = frozenset()
            elif isinstance(a, Mode):
                updated = active | {a}
                assert after.mark in updated and after.age == 0, trace
                if active:
                    assert after.mark in SUCCESSORS[s.mark], trace
                if result == "log-version":
                    assert after.mark == s.mark, trace
            elif a == "unbound":
                assert not strict and after.mark == (s.mark if active else None), trace
                updated = active
            else:
                updated = history
            assert (after.mark in updated if updated else after.mark is None), trace
            node = after, updated
            if node not in paths:
                paths[node] = trace
                queue.append(node)
    print("Strict" if strict else "Monitor", "states incl. history:", len(paths),
          "edges:", sum(counts.values()))
    assert "expiry" in witness and ("monitor limit" in witness) == (not strict)
    for label, trace in witness.items():
        print(label, trace)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    projection()
    shortcuts()
    search(True)
    search(False)
