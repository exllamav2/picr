"""Draft Q1-Q3. Bounded policy checks against the unmodified Python store."""

import sys
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "impl/picr-py"))
from picr import Action, Offer, Pin, PinPolicy, PinStore, Session, Verdict, verify_binding
from picr.pin import (
    BindingLost, BindingPinned, Expired, FindingEvent, PostExpiryBelowPrior,
    StoreFull, SuiteChanged, SuiteWeakened,
)
from picr.suite import SuiteRegistry, group

REG = SuiteRegistry.standard()
H, PQ, TOP, C = group.X25519_MLKEM768, group.MLKEM768, group.MLKEM1024, group.X25519
AGE = 3


def bound_session(time, suite):
    """A session with a real proof: both peers offer only this suite."""
    offer = Offer.new(0, [suite])
    return Session.bound(time, verify_binding(offer, offer, suite, REG))


def observe(store, time, suite, bound=False, peer="p", blind=False):
    if blind:
        session = Session.unobservable(time)
    else:
        session = bound_session(time, suite) if bound else Session.unbound(time, suite)
    out = store.observe(peer, session, REG)
    kinds = [e.kind.finding if isinstance(e.kind, FindingEvent) else e.kind
             for e in out.events]
    return out.verdict, tuple(type(x) for x in kinds)


def suite_changes():
    # Compare refreshing suite transitions to actual consecutive sessions.
    count = drops = visible = 0
    for initial, t, b1, b2 in product((None, Pin(5, True, 0, TOP)), (1, AGE),
                                      (False, True), (False, True)):
        store = PinStore(PinPolicy(max_age=AGE))
        if initial:
            assert store.restore("p", initial)
        first, _ = observe(store, 0, H, b1)
        second, events = observe(store, t, PQ, b2)
        count += 1
        if first == second == Verdict.Accept:
            drops += 1
            assert SuiteWeakened not in events
            assert (SuiteChanged in events) == (initial is None and t < AGE)
            visible += SuiteChanged in events
    print("Q1 cases:", count, "accepted H->PQ:", drops, "with SuiteChanged:", visible)
    store = PinStore(PinPolicy())
    assert store.restore("p", Pin(3, False, 0))
    assert observe(store, 1, PQ) == (Verdict.Accept, ())
    assert observe(store, 2, PQ) == (Verdict.Accept, ())


def binding():
    count = 0
    for strict, prior, x, bound, blind in product(
        (False, True), (C, H), (C, H, None), (False, True), (False, True)
    ):
        if (blind and x is not None) or (bound and x is None):
            continue
        policy = PinPolicy(on_binding_lost=Action.Refuse if strict else Action.Log)
        store = PinStore(policy)
        assert BindingPinned in observe(store, 0, prior, True)[1]
        before = store.pin("p", 0)
        verdict, events = observe(store, 1, x, bound, blind=blind)
        assert (BindingLost in events) == (not bound and not blind)
        weak = prior == H and x != H and not blind
        assert (verdict == Verdict.Refuse) == (weak or (strict and not bound and not blind))
        if verdict == Verdict.Refuse or blind:
            assert store.pin("p", 1) == before
        assert store.binding_expected("p", 1)
        count += 1
    print("Q2 binding transitions:", count)

    # PQ-only learning would leave no latch on this first session.
    store = PinStore(PinPolicy(capacity=1))
    assert observe(store, 0, C, True) == (Verdict.Accept, (BindingPinned,))
    assert observe(store, 1, C) == (Verdict.Accept, (BindingLost,))
    assert observe(store, 2, H, peer="q") == (Verdict.Accept, (StoreFull,))
    assert store.pin("q", 2) is None
    print("Classical binding detects loss but can fill the last slot.")

    # A narrow binding (Noise only) cannot attest to the earlier choice
    # between TLS and Noise, so it is compared against the level too.
    store = PinStore(PinPolicy())
    observe(store, 0, H)
    assert observe(store, 1, C, True) == (Verdict.Refuse, (SuiteWeakened,))
    assert store.pin("p", 1) == Pin(3, False, 0, H)
    store = PinStore(PinPolicy(on_weakened=Action.Log))
    observe(store, 0, H)
    assert observe(store, 1, C, True) == (Verdict.Accept, (SuiteWeakened, BindingPinned))
    assert store.pin("p", 1) == Pin(3, True, 0, H)
    store.set_static_pin("p", 3)
    assert observe(store, 2, C, True)[0] == Verdict.Refuse
    print("Bound classical below live 3 is SuiteWeakened: refused by default, "
          "logged with a latch and no refresh under a log policy. Static 3 refuses.")


def expiry():
    # From H at 0, one opportunity per tick: refresh, unbound weak,
    # bound below pin, unobservable, or no session. Compare against an
    # independent deadline up to and including the first expiry.
    count = 0
    for schedule in product("hrbus", repeat=4):
        store = PinStore(PinPolicy(max_age=AGE))
        observe(store, 0, H)
        deadline = AGE
        for t, action in enumerate(schedule, 1):
            assert (store.pin("p", t) is None) == (t >= deadline)
            if t >= deadline:
                verdict, events = observe(store, t, C)
                assert verdict == Verdict.Accept and events[:2] == (Expired, PostExpiryBelowPrior)
                break
            if action == "h":
                observe(store, t, H)
                deadline = t + AGE
            elif action == "r":
                assert observe(store, t, C)[0] == Verdict.Refuse
            elif action == "b":
                assert observe(store, t, C, True)[0] == Verdict.Refuse
            elif action == "u":
                observe(store, t, None, blind=True)
        count += 1
    print("Q3 schedules (stop at first expiry):", count)

    # A count-grown TTL starts short and reaches AGE in three observations.
    # Find an earlier exposure and a burst that buys the whole interval.
    for times in ((0,), (0, 0), (0, 0, 0)):
        adaptive = times[-1] + min(AGE, len(times))
        store = PinStore(PinPolicy(max_age=AGE))
        for t in times:
            observe(store, t, H)
        blocked = observe(store, adaptive, C)[0] == Verdict.Refuse
        assert blocked == (len(times) < AGE)
        print("Observations", times, "adaptive deadline", adaptive, "fixed still blocks:", blocked)

    store = PinStore(PinPolicy(max_age=AGE, capacity=1))
    observe(store, 0, H)
    assert Expired in observe(store, AGE, H, peer="q")[1]
    assert observe(store, AGE, C) == (Verdict.Accept, ())
    print("Stale purge before reconnect removes even the historical warning.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    suite_changes()
    binding()
    expiry()
