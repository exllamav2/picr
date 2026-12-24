"""Times the pin store, with the scenarios of impl/picr-core/examples/bench.rs:
python3 -m tests.bench"""

import statistics
import time

from picr import Pin, PinPolicy, PinStore, Session, SuiteRegistry, group

REPETITIONS = 9
NOW = 20_000_000
REGISTRY = SuiteRegistry.standard()
HYBRID = Session.unbound(NOW + 200, group.X25519_MLKEM768)
CLASSICAL = Session.unbound(NOW + 200, group.X25519)
PIN = Pin(level=3, binding=False, last_refreshed=NOW - 100, last_suite=group.X25519_MLKEM768)


def key(i):
    """As long as a libp2p peer ID."""
    return f"12D3KooW{i:044d}"


def measure(peers, calls, call):
    """The median time of one call, in nanoseconds, with a new store for each
    repetition."""
    samples = []
    for _ in range(REPETITIONS):
        store = PinStore(PinPolicy(capacity=1_000_000))
        for i in range(peers):
            store.restore(key(i), PIN)
        start = time.perf_counter_ns()
        for i in range(calls):
            call(store, i)
        samples.append((time.perf_counter_ns() - start) / calls)
    return statistics.median(samples)


def main():
    known = key(0)
    new = [key(1_000_000 + i) for i in range(2_000)]
    print("PinStore.observe, ns per call, with 1,000 and 100,000 peers")
    for name, calls, call in (
        ("known peer, accepted", 5_000, lambda s, i: s.observe(known, HYBRID, REGISTRY)),
        ("known peer, weaker, refused", 5_000, lambda s, i: s.observe(known, CLASSICAL, REGISTRY)),
        ("new peer", len(new), lambda s, i: s.observe(new[i], HYBRID, REGISTRY)),
    ):
        few, many = (measure(peers, calls, call) for peers in (1_000, 100_000))
        print(f"{name:30} {few:8.0f} {many:8.0f}")


if __name__ == "__main__":
    main()
