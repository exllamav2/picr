"""Times a guard with a pin file, and measures the memory of its pins:
python3 tests/bench.py

The folder is in TMPDIR. A save waits for that disk."""

import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "picr-py"))
sys.path.insert(0, str(ROOT))

from peer_ids import pid
from picr import Pin
from picr_libp2p import Guard, create_pin_file

REPETITIONS = 5
PIN = Pin(level=3, binding=False, last_refreshed=int(time.time()), last_suite=0x11EC)


def measure(call):
    """The median time of a call, in milliseconds."""
    samples = []
    for _ in range(REPETITIONS):
        start = time.perf_counter()
        call()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def main():
    with tempfile.TemporaryDirectory(prefix="picr-bench-") as folder:
        for pins in (1_000, 100_000):
            path = Path(folder, f"{pins}.pins")
            create_pin_file(path)
            guard = Guard.open(path)
            for i in range(pins):
                guard.restore_pin(pid(f"peer {i}"), PIN)

            def save():
                guard.restore_pin(pid("peer 0"), PIN)  # Something to save.
                guard.flush()

            saved = measure(save)
            opened = measure(lambda: Guard.open(path))
            tracemalloc.start()
            again = Guard.open(path)
            size = tracemalloc.get_traced_memory()[0] / again.pin_file_status().pins
            tracemalloc.stop()
            print(
                f"{pins} pins: save {saved:.1f} ms, open {opened:.1f} ms, "
                f"{size:.0f} bytes per pin in memory"
            )


if __name__ == "__main__":
    main()
