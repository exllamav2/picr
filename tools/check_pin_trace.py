"""Check a --properties trace against draft-v0.2 §7 without importing a core.

Keep all records, including stale ones, and compute decisions from the
inputs alone. The three other replayers compare the same post-step maps,
verdicts and queries, as well as the full Rust audit stream.
"""

import json
import sys


class PinModel:
    def __init__(self, case, levels):
        self.policy = case["policy"]
        self.static = case["static_pins"]
        self.levels = levels
        self.pins = {}

    def live(self, peer, now):
        pin = self.pins.get(peer)
        if pin and now - pin["last_refreshed"] < self.policy["max_age"]:
            return pin
        return None

    def restore(self, peer, pin, now):
        if (
            pin["level"] > 5
            or (not pin["level"] and not pin["binding"])
            or pin["last_refreshed"] > now
            or (peer not in self.pins and len(self.pins) >= self.policy["capacity"])
        ):
            return False
        self.pins[peer] = pin
        return True

    def observe(self, peer, session):
        p = self.policy
        now, suite = session["time"], session["suite"]
        known = suite in self.levels
        level = self.levels.get(suite, 0)
        bound = known and session["binding_verified"]
        if level < p["global_min_pq_level"] or (
            not known and p["on_unknown_suite"] == "Refuse"
        ):
            return "Refuse"
        if not session["identity_authenticated"]:
            return "Accept"
        if level < self.static.get(peer, 0):
            return "Refuse"
        if session.get("unobservable"):
            return "Accept"

        old = self.live(peer, now)
        if old and not bound:
            if level < old["level"] and p["on_weakened"] == "Refuse":
                return "Refuse"
            if old["binding"] and p["on_binding_lost"] == "Refuse":
                return "Refuse"

        # Only an accepted, authenticated, observable session consumes expiry.
        if not old:
            self.pins.pop(peer, None)
        if not (level or bound):
            return "Accept"
        if not old and len(self.pins) == p["capacity"]:
            self.pins = {k: v for k, v in self.pins.items() if self.live(k, now)}
            if len(self.pins) == p["capacity"]:
                return "Accept"

        # A verified session below the floor can set the latch without refresh.
        refresh = not old or level >= old["level"]
        timestamp = old["last_refreshed"] if old else now
        self.pins[peer] = {
            "level": max(level, old["level"]) if old else level,
            "binding": bound or bool(old and old["binding"]),
            "last_refreshed": max(now, timestamp) if refresh else timestamp,
            "last_suite": suite if refresh else old["last_suite"],
        }
        return "Accept"

    def apply(self, step):
        op = step["op"]
        if op == "observe":
            return {"verdict": self.observe(step["peer"], step["session"])}
        now = step["time"]
        if op == "reset":
            self.pins.pop(step["peer"], None)
            return {}
        if op == "restore":
            return {"ok": self.restore(step["peer"], step["pin"], now)}
        if op == "query":
            peer = step["peer"]
            live = self.live(peer, now)
            return {
                "binding_expected": bool(live and live["binding"]),
                "required_pq_level": max(
                    self.policy["global_min_pq_level"], self.static.get(peer, 0),
                    live["level"] if live else 0,
                ),
            }
        if op == "export_restore":
            exported, self.pins = self.pins, {}
            entries = sorted(exported.items())
            entries.extend((item["peer"], item["pin"]) for item in step["extra_pins"])
            restored = [
                {"peer": peer, "ok": self.restore(peer, pin, now)}
                for peer, pin in entries
            ]
            verdict = self.observe(step["probe_peer"], step["probe"])
            return {"exported": exported, "restore": restored,
                    "verdict": verdict, "pins": self.pins}
        if op == "check_pins":
            return {"pins": self.pins}
        raise ValueError(f"unknown operation {op!r}")


def check_case(case, levels):
    model = PinModel(case, levels)
    steps = case["steps"]
    policy = case["policy"]
    if not steps:
        if not (policy["capacity"] == 0 or policy["max_age"] == 0
                or policy["global_min_pq_level"] > 5):
            raise ValueError(f'{case["name"]} has no operations with a valid policy')
        return
    for index, step in enumerate(steps):
        context = f'{case["name"]} step {index} ({step["op"]})'
        expected = model.apply(step)
        if "pins" not in expected and (
            index + 1 == len(steps) or steps[index + 1]["op"] != "check_pins"
        ):
            raise ValueError(f"{context} missing post-operation check")
        for key, want in expected.items():
            got = step["expect"][key]
            if got != want:
                raise AssertionError(f"{context} {key} expected {want!r}, got {got!r}")


def main(path):
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    levels = {row["id"]: row["pq_level"] for row in data["registry"]}
    for case in data["cases"]:
        check_case(case, levels)
    steps = sum(len(case["steps"]) for case in data["cases"])
    checks = sum(
        step["op"] == "check_pins" for case in data["cases"] for step in case["steps"]
    )
    print(len(data["cases"]), steps, steps - checks, len(data["nego"]["expected"]),
          len(data["nego"]["verify"]), len(data["decode"]))


if __name__ == "__main__":
    main(sys.argv[1])
