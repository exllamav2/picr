"""Noise research controls. No handshake, keys, or general protobuf parser."""

import json
import sys
from itertools import permutations, product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl/picr-py"))
from picr import (
    Action, NoMutualSuiteError, Offer, Pin, PinPolicy, PinStore, Role, Session,
    SuiteRegistry, Verdict, verify_as,
)
from picr.pin import BindingLost, FindingEvent, SuiteWeakened
from picr.suite import group

REG = SuiteRegistry.standard()
C = group.X25519
H = group.X25519_MLKEM768
AGE = 3
OLD = 100
EXAMPLE = 1561  # allocated: 1025 + SHA-256("picr_offer")[:8] BE mod 1023


def tag(number):
    key = (number << 3) | 2
    assert 128 <= key < 16384
    return bytes([128 | (key & 127), key >> 7])


def transcript():
    data = json.loads((ROOT / "tests/vectors/bp_t_noise.json").read_text())
    vectors = {row["name"]: row for row in data["decode"]}

    def offer(name):
        # Just the published T1 shape with one-byte lengths and no siblings.
        row = vectors[name]
        raw = bytes.fromhex(row["payload_hex"])
        assert raw[:5] == bytes([0x22, len(raw) - 2]) + tag(EXAMPLE) + bytes([len(raw) - 5])
        decoded = Offer.decode(raw[5:])
        assert decoded.encode() == raw[5:]
        return decoded

    i = offer("t1_message3_initiator")
    r = offer("t1_message2_responder")
    for role, local, remote in [(Role.Initiator, i, r), (Role.Responder, r, i)]:
        try:
            verify_as(role, local, remote, C, REG)
        except NoMutualSuiteError:
            pass
        else:
            raise AssertionError("T1 is only a decode success")
        assert verify_as(role, i, i, C, REG) == C
    print("T1: two valid encodings, NoMutualSuite in both roles. Two floor-zero offers pass.")


def fields():
    # Each item represents one occurrence, even across outer wrappers.
    # Length/framing validation is a prerequisite, model only multiplicity.
    assert 1024 < EXAMPLE <= 2047
    assert tag(OLD).hex() == "a206" and tag(EXAMPLE).hex() == "ca61"
    alphabet = tuple(product((OLD, EXAMPLE), ("valid", "invalid")))

    def classify(items, recognized):
        seen = [status for number, status in items if number in recognized]
        if not seen:
            return "absent"
        return "present" if seen == ["valid"] else "abort"

    count = 0
    for length in range(4):
        for items in product(alphabet, repeat=length):
            combined = classify(items, {OLD, EXAMPLE})
            assert (combined == "absent") == (length == 0)
            assert (combined == "present") == (length == 1 and items[0][1] == "valid")
            count += 1
    assert classify([(EXAMPLE, "valid")], {OLD}) == "absent"
    both = [(OLD, "valid"), (EXAMPLE, "valid")]
    assert classify(both, {OLD}) == classify(both, {EXAMPLE}) == "present"
    assert classify(both, {OLD, EXAMPLE}) == "abort"
    print("Tag migration:", count, "occurrence lists. Single readers disagree with dual validation.")


def hook_order():
    # Enumerate initiator-side local event orders after receiving XX message 2.
    # Check = pure validation, finish = completed Noise + all identity checks,
    # commit = publish evidence. No packet manipulation is modeled.
    valid = []
    for order in permutations(("identity", "check", "send3", "finish", "commit")):
        def before(a, b):
            return order.index(a) < order.index(b)

        if not (before("send3", "finish") and before("identity", "finish")):
            continue
        if before("check", "send3") and before("finish", "commit"):
            valid.append(order)
    assert valid and all(o.index("check") < o.index("finish") for o in valid)
    assert not any(o.index("finish") < o.index("check") for o in valid)
    early_authenticated = [o for o in valid if o.index("identity") < o.index("check")]
    assert early_authenticated == [("identity", "check", "send3", "finish", "commit")]
    print("Initiator orders passing timing gates:", len(valid),
          "with early identity validation:", len(early_authenticated))

    # Same static key can appear with distinct offers. Changing the signed
    # input is incompatible with a peer verifying the stock byte layout.
    base = b"noise-libp2p-static-key:" + bytes(range(32))
    a, b = Offer.new(0, [C]).encode(), Offer.new(0, [C, H]).encode()
    assert len(base) == 56 and len({base, base + a, base + b}) == 3


def absence():
    # At the completed-session boundary. Binding is absent, actual is 001d.
    count = accepts = 0
    for pin, t, strict, static in product(
        (None, Pin(0, True, 0, C), Pin(3, False, 0, H), Pin(3, True, 0, H)),
        (1, AGE), (False, True), (0, 3)
    ):
        store = PinStore(PinPolicy(max_age=AGE, on_binding_lost=(
            Action.Refuse if strict else Action.Log
        )))
        if pin is not None:
            assert store.restore("p", pin)
        store.set_static_pin("p", static)
        result = store.observe("p", Session(t, True, C, False), REG)
        findings = [type(e.kind.finding) for e in result.events if isinstance(e.kind, FindingEvent)]
        live = pin is not None and t < AGE
        assert (BindingLost in findings) == (live and pin.binding)
        assert (SuiteWeakened in findings) == (live and pin.level > 0)
        refuse = static > 0 or (live and (pin.level > 0 or (strict and pin.binding)))
        assert (result.verdict == Verdict.Refuse) == refuse
        if refuse:
            assert dict(store.iter()).get("p") == pin
        if pin is None and not static:
            assert not result.events  # absence needs a separate profile audit
        count += 1
        accepts += not refuse
    print("Absent sessions:", count, "accepted:", accepts, "first contact can have no store events")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    transcript()
    fields()
    hook_order()
    absence()
