// The tests in this file prove requirements that spec/requirements.md lists
// without another test.
import assert from "node:assert/strict";
import test from "node:test";

import { recordedSession } from "../src/json_replay.ts";
import { asArray, asObject, loadVector, registryFromJson } from "./vector_helpers.ts";

// draft-v0.2 §7.2 rule 8: a recorded unobservable session with a suite or a
// binding is rejected. It is not read as a plain unobservable session.
test("a recorded unobservable session with a suite or a binding is rejected", () => {
  const root = asObject(loadVector("pin.json"), "pin.json");
  const registry = registryFromJson(asArray(root.registry, "pin registry"));
  const claims = [
    ["0x11ec", false],
    [null, true],
    ["0x11ec", true],
  ] as const;
  for (const [suite, claimed] of claims) {
    assert.throws(
      () =>
        recordedSession(
          { time: 0, identity_authenticated: true, suite, binding_verified: claimed, unobservable: true },
          registry,
        ),
      { message: "an unobservable session has no suite and no binding" },
    );
  }
  const plain = recordedSession(
    { time: 0, identity_authenticated: true, suite: null, binding_verified: false, unobservable: true },
    registry,
  );
  assert.equal(plain.session.isUnobservable, true);
});
