import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";

import {
  GROUP,
  InvalidRoleError,
  MismatchError,
  PICR_VERSION,
  PinStore,
  Role,
  Session,
  SuiteRegistry,
  Verdict,
  VerifiedBinding,
  classicalSuiteInfo,
  defaultPinPolicy,
  hybridSuiteInfo,
  newOffer,
  standardRegistry,
  verify,
  verifyAs,
  verifyBinding,
  verifyBindingAs,
} from "../src/index.ts";
import type { AuditEvent } from "../src/index.ts";

const CLASSICAL = GROUP.X25519;
const HYBRID = GROUP.X25519_MLKEM768;

const registry = standardRegistry();
// The initiator prefers the classical suite, so that suite must run.
const initiator = newOffer(0, [CLASSICAL, HYBRID]);
const responder = newOffer(0, [HYBRID, CLASSICAL]);

function names(events: AuditEvent[]): string[] {
  return events.map((event) => event.kind.kind === "Finding" ? event.kind.finding.kind : event.kind.kind);
}

test("only a check that passes gives a proof", () => {
  const binding = verifyBinding(initiator, responder, CLASSICAL, registry);
  assert.ok(binding instanceof VerifiedBinding);
  assert.equal(binding.suite, CLASSICAL);
  assert.equal(binding.picrVersion, PICR_VERSION);
  assert.throws(() => verifyBinding(initiator, responder, HYBRID, registry), MismatchError);

  assert.equal(verifyBindingAs(Role.Initiator, initiator, responder, CLASSICAL, registry).suite, CLASSICAL);
  assert.equal(verifyBindingAs(Role.Responder, responder, initiator, CLASSICAL, registry).suite, CLASSICAL);
  assert.throws(() => verifyBindingAs(Role.Responder, initiator, responder, CLASSICAL, registry), MismatchError);
  assert.throws(
    () => verifyBindingAs("bad" as Role, initiator, responder, CLASSICAL, registry),
    InvalidRoleError,
  );

  assert.equal(verify(initiator, responder, CLASSICAL, registry), CLASSICAL);
  assert.equal(verifyAs(Role.Responder, responder, initiator, CLASSICAL, registry), CLASSICAL);
});

test("nobody can build or change a proof", () => {
  // @ts-expect-error The constructor is private.
  assert.throws(() => new VerifiedBinding(Symbol("VerifiedBinding"), HYBRID), TypeError);
  const binding = verifyBinding(initiator, responder, CLASSICAL, registry);
  assert.throws(() => Object.defineProperty(binding, "suite", { value: HYBRID }), TypeError);
  assert.equal(binding.suite, CLASSICAL);

  const forged: unknown[] = [
    { suite: HYBRID, picrVersion: PICR_VERSION },
    { ...binding },
    Object.create(VerifiedBinding.prototype),
    // An instance of the class by instanceof, with its own suite field.
    Object.create(VerifiedBinding.prototype, { suite: { value: HYBRID } }),
    new Proxy(binding, { get: (target, key) => (key === "suite" ? HYBRID : Reflect.get(target, key)) }),
    HYBRID,
    true,
    null,
    undefined,
  ];
  for (const value of forged) {
    assert.throws(() => Session.bound(0n, value as VerifiedBinding), TypeError);
  }
});

test("a session is one of three kinds and does not change", () => {
  const binding = verifyBinding(initiator, responder, CLASSICAL, registry);
  const kinds = [
    [Session.bound(7n, binding), CLASSICAL, true, false],
    [Session.unbound(7n, HYBRID), HYBRID, false, false],
    [Session.unbound(7n, null), null, false, false],
    [Session.unobservable(7n), null, false, true],
  ] as const;
  for (const [session, suite, bindingVerified, isUnobservable] of kinds) {
    assert.equal(session.time, 7n);
    assert.equal(session.suite, suite);
    assert.equal(session.bindingVerified, bindingVerified);
    assert.equal(session.isUnobservable, isUnobservable);
    assert.throws(() => Object.assign(session, { suite: HYBRID }), TypeError);
    assert.throws(() => Object.defineProperty(session, "bindingVerified", { value: !bindingVerified }), TypeError);
  }
  // @ts-expect-error The constructor is private.
  assert.throws(() => new Session(Symbol("Session"), 7n, HYBRID, true, false), TypeError);
});

test("sessions and proofs show their fields when printed and compared", () => {
  const binding = verifyBinding(initiator, responder, CLASSICAL, registry);
  const line = (value: unknown) => inspect(value, { breakLength: Infinity });
  assert.equal(line(binding), `VerifiedBinding { suite: ${CLASSICAL} }`);
  assert.equal(
    line(Session.bound(7n, binding)),
    `Session { time: 7n, suite: ${CLASSICAL}, bindingVerified: true, isUnobservable: false }`,
  );
  assert.deepEqual(Session.unbound(1n, HYBRID), Session.unbound(1n, HYBRID));
  assert.notDeepEqual(Session.unbound(1n, HYBRID), Session.unbound(2n, HYBRID));
  assert.notDeepEqual(Session.unbound(1n, CLASSICAL), Session.bound(1n, binding));
  assert.notDeepEqual(Session.unbound(1n, null), Session.unobservable(1n));
});

test("the store refuses everything that is not a session", () => {
  const store = new PinStore(defaultPinPolicy());
  store.observe("peer", Session.unbound(1n, HYBRID), registry);
  const before = store.export();
  const forged: unknown[] = [
    { time: 2n, identityAuthenticated: true, suite: HYBRID, bindingVerified: true },
    { ...Session.unbound(2n, HYBRID) },
    Object.create(Session.prototype),
    // An instance of the class by instanceof, with its own fields.
    Object.create(Session.prototype, {
      time: { value: 2n },
      suite: { value: HYBRID },
      bindingVerified: { value: true },
      isUnobservable: { value: false },
    }),
    new Proxy(Session.unbound(2n, HYBRID), {
      get: (target, key) => (key === "bindingVerified" ? true : Reflect.get(target, key)),
    }),
    null,
    undefined,
  ];
  for (const value of forged) {
    assert.throws(() => store.observe("peer", value as Session, registry), TypeError);
    assert.throws(() => store.observeUnauthenticated("peer", value as Session, registry), TypeError);
  }
  assert.deepEqual(store.export(), before);
});

test("a proof does not explain a suite below the learned pin", () => {
  const store = new PinStore(defaultPinPolicy());
  store.observe("peer", Session.unbound(1n, HYBRID), registry);

  const unproven = store.observe("peer", Session.unbound(2n, CLASSICAL), registry);
  assert.equal(unproven.verdict, Verdict.Refuse);
  assert.deepEqual(names(unproven.events), ["SuiteWeakened"]);

  // A proof covers only the suites its offers list, not the earlier
  // choice that led to them, so it is compared against the level too.
  const binding = verifyBinding(initiator, responder, CLASSICAL, registry);
  const proven = store.observe("peer", Session.bound(3n, binding), registry);
  assert.equal(proven.verdict, Verdict.Refuse);
  assert.deepEqual(names(proven.events), ["SuiteWeakened"]);
  assert.equal(store.pin("peer", 3n)?.level, 3);
  assert.equal(store.bindingExpected("peer", 3n), false);
});

test("a proof for a suite that the store's registry does not know is no binding", () => {
  const extra = 0xfe00;
  const wide = new SuiteRegistry([{ id: extra, info: hybridSuiteInfo(5) }]);
  const narrow = new SuiteRegistry([{ id: CLASSICAL, info: classicalSuiteInfo() }]);
  const offer = newOffer(0, [extra]);
  const store = new PinStore(defaultPinPolicy());
  const out = store.observe("peer", Session.bound(1n, verifyBinding(offer, offer, extra, wide)), narrow);
  assert.deepEqual(names(out.events), ["SuiteUnknown"]);
  assert.equal(store.len(), 0);
});

test("a session without an authenticated peer touches no peer state", () => {
  const store = new PinStore({ ...defaultPinPolicy(), globalMinPqLevel: 1 });
  store.setStaticPin("peer", 5);
  const strong = store.observeUnauthenticated("peer", Session.unbound(1n, HYBRID), registry);
  assert.equal(strong.verdict, Verdict.Accept);
  assert.deepEqual(names(strong.events), ["Unauthenticated"]);
  assert.equal(store.len(), 0);

  const weak = store.observeUnauthenticated("peer", Session.unbound(2n, CLASSICAL), registry);
  assert.equal(weak.verdict, Verdict.Refuse);
  assert.deepEqual(names(weak.events), ["BelowGlobalFloor", "Unauthenticated"]);

  const known = store.observe("peer", Session.unbound(3n, HYBRID), registry);
  assert.deepEqual(names(known.events), ["BelowStaticPin"]);
});
