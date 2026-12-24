import { brands } from "./brand.ts";
import { OfferError, PICR_VERSION, checkedOffer } from "./offer.ts";
import type { Offer } from "./offer.ts";
import { SuiteRegistry } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import { requireU16 } from "./validation.ts";

/** The `kind` of a `NegoError`. */
export type NegoErrorKind =
  | "InitiatorMalformed"
  | "ResponderMalformed"
  | "NoMutualSuite"
  | "Mismatch"
  | "InvalidRole";

/** Why `expected` or `verifyBinding` failed. */
export class NegoError extends Error {
  readonly kind: NegoErrorKind;

  constructor(kind: NegoErrorKind, message: string) {
    super(message);
    this.name = new.target.name;
    this.kind = kind;
  }
}

/** The offer of the initiator is not valid. `error` says why. */
export class InitiatorMalformedError extends NegoError {
  readonly error: OfferError;

  constructor(error: OfferError) {
    super("InitiatorMalformed", `initiator offer malformed: ${error.message}`);
    this.error = error;
  }
}

/** The offer of the responder is not valid. `error` says why. */
export class ResponderMalformedError extends NegoError {
  readonly error: OfferError;

  constructor(error: OfferError) {
    super("ResponderMalformed", `responder offer malformed: ${error.message}`);
    this.error = error;
  }
}

/** No suite is in both offers and at or above both minimum levels. */
export class NoMutualSuiteError extends NegoError {
  constructor() {
    super("NoMutualSuite", "no mutual suite meets both floors");
  }
}

/** Another suite ran than the one that follows from the two offers. */
export class MismatchError extends NegoError {
  /** The suite that follows from the two offers. */
  readonly expected: SuiteId;
  /** The suite that ran. */
  readonly actual: SuiteId;

  constructor(expectedSuite: SuiteId, actual: SuiteId) {
    super(
      "Mismatch",
      `negotiated 0x${actual.toString(16).padStart(4, "0")} but the offers imply 0x${expectedSuite.toString(16).padStart(4, "0")}`,
    );
    this.expected = expectedSuite;
    this.actual = actual;
  }
}

/** The role is not a `Role`. */
export class InvalidRoleError extends NegoError {
  readonly role: unknown;

  constructor(role: unknown) {
    super("InvalidRole", "invalid PICR role");
    this.role = role;
  }
}

/** The side of this host in the handshake. The initiator started it. */
export const Role = Object.freeze({
  Initiator: "Initiator",
  Responder: "Responder",
} as const);
export type Role = (typeof Role)[keyof typeof Role];

// Only this module knows these two. The class sets createBinding.
const CREATE = Symbol("VerifiedBinding");
let createBinding: (suite: SuiteId) => VerifiedBinding;

/**
 * Proof that `verifyBinding` or `verifyBindingAs` succeeded, with the suite
 * that it confirmed. Nothing else creates one.
 *
 * It does not say for which connection the check ran. Use the proof only for
 * the session of that connection.
 */
export class VerifiedBinding {
  /** The suite that the check confirmed. */
  readonly suite: SuiteId;
  // Only the constructor adds this field, so it marks a real proof.
  readonly #verified = true;

  private constructor(create: symbol, suite: SuiteId) {
    if (create !== CREATE) {
      throw new TypeError("a VerifiedBinding comes from verifyBinding or verifyBindingAs");
    }
    this.suite = suite;
    Object.freeze(this);
  }

  static {
    createBinding = (suite) => new VerifiedBinding(CREATE, suite);
    brands.verifiedBinding = (value) => #verified in value;
  }

  /** The PICR version of the verified offers. */
  get picrVersion(): number {
    return PICR_VERSION;
  }
}

function requireRegistry(registry: SuiteRegistry): void {
  if (!(registry instanceof SuiteRegistry)) {
    throw new TypeError("registry must be a SuiteRegistry");
  }
}

/**
 * The suite that two peers end with when nobody interferes: the first one in the
 * order of the initiator that the responder offers too, at or above both minimum
 * levels. Throws a `NegoError` if there is none, or if an offer is not valid.
 */
export function expected(initiator: Offer, responder: Offer, registry: SuiteRegistry): SuiteId {
  requireRegistry(registry);
  try {
    initiator = checkedOffer(initiator);
  } catch (error) {
    if (error instanceof OfferError) {
      throw new InitiatorMalformedError(error);
    }
    throw error;
  }
  try {
    responder = checkedOffer(responder);
  } catch (error) {
    if (error instanceof OfferError) {
      throw new ResponderMalformedError(error);
    }
    throw error;
  }
  const floor = Math.max(initiator.minPqLevel, responder.minPqLevel);
  for (const suite of initiator.suites) {
    if (!responder.suites.includes(suite)) {
      continue;
    }
    const level = registry.pqLevel(suite);
    if (level !== undefined && level >= floor) {
      return suite;
    }
  }
  throw new NoMutualSuiteError();
}

/**
 * Check the suite that ran against the two authenticated offers, and return
 * the proof for `Session.bound`. The arguments are always the offer of the
 * initiator and the offer of the responder. `verifyBindingAs` puts them in
 * order.
 */
export function verifyBinding(
  initiator: Offer,
  responder: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): VerifiedBinding {
  // Match Rust verify: malformed offers are reported before the actual
  // suite is range checked, so an out of domain actual cannot mask an
  // InitiatorMalformed or ResponderMalformed error.
  const expectedSuite = expected(initiator, responder, registry);
  requireU16("actual", actual);
  if (expectedSuite === actual) {
    return createBinding(expectedSuite);
  }
  throw new MismatchError(expectedSuite, actual);
}

/** `verifyBinding` from the view of one peer: its own offer, then the other. */
export function verifyBindingAs(
  role: Role,
  local: Offer,
  remote: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): VerifiedBinding {
  if (role === Role.Initiator) {
    return verifyBinding(local, remote, actual, registry);
  }
  if (role === Role.Responder) {
    return verifyBinding(remote, local, actual, registry);
  }
  throw new InvalidRoleError(role);
}

/** The check of `verifyBinding` for a caller that needs only the suite. */
export function verify(
  initiator: Offer,
  responder: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): SuiteId {
  return verifyBinding(initiator, responder, actual, registry).suite;
}

/** The check of `verifyBindingAs` for a caller that needs only the suite. */
export function verifyAs(
  role: Role,
  local: Offer,
  remote: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): SuiteId {
  return verifyBindingAs(role, local, remote, actual, registry).suite;
}
