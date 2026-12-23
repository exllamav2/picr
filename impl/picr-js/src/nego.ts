import { OfferError, checkedOffer } from "./offer.ts";
import type { Offer } from "./offer.ts";
import { SuiteRegistry } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import { requireU16 } from "./validation.ts";

export type NegoErrorKind =
  | "InitiatorMalformed"
  | "ResponderMalformed"
  | "NoMutualSuite"
  | "Mismatch"
  | "InvalidRole";

export class NegoError extends Error {
  readonly kind: NegoErrorKind;

  constructor(kind: NegoErrorKind, message: string) {
    super(message);
    this.name = new.target.name;
    this.kind = kind;
  }
}

export class InitiatorMalformedError extends NegoError {
  readonly error: OfferError;

  constructor(error: OfferError) {
    super("InitiatorMalformed", `initiator offer malformed: ${error.message}`);
    this.error = error;
  }
}

export class ResponderMalformedError extends NegoError {
  readonly error: OfferError;

  constructor(error: OfferError) {
    super("ResponderMalformed", `responder offer malformed: ${error.message}`);
    this.error = error;
  }
}

export class NoMutualSuiteError extends NegoError {
  constructor() {
    super("NoMutualSuite", "no mutual suite meets both floors");
  }
}

export class MismatchError extends NegoError {
  readonly expected: SuiteId;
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

export class InvalidRoleError extends NegoError {
  readonly role: unknown;

  constructor(role: unknown) {
    super("InvalidRole", "invalid PICR role");
    this.role = role;
  }
}

export const Role = Object.freeze({
  Initiator: "Initiator",
  Responder: "Responder",
} as const);
export type Role = (typeof Role)[keyof typeof Role];

function requireRegistry(registry: SuiteRegistry): void {
  if (!(registry instanceof SuiteRegistry)) {
    throw new TypeError("registry must be a SuiteRegistry");
  }
}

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

export function verify(
  initiator: Offer,
  responder: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): SuiteId {
  // Match Rust verify: malformed offers are reported before the actual
  // suite is range checked, so an out of domain actual cannot mask an
  // InitiatorMalformed or ResponderMalformed error.
  const expectedSuite = expected(initiator, responder, registry);
  requireU16("actual", actual);
  if (expectedSuite === actual) {
    return expectedSuite;
  }
  throw new MismatchError(expectedSuite, actual);
}

export function verifyAs(
  role: Role,
  local: Offer,
  remote: Offer,
  actual: SuiteId,
  registry: SuiteRegistry,
): SuiteId {
  if (role === Role.Initiator) {
    return verify(local, remote, actual, registry);
  }
  if (role === Role.Responder) {
    return verify(remote, local, actual, registry);
  }
  throw new InvalidRoleError(role);
}
