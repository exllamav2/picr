/**
 * Brand checks for the two classes whose instances are proofs: VerifiedBinding
 * and Session.
 *
 * instanceof is not enough. Object.create(prototype) passes it, and own
 * properties of such an object can stand in for the fields. Only a private
 * field shows that the class itself built a value, and only code inside the
 * class can test for one. Each class installs its check here in a static
 * block. index.ts does not export this module.
 */
export const brands = {
  verifiedBinding: (_value: object): boolean => false,
  session: (_value: object): boolean => false,
};

/** True when `value` is an object that passes `check`. */
export function isBranded(value: unknown, check: (value: object) => boolean): boolean {
  return typeof value === "object" && value !== null && check(value);
}
