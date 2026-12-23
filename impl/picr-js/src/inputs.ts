// Copy fields explicitly. A typed field can be inherited, non-enumerable,
// or an accessor. Check and use the same values throughout one operation.
import type { PinPolicy } from "./pin.ts";
import { requireObject } from "./validation.ts";

export function copyPolicy(input: PinPolicy): PinPolicy {
  requireObject("policy", input);
  const { globalMinPqLevel, onWeakened, onBindingLost, onUnknownSuite, maxAge, capacity } = input;
  return { globalMinPqLevel, onWeakened, onBindingLost, onUnknownSuite, maxAge, capacity };
}
