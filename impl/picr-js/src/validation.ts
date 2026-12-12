export const U8_MAX = 0xff;
export const U16_MAX = 0xffff;
export const U64_MAX = 0xffff_ffff_ffff_ffffn;
export const USIZE_MAX = Number.MAX_SAFE_INTEGER;

function typeName(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (Array.isArray(value)) {
    return "array";
  }
  return typeof value;
}

export function requireUintNumber(
  name: string,
  value: unknown,
  maximum: number,
  integerType: string,
): asserts value is number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new TypeError(
      `${name} must be an integer in the ${integerType} range 0 to ${maximum}, got ${typeName(value)}`,
    );
  }
  // Object.is catches -0, which passes the range check but has no
  // counterpart in the unsigned integer domains of the Rust and Python
  // ports.
  if (value < 0 || Object.is(value, -0) || value > maximum) {
    const shown = Object.is(value, -0) ? "-0" : value;
    throw new RangeError(
      `${name} must be in the ${integerType} range 0 to ${maximum}, got ${shown}`,
    );
  }
}

export function requireU8(name: string, value: unknown): asserts value is number {
  requireUintNumber(name, value, U8_MAX, "u8");
}

export function requireU16(name: string, value: unknown): asserts value is number {
  requireUintNumber(name, value, U16_MAX, "u16");
}

export function requireUsize(name: string, value: unknown): asserts value is number {
  requireUintNumber(name, value, USIZE_MAX, "usize");
}

export function requireU64(name: string, value: unknown): asserts value is bigint {
  if (typeof value !== "bigint") {
    throw new TypeError(
      `${name} must be a bigint in the u64 range 0 to ${U64_MAX}, got ${typeName(value)}`,
    );
  }
  if (value < 0n || value > U64_MAX) {
    throw new RangeError(`${name} must be in the u64 range 0 to ${U64_MAX}, got ${value}`);
  }
}

export function requireBool(name: string, value: unknown): asserts value is boolean {
  if (typeof value !== "boolean") {
    throw new TypeError(`${name} must be a boolean, got ${typeName(value)}`);
  }
}

export function requireString(name: string, value: unknown): asserts value is string {
  if (typeof value !== "string") {
    throw new TypeError(`${name} must be a string, got ${typeName(value)}`);
  }
}

export function requireObject(name: string, value: unknown): asserts value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${name} must be an object, got ${typeName(value)}`);
  }
}

export function saturatingSubU64(left: bigint, right: bigint): bigint {
  return left >= right ? left - right : 0n;
}

export function saturatingAddU64(left: bigint, right: bigint): bigint {
  if (U64_MAX - left < right) {
    return U64_MAX;
  }
  return left + right;
}
