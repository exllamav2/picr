import { requireBool, requireU16, requireU8 } from "./validation.ts";

export type SuiteId = number;

export const MAX_PQ_LEVEL = 5;

export interface SuiteInfo {
  pqLevel: number;
  hybrid: boolean;
}

export function classicalSuiteInfo(): SuiteInfo {
  return { pqLevel: 0, hybrid: false };
}

export function hybridSuiteInfo(pqLevel: number): SuiteInfo {
  return { pqLevel, hybrid: true };
}

export function pqOnlySuiteInfo(pqLevel: number): SuiteInfo {
  return { pqLevel, hybrid: false };
}

export interface SuiteEntry {
  id: SuiteId;
  info: SuiteInfo;
}

export class RegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

export class RegistryDuplicateSuiteError extends RegistryError {
  readonly kind = "DuplicateSuite";
  readonly suite: SuiteId;

  constructor(suite: SuiteId) {
    super(`duplicate suite id 0x${suite.toString(16).padStart(4, "0")}`);
    this.suite = suite;
  }
}

export class RegistryLevelAboveMaxError extends RegistryError {
  readonly kind = "LevelAboveMax";
  readonly suite: SuiteId;
  readonly level: number;

  constructor(suite: SuiteId, level: number) {
    super(`suite 0x${suite.toString(16).padStart(4, "0")} has pq_level ${level} > ${MAX_PQ_LEVEL}`);
    this.suite = suite;
    this.level = level;
  }
}

export class UnknownSuiteError extends RegistryError {
  readonly kind = "UnknownSuite";
  readonly suite: SuiteId;

  constructor(suite: SuiteId) {
    super(`suite 0x${suite.toString(16).padStart(4, "0")} is not in registry`);
    this.suite = suite;
  }
}

function copyInfo(info: SuiteInfo): SuiteInfo {
  return { pqLevel: info.pqLevel, hybrid: info.hybrid };
}

function checkedEntry(entry: SuiteEntry, index: number): SuiteEntry {
  const id = entry?.id;
  requireU16(`suites[${index}].id`, id);
  const input = entry.info;
  if (input === null || typeof input !== "object") {
    throw new TypeError(`suites[${index}].info must be a SuiteInfo object`);
  }
  const info = copyInfo(input);
  requireU8(`suites[${index}].info.pqLevel`, info.pqLevel);
  requireBool(`suites[${index}].info.hybrid`, info.hybrid);
  return Object.freeze({ id, info: Object.freeze(info) });
}

export class SuiteRegistry {
  readonly #suites: readonly SuiteEntry[];

  constructor(suites: readonly SuiteEntry[] = []) {
    if (!Array.isArray(suites)) {
      throw new TypeError("suites must be an array");
    }
    const entries: SuiteEntry[] = [];
    const ids = new Set<SuiteId>();
    for (const suite of suites) {
      const entry = checkedEntry(suite, entries.length);
      if (ids.has(entry.id)) {
        throw new RegistryDuplicateSuiteError(entry.id);
      }
      if (entry.info.pqLevel > MAX_PQ_LEVEL) {
        throw new RegistryLevelAboveMaxError(entry.id, entry.info.pqLevel);
      }
      ids.add(entry.id);
      entries.push(entry);
    }
    this.#suites = Object.freeze(entries);
  }

  get(suite: SuiteId): SuiteInfo | undefined {
    requireU16("suite id", suite);
    for (const entry of this.#suites) {
      if (entry.id === suite) {
        return copyInfo(entry.info);
      }
    }
    return undefined;
  }

  pqLevel(suite: SuiteId): number | undefined {
    return this.get(suite)?.pqLevel;
  }

  checkOwnOffer(suites: readonly SuiteId[]): void {
    if (!Array.isArray(suites)) {
      throw new TypeError("suites must be an array");
    }
    for (let index = 0; index < suites.length; index++) {
      const suite = suites[index];
      requireU16(`suites[${index}]`, suite);
      if (this.get(suite) === undefined) {
        throw new UnknownSuiteError(suite);
      }
    }
  }

  /**
   * This table without the given suites, for a host that withdraws them.
   * Take them out of the offer as well: `checkOwnOffer` rejects them from
   * then on. Throws `UnknownSuiteError` for a suite that this registry
   * does not have, because a wrong id would leave the suite in use.
   */
  without(suites: readonly SuiteId[]): SuiteRegistry {
    this.checkOwnOffer(suites);
    return new SuiteRegistry(this.entries().filter(({ id }) => !suites.includes(id)));
  }

  entries(): SuiteEntry[] {
    return this.#suites.map((entry) => ({ id: entry.id, info: copyInfo(entry.info) }));
  }
}

export const GROUP = Object.freeze({
  SECP256R1: 0x0017,
  SECP384R1: 0x0018,
  SECP521R1: 0x0019,
  X25519: 0x001d,
  X448: 0x001e,
  MLKEM512: 0x0200,
  MLKEM768: 0x0201,
  MLKEM1024: 0x0202,
  SECP256R1_MLKEM768: 0x11eb,
  X25519_MLKEM768: 0x11ec,
  SECP384R1_MLKEM1024: 0x11ed,
  SECP256R1_MLKEM512: 0x11e9,
  MLKEM512_X25519: 0x11ea,
  CURVESM2_MLKEM768: 0x11ee,
  MLKEM1024_X448: 0x11ef,
  PRIVATE_USE_START: 0xfe00,
  PRIVATE_USE_END: 0xfeff,
} as const);

export const STANDARD_REGISTRY_VERSION = 2;

export function standardRegistry(): SuiteRegistry {
  return new SuiteRegistry([
    { id: GROUP.SECP256R1, info: classicalSuiteInfo() },
    { id: GROUP.SECP384R1, info: classicalSuiteInfo() },
    { id: GROUP.SECP521R1, info: classicalSuiteInfo() },
    { id: GROUP.X25519, info: classicalSuiteInfo() },
    { id: GROUP.X448, info: classicalSuiteInfo() },
    { id: GROUP.MLKEM512, info: pqOnlySuiteInfo(1) },
    { id: GROUP.MLKEM768, info: pqOnlySuiteInfo(3) },
    { id: GROUP.MLKEM1024, info: pqOnlySuiteInfo(5) },
    { id: GROUP.SECP256R1_MLKEM768, info: hybridSuiteInfo(3) },
    { id: GROUP.X25519_MLKEM768, info: hybridSuiteInfo(3) },
    { id: GROUP.SECP384R1_MLKEM1024, info: hybridSuiteInfo(5) },
    { id: GROUP.SECP256R1_MLKEM512, info: hybridSuiteInfo(1) },
    { id: GROUP.MLKEM512_X25519, info: hybridSuiteInfo(1) },
    { id: GROUP.CURVESM2_MLKEM768, info: hybridSuiteInfo(3) },
    { id: GROUP.MLKEM1024_X448, info: hybridSuiteInfo(5) },
  ]);
}

export function standardRegistryWith(extra: readonly SuiteEntry[]): SuiteRegistry {
  return new SuiteRegistry([...standardRegistry().entries(), ...extra]);
}
