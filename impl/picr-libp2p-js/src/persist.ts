//! A guard that keeps its learned pins in a file.
//!
//! The rules are in docs/design/pin-files.md. This entry point needs Node. The
//! main entry point does not load it.

import { realpathSync } from "node:fs";

import type { PinPolicy } from "picr-js";
import {
  PinSnapshotChangedError,
  PinSnapshotCorruptError,
  PinSnapshotNotFoundError,
  loadPins,
  savePins,
} from "picr-js/persist";
import type { SnapshotStamp } from "picr-js/persist";

import { Guard, peerKey } from "./guard.ts";
import type { GuardOptions, PinFileStatus } from "./guard.ts";
import type { GuardLogger } from "./log.ts";

export { createPinFile } from "picr-js/persist";

// All times are in milliseconds.
const SAVE_DELAY = 1_000;
const MAX_SAVE_DELAY = 60_000;
const RETRY_DELAY = 10_000;
/** A newer time in a pin waits this long. */
const REFRESH_DELAY = 3_600_000;
/** After a slow save the next one waits this many times as long as it took. */
const SAVE_SHARE = 100;

/**
 * Open a guard with the pins of the pin file at `path`. It saves every change
 * of its pins to the same file. Call this before the node listens or dials, and
 * `close` after the node has stopped.
 *
 * A missing file is an error with the code `ENOENT`. Create the file once with
 * `createPinFile`, together with the identity key of the node. Do not go on with
 * a plain `Guard` after an error: every peer would then be a first contact.
 *
 * A save that is still due keeps the process running, for a second or, with very
 * many pins, for up to a minute.
 */
export async function openGuard(
  path: string,
  policy: PinPolicy,
  options: GuardOptions = {},
): Promise<Guard> {
  const guard = new PinFileGuard(policy, options);
  guard.load(path);
  return guard;
}

function realPath(path: string): string {
  // Node would replace a lone surrogate and open another file.
  if (typeof path !== "string" || !path.isWellFormed()) {
    throw new TypeError("path must be well-formed Unicode");
  }
  try {
    return realpathSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new PinSnapshotNotFoundError(
        path,
        error,
        ". Create it once with createPinFile. If this node had a pin file before, restore a backup",
      );
    }
    throw error;
  }
}

function isPeerKey(text: string): boolean {
  try {
    return peerKey(text) === text;
  } catch {
    return false;
  }
}

class PinFileGuard extends Guard {
  readonly #logger: GuardLogger;
  #file: { path: string; stamp: SnapshotStamp } | null = null;
  // How many changes there were, and how many of them are in the file.
  #changes = 0;
  #saved = 0;
  #timer: NodeJS.Timeout | undefined;
  /** Delay of the planned save, `Infinity` without one. */
  #planned = Infinity;
  #saving: Promise<void> | null = null;
  #closed = false;
  #saveTime = 0;
  #lastSaved: Date | null = null;
  #failedSaves = 0;
  #lastError: Error | null = null;

  constructor(policy: PinPolicy, options: GuardOptions) {
    super(policy, options);
    this.#logger = options.logger ?? console;
  }

  load(path: string): void {
    const real = realPath(path);
    const { pins, stamp } = loadPins(real, this.pinFileStatus().capacity);
    for (const [key, pin] of pins) {
      if (!isPeerKey(key)) {
        throw new PinSnapshotCorruptError(real, `${JSON.stringify(key)} is not a peer ID in base58`);
      }
      if (!this.restorePin(key, pin)) {
        throw new PinSnapshotCorruptError(real, "validated snapshot record was rejected");
      }
    }
    this.#file = { path: real, stamp };
    const { future } = this.pinFileStatus();
    if (future > 0) {
      this.#log("warn", "picr: stored pins are ahead of the clock", { path: real, pins: future });
    }
  }

  protected override pinsChanged(protection: boolean): void {
    // The pins that load() restores are in the file already.
    if (this.#file === null) {
      return;
    }
    this.#changes += 1;
    this.#plan(protection ? this.#saveDelay() : REFRESH_DELAY, protection);
  }

  #saveDelay(): number {
    return Math.min(Math.max(SAVE_DELAY, SAVE_SHARE * this.#saveTime), MAX_SAVE_DELAY);
  }

  // A plan with the same or a shorter delay stays, so that a busy node cannot
  // postpone its save.
  #plan(delay: number, keepProcessRunning: boolean): void {
    if (this.#closed || delay >= this.#planned) {
      return;
    }
    this.#cancelPlan();
    this.#planned = delay;
    this.#timer = setTimeout(() => {
      // A failure is logged and in the status.
      this.flush().catch(() => {});
    }, delay);
    if (!keepProcessRunning) {
      this.#timer.unref();
    }
  }

  #cancelPlan(): void {
    clearTimeout(this.#timer);
    this.#planned = Infinity;
  }

  override async flush(): Promise<void> {
    // One save at a time. What it does not cover is saved after it.
    while (this.#saving !== null) {
      await this.#saving.catch(() => {});
    }
    // Only a restart can help, because it reads the other content.
    if (this.#lastError instanceof PinSnapshotChangedError) {
      throw this.#lastError;
    }
    if (this.#changes === this.#saved) {
      return;
    }
    this.#saving = this.#save(this.#file!);
    try {
      await this.#saving;
    } finally {
      this.#saving = null;
    }
  }

  async #save(file: { path: string; stamp: SnapshotStamp }): Promise<void> {
    this.#cancelPlan();
    const changes = this.#changes;
    const started = performance.now();
    try {
      file.stamp = await savePins(file.path, this.exportPins(), file.stamp);
    } catch (error) {
      if (this.#lastError === null) {
        this.#log("error", "picr: saving the pins failed", { path: file.path, error });
      }
      this.#failedSaves += 1;
      this.#lastError = error as Error;
      this.#plan(RETRY_DELAY, false);
      throw error;
    } finally {
      this.#saveTime = performance.now() - started;
    }
    this.#saved = changes;
    this.#lastSaved = new Date();
    if (this.#lastError !== null) {
      this.#lastError = null;
      this.#log("warn", "picr: saving the pins works again", { path: file.path });
    }
  }

  override async close(): Promise<void> {
    this.#closed = true;
    this.#cancelPlan();
    await this.flush();
  }

  override pinFileStatus(): PinFileStatus {
    return {
      ...super.pinFileStatus(),
      path: this.#file?.path ?? null,
      unsaved: this.#changes !== this.#saved,
      lastSaved: this.#lastSaved,
      failedSaves: this.#failedSaves,
      lastError: this.#lastError,
    };
  }

  #log(level: "warn" | "error", message: string, fields: Record<string, unknown>): void {
    try {
      this.#logger[level](message, fields);
    } catch {
      // A broken logger must not stop a save.
    }
  }
}
