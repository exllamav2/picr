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
import type { PinSnapshotStamp } from "picr-js/persist";

import { Guard, peerKey } from "./guard.ts";
import type { GuardOptions, PinFileStatus } from "./guard.ts";
import { consoleLogger } from "./log.ts";
import type { GuardLogger } from "./log.ts";

export { createPinFile } from "picr-js/persist";

// All times are in milliseconds.
const SAVE_DELAY = 1_000;
/** The longest wait. A crash in that time loses the change. */
const MAX_SAVE_DELAY = 10_000;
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
 * A save that is still due keeps the process running, for a second or, when
 * saving is slow, for up to ten seconds.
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
    // "link/.." is the parent of the link's target. Windows removes both words, and so
    // does realpathSync everywhere.
    return process.platform === "win32" ? realpathSync(path) : realpathSync.native(path);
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
  #file: { path: string; stamp: PinSnapshotStamp } | null = null;
  // How many changes there were, and how many of them are in the file.
  #changes = 0;
  #saved = 0;
  /** Whether a change that is not in the file yet waits for a second only. */
  #urgent = false;
  #timer: NodeJS.Timeout | undefined;
  /** When the planned save starts, `Infinity` without one. */
  #due = Infinity;
  #saving: Promise<void> | null = null;
  #closed = false;
  #saveTime = 0;
  #lastSaved: Date | null = null;
  #failedSaves = 0;
  #lastError: Error | null = null;

  constructor(policy: PinPolicy, options: GuardOptions) {
    super(policy, options);
    this.#logger = options.logger ?? consoleLogger;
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
    this.#urgent ||= protection;
    this.#plan();
  }

  // Starts the timer of the next save, if there is something to save. A save
  // that runs calls this at its end. A planned save never moves back, so a busy
  // node cannot postpone it.
  #plan(): void {
    if (
      this.#changes === this.#saved || this.#saving !== null || this.#closed ||
      this.#lastError instanceof PinSnapshotChangedError
    ) {
      return;
    }
    const failing = this.#lastError !== null;
    let delay = REFRESH_DELAY;
    if (this.#urgent) {
      delay = Math.max(
        failing ? RETRY_DELAY : SAVE_DELAY,
        Math.min(SAVE_SHARE * this.#saveTime, MAX_SAVE_DELAY),
      );
    }
    const due = performance.now() + delay;
    if (due >= this.#due) {
      return;
    }
    this.#cancelPlan();
    this.#due = due;
    this.#timer = setTimeout(() => {
      // A failure is logged and in the status.
      this.flush().catch(() => {});
    }, delay);
    // Only new protection is worth a wait at the end of the process, and only
    // while saves work.
    if (!this.#urgent || failing) {
      this.#timer.unref();
    }
  }

  #cancelPlan(): void {
    clearTimeout(this.#timer);
    this.#due = Infinity;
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
      this.#plan();
    }
  }

  async #save(file: { path: string; stamp: PinSnapshotStamp }): Promise<void> {
    this.#cancelPlan();
    const changes = this.#changes;
    this.#urgent = false;
    const started = performance.now();
    try {
      file.stamp = await savePins(file.path, this.exportPins(), file.stamp);
    } catch (error) {
      // The first failure of a series gets a line. A changed file gets one too,
      // because it ends the automatic saves.
      if (this.#lastError === null || error instanceof PinSnapshotChangedError) {
        this.#log("error", "picr: saving the pins failed", { path: file.path, error });
      }
      this.#failedSaves += 1;
      this.#lastError = error as Error;
      this.#urgent = true;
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
