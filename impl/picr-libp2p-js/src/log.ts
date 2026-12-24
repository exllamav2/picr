/** The default log target of the guard: one line on the console. */
import type { GuardLogger } from "./guard.ts";

// Node and browsers both have this. The package compiles without the types of
// either one, so that it runs in both.
declare const console: { warn(line: string): void; error(line: string): void };

// Peer IDs and protocol ids are written as they are.
const PLAIN = /^[A-Za-z0-9/._+-]+$/;

/** A string in quotes, in printable ASCII, so that it cannot start a new line. */
function quote(value: string): string {
  return JSON.stringify(value).replace(
    /[^\x20-\x7e]/g,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

/** The message and each field as name=value, on one line. */
function line(message: string, fields: Record<string, unknown>): string {
  const parts = Object.entries(fields).map(([name, value]) => {
    const text = String(value);
    return `${name}=${PLAIN.test(text) ? text : quote(text)}`;
  });
  return [message, ...parts].join(" ");
}

export const consoleLogger: GuardLogger = {
  warn: (message, fields) => console.warn(line(message, fields)),
  error: (message, fields) => console.error(line(message, fields)),
};
