import { noise } from "@libp2p/noise";
import type { NoiseComponents, NoiseExtensions, NoiseInit } from "@libp2p/noise";
import { tls } from "@libp2p/tls";
import type { TLSComponents } from "@libp2p/tls";
import {
  serviceCapabilities,
  serviceDependencies,
} from "@libp2p/interface";
import type {
  ConnectionEncrypter,
  MessageStream,
  PeerId,
  SecuredConnection,
  SecureConnectionOptions,
} from "@libp2p/interface";
import { Action, Verdict } from "picr-js";
import type { Outcome } from "picr-js";

import { Guard, peerKey } from "./guard.ts";
import { describeRefusal } from "./refusal.ts";

/** The text of a refusal, the same in the guards of all four languages. */
function refusalMessage(peer: string, protocol: string, outcome: Outcome): string {
  const names = outcome.events.flatMap(({ kind }) =>
    kind.kind === "Finding" && kind.action === Action.Refuse ? [kind.finding.kind] : []
  );
  const { reason } = describeRefusal(outcome);
  return `picr pin store refused session with ${peer} negotiated as ${protocol}: ${reason} [${names.join(", ")}]`;
}

/**
 * The pin store refused an authenticated session. The connection is closed,
 * before js-libp2p sets up the muxer.
 *
 * js-libp2p replaces the error of a connection encrypter by its own
 * EncryptionFailedError, which has only the text of this one. That text starts
 * with "picr pin store refused session", and this will not change.
 */
export class RefusedError extends Error {
  /** The authenticated remote peer. */
  readonly peer: PeerId;
  /** The base58 text of the peer ID. */
  readonly peerKey: string;
  /**
   * The security protocol of the session. A transport that secures itself has
   * its own name here, such as `quic-v1`.
   */
  readonly protocol: string;
  /** The findings and events of the session. */
  readonly outcome: Outcome;

  constructor(peer: PeerId, protocol: string, outcome: Outcome) {
    const refusal = outcome.events.find(({ kind }) => kind.kind === "Finding" && kind.action === Action.Refuse);
    const key = refusal?.peer ?? peerKey(peer);
    super(refusalMessage(key, protocol, outcome));
    this.name = new.target.name;
    this.peer = peer;
    this.peerKey = key;
    this.protocol = protocol;
    this.outcome = outcome;
  }
}

function stringList(value: unknown, fallback: readonly string[]): string[] {
  if (Array.isArray(value) && value.every((entry) => typeof entry === "string")) {
    return [...value];
  }
  return [...fallback];
}

function abortQuietly(secured: SecuredConnection<unknown>, error: unknown): void {
  try {
    const abortError = error instanceof Error ? error : new Error("PICR observation failed", { cause: error });
    // Custom streams may return a promise despite the void interface. Don't wait for cleanup.
    void Promise.resolve(secured.connection.abort(abortError)).catch(() => {});
  } catch {
    // The handshake failure or policy refusal remains the primary error.
  }
}

/**
 * ConnectionEncrypter wrapper inserted before js-libp2p muxer negotiation.
 * The inner encrypter must authenticate the peer identity. Never wrap
 * plaintext or another non-authenticating encrypter.
 */
export class GuardedEncrypter<Extension = unknown> implements ConnectionEncrypter<Extension> {
  /** The protocol id of the wrapped encrypter. */
  readonly protocol: string;
  readonly [Symbol.toStringTag] = "picr-libp2p-js/connection-encrypter";
  readonly [serviceCapabilities]: string[];
  readonly [serviceDependencies]: string[];
  readonly #inner: ConnectionEncrypter<Extension>;
  readonly #guard: Guard;

  constructor(inner: ConnectionEncrypter<Extension>, guard: Guard) {
    if (inner === null || typeof inner !== "object") {
      throw new TypeError("inner connection encrypter must be an object");
    }
    if (!(guard instanceof Guard)) {
      throw new TypeError("guard must be a Guard");
    }
    this.#inner = inner;
    this.#guard = guard;
    this.protocol = inner.protocol;
    this[serviceCapabilities] = stringList(Reflect.get(inner, serviceCapabilities), [
      "@libp2p/connection-encryption",
    ]);
    this[serviceDependencies] = stringList(Reflect.get(inner, serviceDependencies), []);
  }

  /** The wrapped encrypter. */
  inner(): ConnectionEncrypter<Extension> {
    return this.#inner;
  }

  /** The guard that judges its sessions. */
  guard(): Guard {
    return this.#guard;
  }

  /**
   * Secure an outbound connection and let the guard judge it. Rejects with a
   * `RefusedError` when the guard refuses.
   */
  async secureOutbound(connection: MessageStream, options?: SecureConnectionOptions): Promise<SecuredConnection<Extension>> {
    return this.#finish(this.#inner.secureOutbound(connection, options));
  }

  /** The same for an inbound connection. */
  async secureInbound(connection: MessageStream, options?: SecureConnectionOptions): Promise<SecuredConnection<Extension>> {
    return this.#finish(this.#inner.secureInbound(connection, options));
  }

  async #finish(promise: Promise<SecuredConnection<Extension>>): Promise<SecuredConnection<Extension>> {
    const secured = await promise;
    try {
      // A nested wrapper has already observed this handshake for its guard.
      for (let inner = this.#inner; inner instanceof GuardedEncrypter; inner = inner.#inner) {
        if (inner.#guard === this.#guard) {
          return secured;
        }
      }
      const outcome = this.#guard.observeSecuredConnection(this.protocol, secured);
      if (outcome.verdict === Verdict.Refuse) {
        throw new RefusedError(secured.remotePeer, this.protocol, outcome);
      }
      return secured;
    } catch (error) {
      abortQuietly(secured, error);
      throw error;
    }
  }
}

/** Wrap one connection encrypter, which must authenticate the peer. */
export function wrapConnectionEncrypter<Extension>(inner: ConnectionEncrypter<Extension>, guard: Guard): GuardedEncrypter<Extension> {
  return new GuardedEncrypter(inner, guard);
}

/**
 * Wrap a function that creates a connection encrypter, such as `noise()`, for the
 * `connectionEncrypters` of js-libp2p.
 */
export function wrapConnectionEncrypterFactory<Components, Extension>(
  innerFactory: (components: Components) => ConnectionEncrypter<Extension>,
  guard: Guard,
): (components: Components) => GuardedEncrypter<Extension> {
  if (typeof innerFactory !== "function") {
    throw new TypeError("innerFactory must be a function");
  }
  return (components) => wrapConnectionEncrypter(innerFactory(components), guard);
}

/**
 * js-libp2p connectionEncrypters factory for Noise wrapped by guard.
 */
export function guardedNoise(guard: Guard, init?: NoiseInit): (components: NoiseComponents) => GuardedEncrypter<NoiseExtensions> {
  return wrapConnectionEncrypterFactory(noise(init), guard);
}

/**
 * js-libp2p connectionEncrypters factory for TLS wrapped by guard.
 */
export function guardedTls(guard: Guard): (components: TLSComponents) => GuardedEncrypter<unknown> {
  return wrapConnectionEncrypterFactory(tls(), guard);
}
