import { brands, isBranded } from "./brand.ts";
import type { VerifiedBinding } from "./nego.ts";
import type { SuiteId } from "./suite.ts";
import { requireU16, requireU64 } from "./validation.ts";

// Only the static methods of Session know this value.
const CREATE = Symbol("Session");

/**
 * What a host observed about one completed handshake. It is one of three kinds:
 *
 * - `Session.bound`: the offers of both peers were verified.
 * - `Session.unbound`: the handshake ran without that proof.
 * - `Session.unobservable`: this transport can never say which suite ran.
 *
 * A session has no field for the peer. Pass it to `PinStore.observe` when the
 * transport authenticated the peer, and to `PinStore.observeUnauthenticated`
 * when it did not.
 */
export class Session {
  /** When the handshake was completed, in seconds. */
  readonly time: bigint;
  /** The suite that ran, or `null` when the transport did not report one. */
  readonly suite: SuiteId | null;
  /** Whether the offers of both peers were verified. */
  readonly bindingVerified: boolean;
  /** Whether the session comes from `Session.unobservable`. */
  readonly isUnobservable: boolean;
  // Only the constructor adds this field, so it marks a real session.
  readonly #session = true;

  private constructor(
    create: symbol,
    time: bigint,
    suite: SuiteId | null,
    bindingVerified: boolean,
    unobservable: boolean,
  ) {
    if (create !== CREATE) {
      throw new TypeError("use Session.bound, Session.unbound or Session.unobservable");
    }
    requireU64("time", time);
    this.time = time;
    this.suite = suite;
    this.bindingVerified = bindingVerified;
    this.isUnobservable = unobservable;
    Object.freeze(this);
  }

  static {
    brands.session = (value) => #session in value;
  }

  /**
   * A session whose offers were verified on this connection. `binding` names
   * the suite. It comes from `verifyBinding` or `verifyBindingAs`.
   */
  static bound(time: bigint, binding: VerifiedBinding): Session {
    if (!isBranded(binding, brands.verifiedBinding)) {
      throw new TypeError("binding must come from verifyBinding or verifyBindingAs");
    }
    return new Session(CREATE, time, binding.suite, true, false);
  }

  /**
   * A session without a verified binding. `suite` is the suite that ran, known
   * to the registry or not. Use `null` when the transport can report a suite
   * but did not do so this time. That counts as level 0.
   */
  static unbound(time: bigint, suite: SuiteId | null): Session {
    if (suite !== null) {
      requireU16("suite", suite);
    }
    return new Session(CREATE, time, suite, false, false);
  }

  /**
   * A session of a transport that can never say which suite ran, for example a
   * TLS stack that hides the group of inbound sessions. It counts as level 0
   * for global floors and static pins. It neither reads nor writes the learned
   * record of the peer.
   */
  static unobservable(time: bigint): Session {
    return new Session(CREATE, time, null, false, true);
  }
}
