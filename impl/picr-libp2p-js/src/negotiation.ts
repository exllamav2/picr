// EXPERIMENTAL. This is the negotiation check of spec/bp-c-libp2p.md. It is
// not normative and is not part of draft-v0.2.
//
// libp2p peers choose between TLS and Noise in plaintext. After the security
// handshake, both peers send the list of protocols they were willing to use
// through the secured channel, and compare the result with the protocol that
// ran. security.ts installs the check in a js-libp2p node.

import type { AbortOptions, MessageStream, PeerId } from "@libp2p/interface";
import { byteStream } from "@libp2p/utils";
import type { ByteStream } from "@libp2p/utils";

/** Starts the message of every version. */
const FAMILY = "/picr/negotiation/";
/** Starts the message of the version implemented here. */
const PREFIX = `${FAMILY}0.1.0:`;
/** The largest accepted frame body. js-libp2p refuses longer multistream-select messages. */
const MAX_FRAME = 1024;

const HEADER = frame("/multistream/1.0.0\n");
const NA = frame("na\n");

/** The role of a peer in multistream-select. */
export type NegotiationRole = "dialer" | "listener";

/**
 * Why the negotiation check refused a connection.
 *
 * - `Mismatch`: both peers support `expected`, but `ran` secured the
 *   connection. Someone changed the plaintext negotiation.
 * - `NoCommonProtocol`: the two lists share no protocol, although one of them
 *   secured the connection.
 * - `Malformed`: the peer sent an invalid message.
 * - `Unexpected`: the peer sent something that is not part of the exchange.
 * - `Absent`: the peer does not run the check, and this host requires it.
 */
export type NegotiationErrorKind = "Mismatch" | "NoCommonProtocol" | "Malformed" | "Unexpected" | "Absent";

/** A connection that the check looks at. */
export interface NegotiationSession {
  /** The authenticated remote peer. */
  peer: PeerId;
  /** The local role. */
  role: NegotiationRole;
  /** The local protocols, in the order that multistream-select uses. */
  own: readonly string[];
  /** The protocol that secured the connection. */
  ran: string;
}

function refusalReason(kind: NegotiationErrorKind, ran: string, detail: string): string {
  switch (kind) {
    case "Mismatch":
      return `both peers support ${detail}, but the connection was secured with ${ran}`;
    case "NoCommonProtocol":
      return `the peers list no common security protocol, but the connection was secured with ${ran}`;
    case "Malformed":
      return `malformed message: ${detail}`;
    case "Unexpected":
      return `unexpected answer: ${detail}`;
    case "Absent":
      return "the peer does not run the check";
  }
}

/**
 * The negotiation check refused a connection. The secured connection is closed
 * before muxer setup or application data, and the pin store has not seen the
 * session. js-libp2p's stock upgrader keeps only the text of this error, in an
 * EncryptionFailedError.
 */
export class NegotiationError extends Error {
  /** Why the check refused. */
  readonly kind: NegotiationErrorKind;
  /** The authenticated remote peer. */
  readonly peer: PeerId;
  /** The protocol that secured the connection. */
  readonly ran: string;
  /** The protocol that both lists select. It is set only for `Mismatch`. */
  readonly expected: string | undefined;
  /** Why, without the peer. The bytes that the peer chose are quoted. */
  readonly reason: string;

  /** `detail` is the expected protocol for `Mismatch`, and a description for other kinds. */
  constructor(kind: NegotiationErrorKind, session: Pick<NegotiationSession, "peer" | "ran">, detail = "") {
    const { peer, ran } = session;
    const reason = refusalReason(kind, ran, detail);
    super(`picr negotiation check refused connection with ${peer.toString()}: ${reason}`);
    this.name = new.target.name;
    this.reason = reason;
    this.kind = kind;
    this.peer = peer;
    this.ran = ran;
    this.expected = kind === "Mismatch" ? detail : undefined;
  }
}

/** Quote a protocol id for an error text. The peer chooses its bytes, and the text can reach a terminal. */
function quote(id: string): string {
  return JSON.stringify(id).replace(/[^\x20-\x7e]/g, (character) => `\\x${character.charCodeAt(0).toString(16)}`);
}

/** Check a list against spec section 2. */
function validateProtocols(protocols: readonly string[]): void {
  if (protocols.length === 0) {
    throw new Error("the protocol list is empty");
  }
  for (const [index, id] of protocols.entries()) {
    if (!id.startsWith("/") || id.length < 2) {
      throw new Error(`protocol ${quote(id)} does not start with a slash and a name`);
    }
    if (!/^[\x21-\x2b\x2d-\x7e]*$/.test(id)) {
      throw new Error(`protocol ${quote(id)} has a character that is not allowed`);
    }
    if (protocols.indexOf(id) !== index) {
      throw new Error(`protocol ${quote(id)} is listed twice`);
    }
  }
}

/** Add the length prefix of multistream-select. No line here needs more than two bytes for it. */
function frame(line: string): Uint8Array {
  const { length } = line;
  const prefix = length < 0x80 ? [length] : [(length & 0x7f) | 0x80, length >> 7];
  const body = Array.from(line, (character) => character.charCodeAt(0));
  return Uint8Array.from([...prefix, ...body]);
}

/** The framed message for one role. */
export function encodeNegotiation(role: NegotiationRole, protocols: readonly string[]): Uint8Array {
  validateProtocols(protocols);
  const line = `${PREFIX}${role}:${protocols.join(",")}\n`;
  if (line.length > MAX_FRAME) {
    throw new Error(`the protocol list needs ${line.length} bytes, the limit is ${MAX_FRAME}`);
  }
  return frame(line);
}

/** The protocols of one message. `line` includes the line feed. */
export function decodeNegotiation(line: string, sender: NegotiationRole): string[] {
  const start = `${PREFIX}${sender}:`;
  if (!line.startsWith(start)) {
    throw new Error(`it is not a message of a ${sender}`);
  }
  const protocols = line.slice(start.length, -1).split(",");
  validateProtocols(protocols);
  return protocols;
}

/**
 * Compare the protocol that ran with the one that an undisturbed
 * multistream-select negotiation chooses: the first one of the dialer that the
 * listener has.
 */
export function checkNegotiation(
  dialer: readonly string[],
  listener: readonly string[],
  session: Pick<NegotiationSession, "peer" | "ran">,
): void {
  const expected = dialer.find((id) => listener.includes(id));
  if (expected === undefined) {
    throw new NegotiationError("NoCommonProtocol", session);
  }
  if (expected !== session.ran) {
    throw new NegotiationError("Mismatch", session, expected);
  }
}

interface Frame {
  /** The bytes as they arrived, including the length prefix. */
  bytes: Uint8Array;
  /** The content, including the line feed. Every byte is one character. */
  line: string;
}

/** Read exactly one frame. The bytes after it belong to the muxer. */
export async function readNegotiationFrame(
  stream: ByteStream<MessageStream>,
  session: Pick<NegotiationSession, "peer" | "ran">,
  options?: AbortOptions,
): Promise<Frame> {
  const prefix: number[] = [];
  let length = 0;
  for (;;) {
    const byte = (await stream.read({ ...options, bytes: 1 })).get(0);
    length |= (byte & 0x7f) << (7 * prefix.length);
    prefix.push(byte);
    if (byte < 0x80) {
      if (byte === 0 && prefix.length > 1) {
        throw new NegotiationError("Unexpected", session, "the frame length is not in its shortest form");
      }
      break;
    }
    if (prefix.length === 2) {
      throw new NegotiationError("Unexpected", session, "the frame is too long");
    }
  }
  if (length > MAX_FRAME) {
    throw new NegotiationError("Unexpected", session, "the frame is too long");
  }
  if (length === 0) {
    throw new NegotiationError("Unexpected", session, "the frame is empty");
  }
  const body = (await stream.read({ ...options, bytes: length })).subarray();
  const line = String.fromCharCode(...body);
  if (!line.endsWith("\n")) {
    throw new NegotiationError("Unexpected", session, "the frame does not end with a line feed");
  }
  return { bytes: Uint8Array.from([...prefix, ...body]), line };
}

async function readHeader(
  stream: ByteStream<MessageStream>,
  session: NegotiationSession,
  options?: AbortOptions,
): Promise<Frame> {
  const header = await readNegotiationFrame(stream, session, options);
  if (header.line !== "/multistream/1.0.0\n") {
    throw new NegotiationError("Unexpected", session, "the peer did not send a multistream-select header");
  }
  return header;
}

function decodeRemote(line: string, sender: NegotiationRole, session: NegotiationSession): string[] {
  try {
    return decodeNegotiation(line, sender);
  } catch (error) {
    throw new NegotiationError("Malformed", session, (error as Error).message);
  }
}

/** A finished exchange that did not refuse. */
export interface NegotiationResult {
  /** False when the peer does not run the check. */
  verified: boolean;
  /**
   * What the local muxer negotiation still has to see: the peer's header, and
   * on a listener whose peer does not run the check also that peer's first
   * proposal.
   */
  unread: Uint8Array;
}

/**
 * Run spec sections 3 and 4 on a secured channel. The muxer negotiation
 * continues the one that the exchange started.
 *
 * Throws a `NegotiationError` for a refusal. Any other error comes from the
 * connection. The caller closes the connection on every error.
 */
export async function exchangeNegotiation(
  stream: ByteStream<MessageStream>,
  session: NegotiationSession,
  options?: AbortOptions,
): Promise<NegotiationResult> {
  const message = encodeNegotiation(session.role, session.own);

  if (session.role === "dialer") {
    await stream.write(Uint8Array.from([...HEADER, ...message]), options);
    const header = await readHeader(stream, session, options);
    const answer = await readNegotiationFrame(stream, session, options);
    if (answer.line === "na\n") {
      return { verified: false, unread: header.bytes };
    }
    if (!answer.line.startsWith(PREFIX)) {
      throw new NegotiationError("Unexpected", session, "the peer answered with neither its own list nor na");
    }
    checkNegotiation(session.own, decodeRemote(answer.line, "listener", session), session);
    return { verified: true, unread: header.bytes };
  }

  const header = await readHeader(stream, session, options);
  // Some dialers wait for this header before they send a proposal.
  await stream.write(HEADER, options);
  for (;;) {
    const proposal = await readNegotiationFrame(stream, session, options);
    if (proposal.line.startsWith(PREFIX)) {
      const remote = decodeRemote(proposal.line, "dialer", session);
      // The dialer gets the list even when the check fails, so that both sides
      // can report the reason.
      await stream.write(message, options);
      checkNegotiation(remote, session.own, session);
      return { verified: true, unread: header.bytes };
    }
    if (!proposal.line.startsWith(FAMILY)) {
      return { verified: false, unread: Uint8Array.from([...header.bytes, ...proposal.bytes]) };
    }
    // Another version of this message. The dialer may know this one too.
    await stream.write(NA, options);
  }
}

/**
 * Hide a finished exchange from the local muxer negotiation, which continues
 * the negotiation that the exchange started. The bytes that the exchange read
 * for it are read again. The header was already sent, so the one that the
 * local side sends is dropped.
 */
export function replayNegotiation(connection: MessageStream, unread: Uint8Array): void {
  connection.unshift(unread);
  let drop = HEADER;
  const send = connection.send;
  connection.send = (data) => {
    const count = Math.min(data.byteLength, drop.byteLength);
    if (!data.subarray(0, count).every((byte, index) => byte === drop[index])) {
      throw new Error("picr negotiation check: the local muxer negotiation did not start with a multistream-select header");
    }
    drop = drop.subarray(count);
    if (drop.byteLength === 0) {
      connection.send = send;
    }
    const rest = data.subarray(count);
    return rest.byteLength === 0 ? true : send.call(connection, rest);
  };
}

/**
 * Run the check on the connection of a new session, before anything else uses
 * it. Resolves to whether the peer runs the check too.
 */
export async function runNegotiation(
  connection: MessageStream,
  session: NegotiationSession,
  options?: AbortOptions,
): Promise<boolean> {
  const stream = byteStream(connection);
  const { verified, unread } = await exchangeNegotiation(stream, session, options);
  stream.unwrap();
  replayNegotiation(connection, unread);
  return verified;
}
