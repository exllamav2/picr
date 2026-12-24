/**
 * The one text form of a peer ID.
 *
 * The guard keys pins by the base58 text of a peer ID, as PeerId.toString() of
 * js-libp2p and peer.ID.String() of go-libp2p write it. A peer ID can also be
 * written as a CIDv1. canonicalPeerId() turns that form into base58 and rejects
 * every other text, so that no pin hides under a second spelling.
 *
 * tests/vectors/peer_ids.json is the shared list of cases.
 */

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz";
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

// Multihash codes. A public key of at most 42 bytes is stored whole
// (identity); a longer one is hashed.
const IDENTITY = 0x00;
const SHA2_256 = 0x12;
const MAX_INLINE_KEY = 42;
// CIDv1 and the multicodec of a libp2p public key.
const CID_V1 = 0x01;
const LIBP2P_KEY = 0x72;
// Longer than every form of every peer ID.
const MAX_TEXT = 128;

/** base58btc or base36: each leading zero digit is one zero byte. */
function decodePositional(text: string, alphabet: string): number[] | null {
  const radix = BigInt(alphabet.length);
  let value = 0n;
  let zeros = 0;
  for (const character of text) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) {
      return null;
    }
    if (digit === 0 && value === 0n) {
      zeros += 1;
    }
    value = value * radix + BigInt(digit);
  }
  const bytes: number[] = [];
  for (; value > 0n; value >>= 8n) {
    bytes.push(Number(value & 0xffn));
  }
  return [...new Array<number>(zeros).fill(0), ...bytes.reverse()];
}

function encodeBase58(bytes: readonly number[]): string {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  let digits = "";
  for (; value > 0n; value /= 58n) {
    digits = BASE58[Number(value % 58n)] + digits;
  }
  let zeros = 0;
  while (bytes[zeros] === 0) {
    zeros += 1;
  }
  return BASE58[0].repeat(zeros) + digits;
}

/** RFC 4648 base32 in lower case without padding, as multibase "b". */
function decodeBase32(text: string): number[] | null {
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of text) {
    const digit = BASE32.indexOf(character);
    if (digit < 0) {
      return null;
    }
    buffer = (buffer << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push(buffer >> bits);
      buffer &= (1 << bits) - 1;
    }
  }
  // Five or more bits left are a character too many, and unused bits of the
  // last character must be zero.
  return bits < 5 && buffer === 0 ? bytes : null;
}

function isPeerMultihash(bytes: readonly number[]): boolean {
  const [code, length] = bytes;
  if (bytes.length < 3 || length !== bytes.length - 2) {
    return false;
  }
  if (code === IDENTITY) {
    return length <= MAX_INLINE_KEY;
  }
  return code === SHA2_256 && length === 32;
}

function multihash(text: string): number[] | null {
  if (text.length === 0 || text.length > MAX_TEXT) {
    return null;
  }
  let bytes: number[] | null;
  if (text[0] === "1" || text[0] === "Q") {
    bytes = decodePositional(text, BASE58);
  } else {
    let cid: number[] | null = null;
    if (text[0] === "b") {
      cid = decodeBase32(text.slice(1));
    } else if (text[0] === "k") {
      cid = decodePositional(text.slice(1), BASE36);
    }
    if (cid === null || cid[0] !== CID_V1 || cid[1] !== LIBP2P_KEY) {
      return null;
    }
    bytes = cid.slice(2);
  }
  return bytes !== null && isPeerMultihash(bytes) ? bytes : null;
}

/**
 * The base58 form of a peer ID written as text.
 *
 * Accepts base58 (`12D3KooW…`, `16Uiu2…`, `Qm…`) and the CIDv1 form with the
 * libp2p-key codec in base32 (`bafz…`) or base36 (`k51…`). Throws a RangeError
 * for any other text, and a TypeError for a value that is not a string.
 */
export function canonicalPeerId(text: string): string {
  if (typeof text !== "string") {
    throw new TypeError(`a peer ID must be a string, got ${typeof text}`);
  }
  const bytes = multihash(text);
  if (bytes === null) {
    throw new RangeError(`not a peer ID: ${JSON.stringify(text.slice(0, 80))}`);
  }
  return encodeBase58(bytes);
}
