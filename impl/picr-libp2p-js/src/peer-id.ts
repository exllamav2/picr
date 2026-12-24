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
import { peerIdFromString } from "@libp2p/peer-id";

// Longer than every form of every peer ID. Base58 takes quadratic time, so a
// longer text is not decoded at all.
const MAX_TEXT = 128;

function parse(text: string): string | null {
  if (text.length > MAX_TEXT) {
    return null;
  }
  try {
    const peer = peerIdFromString(text);
    // The library also reads a URL as a peer ID, and writes it as a CID. It calls
    // every SHA-256 multihash an RSA peer, whatever its length.
    if (peer.type === "url" || (peer.type === "RSA" && peer.toMultihash().digest.length !== 32)) {
      return null;
    }
    return peer.toString();
  } catch {
    return null;
  }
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
  const canonical = parse(text);
  if (canonical === null) {
    throw new RangeError(`not a peer ID: ${JSON.stringify(text.slice(0, 80))}`);
  }
  return canonical;
}
