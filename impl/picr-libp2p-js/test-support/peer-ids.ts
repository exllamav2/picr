import { createHash } from "node:crypto";

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * A valid peer ID for a name in a test: the ID of an Ed25519 public key message
 * whose 32 key bytes are the SHA-256 of the name.
 */
export function pid(name: string): string {
  const key = createHash("sha256").update(name).digest("hex");
  // Identity multihash (00, 36 bytes) of the protobuf message 08 01 12 20 key.
  let value = BigInt(`0x002408011220${key}`);
  let digits = "";
  for (; value > 0n; value /= 58n) {
    digits = BASE58[Number(value % 58n)] + digits;
  }
  return `1${digits}`;
}
