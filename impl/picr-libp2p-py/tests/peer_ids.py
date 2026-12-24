"""Valid peer IDs for the names that the tests use.

pid("peer-a") is the peer ID of an Ed25519 public key message whose 32
key bytes are the SHA-256 of the name. Different names give different
peer IDs.
"""

import hashlib

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def pid(name: str) -> str:
    message = b"\x08\x01\x12\x20" + hashlib.sha256(name.encode()).digest()
    multihash = bytes((0, len(message))) + message
    number = int.from_bytes(multihash, "big")
    digits = ""
    while number:
        number, digit = divmod(number, 58)
        digits = _BASE58[digit] + digits
    return "1" + digits
