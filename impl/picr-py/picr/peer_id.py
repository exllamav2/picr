"""The one text form of a peer ID.

Pins and pin-file records are keyed by the base58 text of a peer ID, as
peer.ID.String() of go-libp2p and str(ID) of py-libp2p write it. A peer
ID can also be written as a CIDv1. canonical_peer_id() turns that form
into base58 and rejects every other text, so that no pin hides under a
second spelling.

tests/vectors/peer_ids.json is the shared list of cases.
"""

from __future__ import annotations

import base64
import binascii
from typing import Optional

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"
_BASE32 = "abcdefghijklmnopqrstuvwxyz234567"

# Multihash codes. A public key of at most 42 bytes is stored whole
# (identity); a longer one is hashed.
_IDENTITY = 0x00
_SHA2_256 = 0x12
_MAX_INLINE_KEY = 42
# CIDv1 and the multicodec of a libp2p public key.
_CID_V1 = 0x01
_LIBP2P_KEY = 0x72
# Longer than every form of every peer ID.
_MAX_TEXT = 128


def _decode_positional(text: str, alphabet: str) -> Optional[bytes]:
    """base58btc or base36: each leading zero digit is one zero byte."""
    number = 0
    for character in text:
        digit = alphabet.find(character)
        if digit < 0:
            return None
        number = number * len(alphabet) + digit
    zeros = len(text) - len(text.lstrip(alphabet[0]))
    return bytes(zeros) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def _encode_base58(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    digits = []
    while number:
        number, digit = divmod(number, 58)
        digits.append(_BASE58[digit])
    zeros = len(data) - len(data.lstrip(b"\x00"))
    return _BASE58[0] * zeros + "".join(reversed(digits))


def _decode_base32(text: str) -> Optional[bytes]:
    """RFC 4648 base32 in lower case without padding, as multibase 'b'."""
    if any(character not in _BASE32 for character in text):
        return None
    try:
        data = base64.b32decode(text.upper() + "=" * (-len(text) % 8))
    except binascii.Error:
        return None
    # Unused bits of the last character must be zero.
    if base64.b32encode(data).decode("ascii").rstrip("=").lower() != text:
        return None
    return data


def _is_peer_multihash(data: bytes) -> bool:
    if len(data) < 3 or data[1] != len(data) - 2:
        return False
    if data[0] == _IDENTITY:
        return data[1] <= _MAX_INLINE_KEY
    return data[0] == _SHA2_256 and data[1] == 32


def _multihash(text: str) -> Optional[bytes]:
    if not 0 < len(text) <= _MAX_TEXT:
        return None
    if text[0] in "1Q":
        data = _decode_positional(text, _BASE58)
    else:
        if text[0] == "b":
            cid = _decode_base32(text[1:])
        elif text[0] == "k":
            cid = _decode_positional(text[1:], _BASE36)
        else:
            return None
        if cid is None or cid[:2] != bytes((_CID_V1, _LIBP2P_KEY)):
            return None
        data = cid[2:]
    if data is None or not _is_peer_multihash(data):
        return None
    return data


def canonical_peer_id(text: str) -> str:
    """Return the base58 form of a peer ID written as text.

    Accepts base58 (``12D3KooW...``, ``16Uiu2...``, ``Qm...``) and the
    CIDv1 form with the libp2p-key codec in base32 (``bafz...``) or base36
    (``k51...``). Raises ValueError for any other text, and TypeError for
    a value that is not a str.
    """
    if not isinstance(text, str):
        raise TypeError(f"peer_id must be a str, got {type(text).__name__}")
    multihash = _multihash(text)
    if multihash is None:
        raise ValueError(f"not a peer ID: {text[:80]!r}")
    return _encode_base58(multihash)
