"""The key exchange group of a py-libp2p /tls/1.0.0 session.

Python 3.15 added ssl.SSLObject.group(), which returns OpenSSL's name of the
group that the handshake used. Older versions of Python, and builds against
OpenSSL before 3.2, cannot report it. This module finds the SSLObject of a
py-libp2p secure connection and maps the name to the IANA codepoint, which is
the PICR suite id.

It reads one private attribute of py-libp2p (TLSStreamReadWriter._ssl_socket)
and needs no libp2p import.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple

from picr import SuiteId, group

# The names of the shared table tests/vectors/guard_mapping.json.
TLS_GROUP_NAME_TO_SUITE: Mapping[str, SuiteId] = MappingProxyType(
    {
        "secp256r1": group.SECP256R1,
        "prime256v1": group.SECP256R1,
        "secp384r1": group.SECP384R1,
        "secp521r1": group.SECP521R1,
        "x25519": group.X25519,
        "X25519": group.X25519,
        "x448": group.X448,
        "X448": group.X448,
        "brainpoolP256r1tls13": 0x001F,
        "brainpoolP384r1tls13": 0x0020,
        "brainpoolP512r1tls13": 0x0021,
        "curveSM2": 0x0029,
        "ffdhe2048": 0x0100,
        "ffdhe3072": 0x0101,
        "ffdhe4096": 0x0102,
        "ffdhe6144": 0x0103,
        "ffdhe8192": 0x0104,
        "MLKEM512": group.MLKEM512,
        "mlkem512": group.MLKEM512,
        "MLKEM768": group.MLKEM768,
        "mlkem768": group.MLKEM768,
        "MLKEM1024": group.MLKEM1024,
        "mlkem1024": group.MLKEM1024,
        "SecP256r1MLKEM512": group.SECP256R1_MLKEM512,
        "secp256r1MLKEM512": group.SECP256R1_MLKEM512,
        "secp256r1mlkem512": group.SECP256R1_MLKEM512,
        "MLKEM512X25519": group.MLKEM512_X25519,
        "mlkem512x25519": group.MLKEM512_X25519,
        "SecP256r1MLKEM768": group.SECP256R1_MLKEM768,
        "secp256r1MLKEM768": group.SECP256R1_MLKEM768,
        "secp256r1mlkem768": group.SECP256R1_MLKEM768,
        "X25519MLKEM768": group.X25519_MLKEM768,
        "x25519mlkem768": group.X25519_MLKEM768,
        "SecP384r1MLKEM1024": group.SECP384R1_MLKEM1024,
        "secp384r1MLKEM1024": group.SECP384R1_MLKEM1024,
        "secp384r1mlkem1024": group.SECP384R1_MLKEM1024,
        "curveSM2MLKEM768": group.CURVESM2_MLKEM768,
        "curvesm2mlkem768": group.CURVESM2_MLKEM768,
        "MLKEM1024X448": group.MLKEM1024_X448,
        "mlkem1024x448": group.MLKEM1024_X448,
    }
)


def _ssl_object(secure_conn: Any) -> Any:
    """The ssl.SSLObject behind a SecureSession of py-libp2p's TLS transport."""
    reader_writer = getattr(secure_conn, "conn", None)
    stream = getattr(reader_writer, "stream_writer", None)
    return getattr(stream, "_ssl_socket", None)


def negotiated_tls_group(secure_conn: Any) -> Tuple[bool, Optional[SuiteId]]:
    """What the TLS library reports about the group of this session.

    (False, None) means that it cannot report one, so the session is
    unobservable. (True, None) means that it answered, but with a name that
    PICR does not know or with no group at all, as after a handshake with
    only a pre-shared key. That is an unknown suite, level 0. The peer
    chooses the group, so it must not be able to escape its pin with a rare
    one.
    """
    read_name = getattr(_ssl_object(secure_conn), "group", None)
    if not callable(read_name):
        return False, None
    try:
        name = read_name()
    except Exception:
        # NotImplementedError when Python was built with OpenSSL before 3.2.
        return False, None
    return True, TLS_GROUP_NAME_TO_SUITE.get(name)
