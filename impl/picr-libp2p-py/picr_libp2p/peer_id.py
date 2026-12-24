"""Compatibility shim. The implementation lives in picr.peer_id, since the
pin-file format keys records by the base58 text of a peer ID and the core
owns that format."""

from picr.peer_id import canonical_peer_id  # noqa: F401
