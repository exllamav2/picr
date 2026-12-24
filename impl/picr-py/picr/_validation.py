"""Runtime checks for values that are fixed width types in Rust."""

from __future__ import annotations

import struct
from typing import TypeGuard

U8_MAX = 0xFF
U16_MAX = 0xFFFF
U64_MAX = 0xFFFF_FFFF_FFFF_FFFF
USIZE_MAX = (1 << (8 * struct.calcsize("P"))) - 1


def is_int(value: object) -> TypeGuard[int]:
    """Whether value is an integer, with bool excluded as in Rust."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_uint(name: str, value: object, maximum: int, type_name: str) -> None:
    if not is_int(value):
        raise TypeError(
            f"{name} must be an integer in the {type_name} range "
            f"0 to {maximum}, got {type(value).__name__}"
        )
    if value < 0 or value > maximum:
        raise ValueError(
            f"{name} must be in the {type_name} range 0 to {maximum}, "
            f"got {value}"
        )


def require_u8(name: str, value: object) -> None:
    require_uint(name, value, U8_MAX, "u8")


def require_u16(name: str, value: object) -> None:
    require_uint(name, value, U16_MAX, "u16")


def require_u64(name: str, value: object) -> None:
    require_uint(name, value, U64_MAX, "u64")


def require_usize(name: str, value: object) -> None:
    require_uint(name, value, USIZE_MAX, "usize")


def require_bool(name: str, value: object) -> None:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
