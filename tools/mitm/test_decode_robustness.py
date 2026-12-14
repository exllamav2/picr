#!/usr/bin/env python3
"""Conformance and deterministic decode-fuzz tests for the ClientHello rewriter."""

from __future__ import annotations

import ast
import asyncio
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import multistream_strip as mitm

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "tests" / "vectors" / "clienthello.json"
MULTISTREAM_VECTORS = ROOT / "tests" / "vectors" / "multistream_decode.json"
MASK64 = (1 << 64) - 1


class SplitMix64:
    def __init__(self, seed: int):
        self.state = seed & MASK64

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return z ^ (z >> 31)

    def below(self, limit: int) -> int:
        return self.next() % limit


def load_vectors() -> dict:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def valid_hybrid_input() -> bytes:
    vectors = load_vectors()
    for case in vectors["cases"]:
        if case["name"] == "valid_hybrid_x25519_rewrite":
            return bytes.fromhex(case["hex"])
    raise AssertionError("valid_hybrid_x25519_rewrite vector is missing")



CLIENT_HELLO_ERROR_KINDS = {
    "bad_key_share_length",
    "bad_mlkem_key_encoding",
    "duplicate_extension",
    "duplicate_supported_group",
    "duplicate_key_share_group",
    "empty_key_share_entry",
    "empty_supported_groups",
    "extensions_length_mismatch",
    "invalid_cipher_suites_length",
    "invalid_compression_methods_length",
    "invalid_session_id_length",
    "key_share_group_not_advertised",
    "key_share_length_mismatch",
    "key_share_order_mismatch",
    "no_classical_groups_remain",
    "not_client_hello",
    "odd_supported_groups",
    "record_too_large",
    "supported_groups_length_mismatch",
    "trailing_handshake_data",
    "truncated_cipher_suites",
    "truncated_client_hello_prefix",
    "truncated_compression_methods",
    "truncated_extension_body",
    "truncated_extension_header",
    "truncated_extensions_length",
    "truncated_handshake_body",
    "truncated_handshake_header",
    "truncated_key_share",
    "truncated_key_share_entry",
    "truncated_key_share_entry_header",
    "truncated_session_id",
    "truncated_supported_groups",
    "unsupported_legacy_version",
}

MULTISTREAM_ERROR_KINDS = {
    "empty_frame",
    "nonminimal_varint",
    "frame_too_large",
    "truncated_frame",
    "truncated_varint",
    "varint_too_long",
}


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def extension(kind: int, data: bytes) -> bytes:
    return u16(kind) + u16(len(data)) + data


def supported_groups_extension(groups: list[int]) -> bytes:
    body = b"".join(u16(group) for group in groups)
    return extension(0x000A, u16(len(body)) + body)


def key_share_extension(entries: list[tuple[int, bytes]]) -> bytes:
    body = b"".join(u16(group) + u16(len(share)) + share for group, share in entries)
    return extension(0x0033, u16(len(body)) + body)


def synthetic_client_hello(entries: list[tuple[int, bytes]], groups: list[int]) -> bytes:
    extensions = (
        supported_groups_extension(groups)
        + key_share_extension(entries)
        + extension(0x002B, b"\x02\x03\x04")
    )
    body = (
        b"\x03\x03"
        + bytes(range(32))
        + b"\x00"
        + u16(2)
        + u16(0x1301)
        + b"\x01\x00"
        + u16(len(extensions))
        + extensions
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def hex_groups(groups: list[int]) -> list[str]:
    return [f"0x{group:04x}" for group in groups]


def literal_error_kinds(exception_name: str) -> set[str]:
    tree = ast.parse(Path(mitm.__file__).read_text(encoding="utf-8"))
    kinds = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name):
            continue
        is_constructor = node.func.id == exception_name
        is_typed_u16 = exception_name == "ClientHelloError" and node.func.id == "read_u16"
        if not is_constructor and not is_typed_u16:
            continue
        if (
            is_constructor
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            kinds.add(node.args[0].value)
        if (
            is_typed_u16
            and len(node.args) >= 3
            and isinstance(node.args[2], ast.Constant)
            and isinstance(node.args[2].value, str)
        ):
            kinds.add(node.args[2].value)
    return kinds


class ErrorVocabularyTest(unittest.TestCase):
    def test_parser_error_vocabulary_matches_vector_expectations(self) -> None:
        self.assertEqual(literal_error_kinds("ClientHelloError"), CLIENT_HELLO_ERROR_KINDS)
        self.assertEqual(literal_error_kinds("MultistreamDecodeError"), MULTISTREAM_ERROR_KINDS)


class ClientHelloVectorsTest(unittest.TestCase):
    def test_conformance_vectors(self) -> None:
        vectors = load_vectors()
        self.assertEqual(vectors["format"], "picr-clienthello-decode-v1")
        self.assertGreaterEqual(len(vectors["cases"]), 40)
        success_count = 0
        error_count = 0
        vector_error_kinds = set()
        for case in vectors["cases"]:
            with self.subTest(case=case["name"]):
                data = bytes.fromhex(case["hex"])
                expect = case["expect"]
                if "error" in expect:
                    error_count += 1
                    with self.assertRaises(mitm.ClientHelloError) as caught:
                        mitm.rewrite_client_hello(data)
                    self.assertEqual(caught.exception.kind, expect["error"]["kind"])
                    vector_error_kinds.add(caught.exception.kind)
                    continue

                success_count += 1
                result = mitm.rewrite_client_hello(data)
                want = expect["ok"]
                self.assertEqual(result.handshake.hex(), want["rewritten_hex"])
                self.assertEqual(hex_groups(result.supported_groups), want["supported_groups"])
                self.assertEqual(hex_groups(result.kept_groups), want["kept_groups"])
                self.assertEqual(hex_groups(result.key_share_groups), want["key_share_groups"])
                self.assertEqual(
                    hex_groups(result.kept_key_share_groups),
                    want["kept_key_share_groups"],
                )
                self.assertEqual(result.original_len, len(data))
                self.assertEqual(result.rewritten_len, len(result.handshake))
        self.assertEqual(success_count, 5)
        self.assertEqual(error_count, len(vectors["cases"]) - success_count)
        self.assertEqual(vector_error_kinds, CLIENT_HELLO_ERROR_KINDS)

    def test_every_truncated_prefix_is_a_typed_error(self) -> None:
        valid = valid_hybrid_input()
        for length in range(len(valid)):
            with self.subTest(length=length):
                try:
                    mitm.rewrite_client_hello(valid[:length])
                except mitm.ClientHelloError as error:
                    self.assertIn(
                        error.kind,
                        {
                            "truncated_handshake_header",
                            "truncated_handshake_body",
                        },
                    )
                except Exception as error:  # noqa: BLE001 - the test needs the exact type in failure output.
                    self.fail(f"prefix {length} raised non-typed {type(error).__name__}: {error}")
                else:
                    self.fail(f"prefix {length} unexpectedly decoded")

    def test_hybrid_key_share_length_boundaries(self) -> None:
        hybrid = 0x11EC
        x25519 = 0x001D
        for length, accepted in (
            (0, False),
            (1, False),
            (31, False),
            (32, False),
            (1183, False),
            (1184, False),
            (1185, False),
            (1215, False),
            (1216, True),
            (1217, False),
            (4096, False),
            (65500, False),
        ):
            with self.subTest(length=length):
                entries = [(hybrid, bytes(length))]
                if length <= 20000:
                    entries.append((x25519, bytes(32)))
                data = synthetic_client_hello(entries, [hybrid, x25519])
                if length > 20000:
                    with self.assertRaises(mitm.ClientHelloError) as caught:
                        mitm.rewrite_client_hello(data)
                    self.assertEqual(caught.exception.kind, "record_too_large")
                elif accepted:
                    result = mitm.rewrite_client_hello(data)
                    self.assertEqual(result.key_share_groups[0], hybrid)
                else:
                    with self.assertRaises(mitm.ClientHelloError) as caught:
                        mitm.rewrite_client_hello(data)
                    expected = "empty_key_share_entry" if length == 0 else "bad_key_share_length"
                    self.assertEqual(caught.exception.kind, expected)


    def test_known_key_share_size_boundaries(self) -> None:
        x25519 = 0x001D
        for group, exact_size in sorted(mitm.KEY_SHARE_LENGTHS.items()):
            fallback = 0x001E if group == x25519 else x25519
            for length in sorted({max(1, exact_size - 1), exact_size, exact_size + 1}):
                with self.subTest(group=f"0x{group:04x}", length=length):
                    data = synthetic_client_hello([(group, bytes(length))], [group, fallback])
                    if length == exact_size:
                        result = mitm.rewrite_client_hello(data)
                        self.assertIn(group, result.key_share_groups)
                    else:
                        with self.assertRaises(mitm.ClientHelloError) as caught:
                            mitm.rewrite_client_hello(data)
                        self.assertEqual(caught.exception.kind, "bad_key_share_length")

    def test_mlkem_encoding_check_applies_to_every_known_layout(self) -> None:
        x25519 = 0x001D
        for group, (offset, size, parameter_k) in sorted(mitm.MLKEM_KEY_LAYOUTS.items()):
            exact_size = mitm.KEY_SHARE_LENGTHS[group]
            valid_share = bytearray(exact_size)
            self.assertGreaterEqual(len(valid_share), offset + size)
            valid_data = synthetic_client_hello(
                [(group, bytes(valid_share))],
                [group, x25519],
            )
            with self.subTest(group=f"0x{group:04x}", state="canonical-zero-mlkem-encoding"):
                result = mitm.rewrite_client_hello(valid_data)
                self.assertIn(group, result.key_share_groups)

            bad_share = bytearray(valid_share)
            # Encode q=3329 as the first 12-bit coefficient in the ML-KEM
            # segment. FIPS 203's modulus check requires coefficients < q.
            bad_share[offset] = 0x01
            bad_share[offset + 1] = 0x0D
            bad_share[offset + 2] = 0x00
            bad_data = synthetic_client_hello(
                [(group, bytes(bad_share))],
                [group, x25519],
            )
            with self.subTest(group=f"0x{group:04x}", state="coefficient-q"):
                with self.assertRaises(mitm.ClientHelloError) as caught:
                    mitm.rewrite_client_hello(bad_data)
                self.assertEqual(caught.exception.kind, "bad_mlkem_key_encoding")
            self.assertEqual(parameter_k * 384 + 32, size)

    def test_deterministic_decode_fuzz(self) -> None:
        valid = valid_hybrid_input()
        rng = SplitMix64(0x5049435243484C4F)
        cases = 8000
        accepted = 0
        rejected = 0
        mutation_counts: dict[str, int] = {}

        hybrid_marker = valid.index(b"\x11\xec\x04\xc0")
        classical_marker = valid.index(b"\x00\x1d\x00\x20")

        for index in range(cases):
            flavor = index % 10
            data = bytearray(valid)
            if flavor == 0:
                mutation = "random-bytes"
                length = rng.below(384)
                data = bytearray(rng.below(256) for _ in range(length))
            elif flavor == 1:
                mutation = "truncate"
                data = data[: rng.below(len(data))]
            elif flavor == 2:
                mutation = "single-bit-flip"
                data[rng.below(len(data))] ^= 1 << rng.below(8)
            elif flavor == 3:
                mutation = "multi-bit-flip"
                for _ in range(1 + rng.below(8)):
                    data[rng.below(len(data))] ^= 1 << rng.below(8)
            elif flavor == 4:
                mutation = "delete-byte"
                del data[rng.below(len(data))]
            elif flavor == 5:
                mutation = "insert-byte"
                data.insert(rng.below(len(data) + 1), rng.below(256))
            elif flavor == 6:
                mutation = "hybrid-length-corruption"
                choices = (0, 1, 31, 32, 1184, 1215, 1217, 4096, 65535)
                length = choices[rng.below(len(choices))]
                data[hybrid_marker + 2 : hybrid_marker + 4] = length.to_bytes(2, "big")
            elif flavor == 7:
                mutation = "classical-length-corruption"
                choices = (0, 1, 31, 33, 65535)
                length = choices[rng.below(len(choices))]
                data[classical_marker + 2 : classical_marker + 4] = length.to_bytes(2, "big")
            elif flavor == 8:
                mutation = "declared-length-corruption"
                declared = int.from_bytes(data[1:4], "big")
                choices = (0, max(0, declared - 1), declared + 1, 0xFFFFFF)
                data[1:4] = choices[rng.below(len(choices))].to_bytes(3, "big")
            else:
                mutation = "oversized-input"
                oversized = bytearray(data)
                oversized.extend(bytes(16384))
                data = oversized

            mutation_counts[mutation] = mutation_counts.get(mutation, 0) + 1
            try:
                result = mitm.rewrite_client_hello(bytes(data))
            except mitm.ClientHelloError as error:
                rejected += 1
                self.assertIn(error.kind, CLIENT_HELLO_ERROR_KINDS)
                continue
            except Exception as error:  # noqa: BLE001 - the assertion is about never escaping typed errors.
                self.fail(
                    f"case {index} ({mutation}) raised non-typed "
                    f"{type(error).__name__}: {error}"
                )

            accepted += 1
            self.assertLessEqual(len(result.handshake), mitm.MAX_TLS_PLAINTEXT_PAYLOAD)
            try:
                mitm.rewrite_client_hello(result.handshake)
            except mitm.ClientHelloError as error:
                self.fail(
                    f"case {index} ({mutation}) rewrote valid input into invalid output: {error.kind}"
                )

        self.assertEqual(accepted + rejected, cases)
        self.assertGreater(accepted, 0)
        self.assertGreater(rejected, 0)
        self.assertEqual(len(mutation_counts), 10)


async def read_one_frame(data: bytes) -> bytes:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return await mitm.read_frame(reader)


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


class MultistreamDecodeTest(unittest.TestCase):
    def test_conformance_vectors(self) -> None:
        async def run_cases() -> None:
            vectors = json.loads(MULTISTREAM_VECTORS.read_text(encoding="utf-8"))
            self.assertEqual(vectors["format"], "picr-multistream-decode-v1")
            self.assertGreaterEqual(len(vectors["cases"]), 10)
            successes = 0
            errors = 0
            vector_error_kinds = set()
            for case in vectors["cases"]:
                with self.subTest(case=case["name"]):
                    data = bytes.fromhex(case["hex"])
                    expect = case["expect"]
                    if "error" in expect:
                        errors += 1
                        with self.assertRaises(mitm.MultistreamDecodeError) as caught:
                            await read_one_frame(data)
                        self.assertEqual(caught.exception.kind, expect["error"]["kind"])
                        vector_error_kinds.add(caught.exception.kind)
                    else:
                        successes += 1
                        payload = await read_one_frame(data)
                        self.assertEqual(payload.hex(), expect["ok"]["payload_hex"])
            self.assertEqual(successes, 2)
            self.assertEqual(errors, len(vectors["cases"]) - successes)
            self.assertEqual(vector_error_kinds, MULTISTREAM_ERROR_KINDS)

        asyncio.run(run_cases())

    def test_every_noise_frame_prefix_is_typed(self) -> None:
        async def run_cases() -> None:
            frame = encode_varint(7) + b"/noise\n"
            for length in range(len(frame)):
                with self.subTest(length=length):
                    try:
                        await read_one_frame(frame[:length])
                    except mitm.MultistreamDecodeError as error:
                        self.assertIn(error.kind, {"truncated_varint", "truncated_frame"})
                    except Exception as error:  # noqa: BLE001 - exact type is the assertion.
                        self.fail(f"prefix {length} raised non-typed {type(error).__name__}: {error}")
                    else:
                        self.fail(f"prefix {length} unexpectedly decoded")

        asyncio.run(run_cases())

    def test_deterministic_decode_fuzz(self) -> None:
        async def run_cases() -> None:
            rng = SplitMix64(0x504943524D5354)
            valid_noise = encode_varint(7) + b"/noise\n"
            valid_max = encode_varint(mitm.MAX_MULTISTREAM_FRAME) + bytes(
                (index * 37 + 11) & 0xFF for index in range(mitm.MAX_MULTISTREAM_FRAME)
            )
            cases = 4000
            accepted = 0
            rejected = 0
            flavors: set[str] = set()
            for index in range(cases):
                flavor = index % 8
                if flavor == 0:
                    label = "random-short"
                    data = bytes(rng.below(256) for _ in range(rng.below(96)))
                elif flavor == 1:
                    label = "random-large"
                    data = bytes(rng.below(256) for _ in range(3900 + rng.below(400)))
                elif flavor == 2:
                    label = "noise-truncation"
                    data = valid_noise[: rng.below(len(valid_noise))]
                elif flavor == 3:
                    label = "noise-bit-flip"
                    mutated = bytearray(valid_noise)
                    mutated[rng.below(len(mutated))] ^= 1 << rng.below(8)
                    data = bytes(mutated)
                elif flavor == 4:
                    label = "max-truncation"
                    data = valid_max[: rng.below(len(valid_max))]
                elif flavor == 5:
                    label = "max-bit-flip"
                    mutated = bytearray(valid_max)
                    mutated[rng.below(len(mutated))] ^= 1 << rng.below(8)
                    data = bytes(mutated)
                elif flavor == 6:
                    label = "boundary-length"
                    length = (0, 1, 4095, 4096, 4097, 65535, (1 << 63) - 1)[rng.below(7)]
                    data = encode_varint(length) + bytes(rng.below(128))
                else:
                    label = "varint-abuse"
                    data = bytes([0x80 | rng.below(128) for _ in range(1 + rng.below(12))])

                flavors.add(label)
                try:
                    payload = await read_one_frame(data)
                except mitm.MultistreamDecodeError as error:
                    rejected += 1
                    self.assertIn(error.kind, MULTISTREAM_ERROR_KINDS)
                    continue
                except Exception as error:  # noqa: BLE001 - exact type is the assertion.
                    self.fail(f"case {index} ({label}) raised non-typed {type(error).__name__}: {error}")
                accepted += 1
                self.assertLessEqual(len(payload), mitm.MAX_MULTISTREAM_FRAME)

            self.assertEqual(accepted + rejected, cases)
            self.assertGreater(accepted, 0)
            self.assertGreater(rejected, 0)
            self.assertEqual(len(flavors), 8)

        asyncio.run(run_cases())


if __name__ == "__main__":
    unittest.main()
