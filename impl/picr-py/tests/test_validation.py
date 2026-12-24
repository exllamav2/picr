"""Runtime validation of domains Rust enforces with fixed width types."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import picr
from picr._validation import USIZE_MAX

U8_MAX = 0xFF
U16_MAX = 0xFFFF
U64_MAX = 0xFFFF_FFFF_FFFF_FFFF

CLASSICAL = 0x001D
HYBRID = 0x11EC


def registry() -> picr.SuiteRegistry:
    return picr.SuiteRegistry(
        [
            (CLASSICAL, picr.SuiteInfo.classical()),
            (HYBRID, picr.SuiteInfo.hybrid(3)),
        ]
    )


def proof(suite: int = HYBRID) -> picr.VerifiedBinding:
    offer = picr.Offer.new(0, [suite])
    return picr.verify_binding(offer, offer, suite, picr.SuiteRegistry.standard())


def session(time: int = 0, suite: int = HYBRID) -> picr.Session:
    return picr.Session.bound(time, proof(suite))


class PinPolicyValidationTests(unittest.TestCase):
    def test_out_of_range_errors_keep_large_integers_without_formatting_them(self) -> None:
        huge = 1 << 20000
        for name in ("global_min_pq_level", "max_age", "capacity"):
            with self.subTest(name=name):
                with self.assertRaises(picr.ConfigIntegerOutOfRangeError) as cm:
                    picr.PinPolicy(**{name: huge}).validate()
                self.assertIs(cm.exception.value, huge)
                self.assertLess(len(str(cm.exception)), 256)
        store = picr.PinStore(picr.PinPolicy())
        with self.assertRaises(picr.ConfigIntegerOutOfRangeError) as cm:
            store.set_static_pin("p", huge)
        self.assertIs(cm.exception.value, huge)

    def test_invalid_action_does_not_format_caller_objects(self) -> None:
        class ActionLike:
            def __repr__(self):
                raise AssertionError("unexpected repr")

        bad = ActionLike()
        with self.assertRaises(picr.InvalidActionError) as cm:
            picr.PinPolicy(on_weakened=bad)
        self.assertIs(cm.exception.value, bad)

    def test_integer_fields_reject_non_integers_and_bools(self) -> None:
        for field in ("global_min_pq_level", "max_age", "capacity"):
            for bad in (1.5, "1", None, True, False):
                with self.subTest(field=field, value=bad):
                    policy = picr.PinPolicy(**{field: bad})
                    with self.assertRaises(picr.InvalidConfigIntegerTypeError) as cm:
                        policy.validate()
                    self.assertIsInstance(cm.exception, picr.ConfigError)
                    self.assertIsInstance(cm.exception, TypeError)
                    self.assertEqual(cm.exception.field, field)

    def test_integer_fields_reject_values_outside_fixed_width_domains(self) -> None:
        cases = [
            ("global_min_pq_level", -1),
            ("global_min_pq_level", U8_MAX + 1),
            ("max_age", -1),
            ("max_age", U64_MAX + 1),
            ("capacity", -1),
            ("capacity", USIZE_MAX + 1),
        ]
        for field, bad in cases:
            with self.subTest(field=field, value=bad):
                policy = picr.PinPolicy(**{field: bad})
                with self.assertRaises(picr.ConfigIntegerOutOfRangeError) as cm:
                    policy.validate()
                self.assertIsInstance(cm.exception, picr.ConfigError)
                self.assertIsInstance(cm.exception, ValueError)
                self.assertEqual(cm.exception.field, field)

    def test_integer_fields_accept_fixed_width_boundaries(self) -> None:
        picr.PinPolicy(
            global_min_pq_level=0,
            max_age=1,
            capacity=1,
        ).validate()
        picr.PinPolicy(
            global_min_pq_level=picr.MAX_PQ_LEVEL,
            max_age=U64_MAX,
            capacity=USIZE_MAX,
        ).validate()

    def test_config_errors_say_what_is_wrong(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        big, bigger = 1 << 127, 1 << 128
        u64, usize = f"u64 range 0 to {U64_MAX}", f"usize range 0 to {USIZE_MAX}"
        for fields, text, attributes in (
            (
                {"max_age": 1.5},
                f"max_age must be an integer in the {u64}, got float",
                {"field": "max_age", "value": 1.5, "maximum": U64_MAX, "type_name": "u64"},
            ),
            (
                {"global_min_pq_level": 256},
                "global_min_pq_level must be in the u8 range 0 to 255, got 256",
                {"field": "global_min_pq_level", "value": 256, "maximum": 255, "type_name": "u8"},
            ),
            ({"capacity": -1}, f"capacity must be in the {usize}, got -1", {}),
            # A number with more than 128 bits is not written out.
            ({"max_age": big}, f"max_age must be in the {u64}, got {big}", {}),
            ({"max_age": bigger}, f"max_age must be in the {u64}, got a 129-bit integer", {}),
            ({"global_min_pq_level": 6}, "global_min_pq_level 6 above 5", {"level": 6}),
            ({"max_age": 0}, "max_age must be above zero", {}),
            ({"capacity": 0}, "capacity must be above zero", {}),
            (
                {"on_weakened": "Log"},
                "on_weakened must be an Action member, got str",
                {"field": "on_weakened", "value": "Log"},
            ),
            (None, "static pin level 6 above 5", {"level": 6}),
        ):
            with self.subTest(text=text):
                with self.assertRaises(picr.ConfigError) as cm:
                    if fields is None:
                        store.set_static_pin("peer", 6)
                    else:
                        picr.PinPolicy(**fields).validate()
                self.assertEqual(str(cm.exception), text)
                for name, value in attributes.items():
                    self.assertEqual(getattr(cm.exception, name), value)

    def test_semantic_config_errors_still_apply(self) -> None:
        for level in (picr.MAX_PQ_LEVEL + 1, U8_MAX):
            with self.subTest(level=level):
                with self.assertRaises(picr.GlobalMinAboveMaxError):
                    picr.PinPolicy(global_min_pq_level=level).validate()
        with self.assertRaises(picr.ZeroMaxAgeError):
            picr.PinPolicy(max_age=0).validate()
        with self.assertRaises(picr.ZeroCapacityError):
            picr.PinPolicy(capacity=0).validate()

    def test_action_fields_reject_non_action_members(self) -> None:
        for field in ("on_weakened", "on_binding_lost", "on_unknown_suite"):
            for bad in ("Log", "Refuse", 0, 1, None, True, False):
                with self.subTest(field=field, value=bad):
                    with self.assertRaises(picr.InvalidActionError) as cm:
                        picr.PinPolicy(**{field: bad})
                    self.assertIsInstance(cm.exception, picr.ConfigError)
                    self.assertIsInstance(cm.exception, TypeError)
                    self.assertEqual(cm.exception.field, field)

                    policy = picr.PinPolicy()
                    setattr(policy, field, bad)
                    with self.assertRaises(picr.InvalidActionError):
                        policy.validate()

    def test_action_fields_accept_action_members(self) -> None:
        picr.PinPolicy(
            on_weakened=picr.Action.Refuse,
            on_binding_lost=picr.Action.Log,
            on_unknown_suite=picr.Action.Refuse,
        ).validate()

    def test_store_copies_policy_at_construction(self) -> None:
        policy = picr.PinPolicy(max_age=100)
        store = picr.PinStore(policy)
        policy.max_age = -1

        self.assertEqual(store.policy().max_age, 100)
        store.observe("peer", session(time=10), registry())
        self.assertIsNotNone(store.pin("peer", 10))

    def test_policy_accessor_returns_a_copy(self) -> None:
        store = picr.PinStore(picr.PinPolicy(max_age=100))
        exposed = store.policy()
        exposed.max_age = -1

        self.assertEqual(store.policy().max_age, 100)
        store.observe("peer", session(time=10), registry())
        self.assertIsNotNone(store.pin("peer", 10))

    def test_static_pin_rejects_non_integers_and_bools(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(picr.InvalidConfigIntegerTypeError):
                    store.set_static_pin("peer", bad)

    def test_static_pin_rejects_levels_outside_u8(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (-1, U8_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(picr.ConfigIntegerOutOfRangeError):
                    store.set_static_pin("peer", bad)

    def test_static_pin_keeps_semantic_bound(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        with self.assertRaises(picr.StaticPinAboveMaxError):
            store.set_static_pin("peer", picr.MAX_PQ_LEVEL + 1)
        store.set_static_pin("peer", picr.MAX_PQ_LEVEL)


class OfferValidationTests(unittest.TestCase):
    def test_decode_checks_input_size_before_copying(self) -> None:
        class Oversized(bytearray):
            def __bytes__(self):
                raise AssertionError("copied oversized input")

        buf = Oversized(4096)
        for count, error in [(64, picr.OfferTrailingBytesError), (65, picr.OfferTooManySuitesError)]:
            buf[3] = count
            buf[6] = count
            for view in (buf, memoryview(buf), memoryview(buf)[::2]):
                with self.assertRaises(error):
                    picr.Offer.decode(view)
        encoded = bytes.fromhex("00020001001d")
        interleaved = bytearray(len(encoded) * 2)
        interleaved[::2] = encoded
        self.assertEqual(picr.Offer.decode(memoryview(interleaved)[::2]).encode(), encoded)

    def test_min_pq_level_rejects_non_integers_and_bools(self) -> None:
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.Offer.new(bad, [CLASSICAL]).validate()

    def test_min_pq_level_rejects_values_outside_u8(self) -> None:
        for bad in (-1, U8_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.Offer.new(bad, [CLASSICAL]).validate()

    def test_min_pq_level_keeps_semantic_bound(self) -> None:
        for level in (picr.MAX_PQ_LEVEL + 1, U8_MAX):
            with self.subTest(level=level):
                with self.assertRaises(picr.OfferMinPqLevelOutOfRangeError):
                    picr.Offer.new(level, [CLASSICAL]).validate()
        picr.Offer.new(picr.MAX_PQ_LEVEL, [CLASSICAL]).validate()

    def test_suite_ids_reject_non_integers_and_bools(self) -> None:
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.Offer.new(0, [bad]).validate()

    def test_suite_ids_reject_values_outside_u16(self) -> None:
        for bad in (-1, U16_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.Offer.new(0, [bad]).validate()

    def test_suite_ids_accept_u16_boundaries(self) -> None:
        offer = picr.Offer.new(0, [0, U16_MAX])
        offer.validate()
        self.assertEqual(offer.encode().hex(), "000200020000ffff")

    def test_picr_version_rejects_non_integers_and_bools(self) -> None:
        for bad in (2.0, "2", None, True, False):
            with self.subTest(value=bad):
                offer = picr.Offer(
                    picr_version=bad,
                    min_pq_level=0,
                    suites=[CLASSICAL],
                )
                with self.assertRaises(TypeError):
                    offer.validate()

    def test_picr_version_rejects_values_outside_u16(self) -> None:
        for bad in (-1, U16_MAX + 1):
            with self.subTest(value=bad):
                offer = picr.Offer(
                    picr_version=bad,
                    min_pq_level=0,
                    suites=[CLASSICAL],
                )
                with self.assertRaises(ValueError):
                    offer.validate()

    def test_picr_version_keeps_unsupported_version_error(self) -> None:
        offer = picr.Offer(
            picr_version=picr.PICR_VERSION + 1,
            min_pq_level=0,
            suites=[CLASSICAL],
        )
        with self.assertRaises(picr.OfferUnsupportedVersionError):
            offer.validate()

    def test_valid_encoding_is_byte_identical(self) -> None:
        offer = picr.Offer.new(5, [U16_MAX, HYBRID])
        encoded = offer.encode()
        self.assertEqual(encoded.hex(), "00020502ffff11ec")
        self.assertEqual(picr.Offer.decode(encoded), offer)

    def test_decode_rejects_non_bytes_like_input(self) -> None:
        # bytes(4) would be four zero bytes, so ints must not be coerced.
        for bad in (4, 5, "0002", None, [0, 2, 0, 0]):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.Offer.decode(bad)

    def test_decode_accepts_bytes_like_input(self) -> None:
        offer = picr.Offer.new(0, [HYBRID])
        encoded = offer.encode()
        for buf in (encoded, bytearray(encoded), memoryview(encoded)):
            with self.subTest(kind=type(buf).__name__):
                self.assertEqual(picr.Offer.decode(buf), offer)


class SuiteRegistryValidationTests(unittest.TestCase):
    def test_constructor_rejects_non_integer_and_bool_suite_ids(self) -> None:
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.SuiteRegistry([(bad, picr.SuiteInfo.classical())])

    def test_constructor_rejects_suite_ids_outside_u16(self) -> None:
        for bad in (-1, U16_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.SuiteRegistry([(bad, picr.SuiteInfo.classical())])

    def test_constructor_accepts_suite_id_boundaries(self) -> None:
        reg = picr.SuiteRegistry(
            [
                (0, picr.SuiteInfo.classical()),
                (U16_MAX, picr.SuiteInfo.pq_only(5)),
            ]
        )
        self.assertEqual(reg.pq_level(0), 0)
        self.assertEqual(reg.pq_level(U16_MAX), 5)

    def test_constructor_rejects_non_suite_info_values(self) -> None:
        with self.assertRaises(TypeError):
            picr.SuiteRegistry([(CLASSICAL, object())])

    def test_constructor_rejects_non_bool_is_hybrid(self) -> None:
        for bad in (1, 0, "yes", None):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.SuiteRegistry([(CLASSICAL, picr.SuiteInfo(1, bad))])

    def test_constructor_rejects_non_integer_and_bool_pq_levels(self) -> None:
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.SuiteRegistry([(CLASSICAL, picr.SuiteInfo.hybrid(bad))])

    def test_constructor_rejects_pq_levels_outside_u8(self) -> None:
        for bad in (-1, U8_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.SuiteRegistry([(CLASSICAL, picr.SuiteInfo.hybrid(bad))])

    def test_constructor_keeps_level_above_max_error(self) -> None:
        for level in (picr.MAX_PQ_LEVEL + 1, U8_MAX):
            with self.subTest(level=level):
                with self.assertRaises(picr.RegistryLevelAboveMaxError):
                    picr.SuiteRegistry(
                        [(CLASSICAL, picr.SuiteInfo.hybrid(level))]
                    )

    def test_lookup_rejects_non_integer_and_bool_suite_ids(self) -> None:
        reg = registry()
        for method in (reg.get, reg.pq_level):
            for bad in (1.5, "1", None, True, False):
                with self.subTest(method=method.__name__, value=bad):
                    with self.assertRaises(TypeError):
                        method(bad)
        for bad in (1.5, "1", None, True, False):
            with self.subTest(method="check_own_offer", value=bad):
                with self.assertRaises(TypeError):
                    reg.check_own_offer([bad])

    def test_lookup_rejects_suite_ids_outside_u16(self) -> None:
        reg = registry()
        for method in (reg.get, reg.pq_level):
            for bad in (-1, U16_MAX + 1):
                with self.subTest(method=method.__name__, value=bad):
                    with self.assertRaises(ValueError):
                        method(bad)
        for bad in (-1, U16_MAX + 1):
            with self.subTest(method="check_own_offer", value=bad):
                with self.assertRaises(ValueError):
                    reg.check_own_offer([bad])

    def test_unknown_valid_u16_suite_is_no_input_error(self) -> None:
        reg = registry()
        self.assertIsNone(reg.get(U16_MAX))
        self.assertIsNone(reg.pq_level(U16_MAX))
        with self.assertRaises(picr.UnknownSuiteError) as cm:
            reg.check_own_offer([U16_MAX])
        self.assertEqual(cm.exception.suite, U16_MAX)


class NegoValidationTests(unittest.TestCase):
    def test_verify_rejects_non_integer_and_bool_actual_suite(self) -> None:
        reg = registry()
        offer = picr.Offer.new(0, [HYBRID])
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.verify(offer, offer, bad, reg)

    def test_verify_rejects_actual_suite_outside_u16(self) -> None:
        reg = registry()
        offer = picr.Offer.new(0, [HYBRID])
        for bad in (-1, U16_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.verify(offer, offer, bad, reg)

    def test_verify_as_rejects_invalid_role(self) -> None:
        # Review 4 F1: a non Role used to fall through to the responder
        # branch, accepting the responder preferred classical suite.
        reg = registry()
        local = picr.Offer.new(0, [HYBRID, CLASSICAL])
        remote = picr.Offer.new(0, [CLASSICAL, HYBRID])
        with self.assertRaises(picr.MismatchError):
            picr.verify_as(picr.Role.Initiator, local, remote, CLASSICAL, reg)
        for bad in ("initiator", "Initiator", None, 0, 1, True):
            with self.subTest(role=bad):
                with self.assertRaises(TypeError):
                    picr.verify_as(bad, local, remote, CLASSICAL, reg)

    def test_verify_as_rejects_invalid_actual_suite(self) -> None:
        reg = registry()
        offer = picr.Offer.new(0, [HYBRID])
        for bad in (True, -1, U16_MAX + 1, "1"):
            with self.subTest(value=bad):
                with self.assertRaises((TypeError, ValueError)):
                    picr.verify_as(
                        picr.Role.Initiator, offer, offer, bad, reg
                    )

    def test_offer_domain_errors_are_not_wrapped_as_malformed_offers(self) -> None:
        reg = registry()
        invalid = picr.Offer.new(-1, [HYBRID])
        valid = picr.Offer.new(0, [HYBRID])
        with self.assertRaises(ValueError):
            picr.expected(invalid, valid, reg)
        with self.assertRaises(ValueError):
            picr.expected(valid, invalid, reg)

    def test_offer_errors_still_wrap_by_role(self) -> None:
        reg = registry()
        invalid = picr.Offer.new(picr.MAX_PQ_LEVEL + 1, [HYBRID])
        valid = picr.Offer.new(0, [HYBRID])
        with self.assertRaises(picr.InitiatorMalformedError):
            picr.expected(invalid, valid, reg)
        with self.assertRaises(picr.ResponderMalformedError):
            picr.expected(valid, invalid, reg)

    def test_valid_verify_behavior_is_unchanged(self) -> None:
        reg = registry()
        offer = picr.Offer.new(0, [HYBRID, CLASSICAL])
        self.assertEqual(picr.verify(offer, offer, HYBRID, reg), HYBRID)
        self.assertEqual(
            picr.verify_as(
                picr.Role.Responder, offer, offer, HYBRID, reg
            ),
            HYBRID,
        )


class SessionValidationTests(unittest.TestCase):
    def constructors(self, time: object) -> tuple:
        return (
            lambda: picr.Session.bound(time, proof()),
            lambda: picr.Session.unbound(time, HYBRID),
            lambda: picr.Session.unobservable(time),
        )

    def test_a_binding_claim_is_no_proof(self) -> None:
        for bad in (True, False, "yes", 1, 0, None, HYBRID):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.Session.bound(0, bad)

    def test_the_old_fields_are_refused(self) -> None:
        with self.assertRaises(TypeError):
            picr.Session(
                time=0,
                identity_authenticated=True,
                suite=HYBRID,
                binding_verified=True,
            )
        with self.assertRaises(TypeError):
            picr.Session(0, True, HYBRID, False)

    def test_time_rejects_non_integers_and_bools(self) -> None:
        for bad in (1.5, "1", None, True, False):
            for make in self.constructors(bad):
                with self.subTest(value=bad):
                    with self.assertRaises(TypeError):
                        make()

    def test_time_rejects_values_outside_u64(self) -> None:
        for bad in (-1, U64_MAX + 1):
            for make in self.constructors(bad):
                with self.subTest(value=bad):
                    with self.assertRaises(ValueError):
                        make()

    def test_time_accepts_u64_boundaries(self) -> None:
        for time in (0, U64_MAX):
            for make in self.constructors(time):
                make()

    def test_suite_rejects_non_integers_and_bools(self) -> None:
        for bad in (1.5, "1", True, False):
            with self.subTest(value=bad):
                with self.assertRaises(TypeError):
                    picr.Session.unbound(0, bad)

    def test_suite_rejects_values_outside_u16(self) -> None:
        for bad in (-1, U16_MAX + 1):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    picr.Session.unbound(0, bad)

    def test_suite_accepts_none_and_u16_boundaries(self) -> None:
        picr.Session.unbound(0, None)
        picr.Session.unbound(0, 0)
        picr.Session.unbound(0, U16_MAX)


class RestoreValidationTests(unittest.TestCase):
    def test_pin_must_be_a_pin(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        with self.assertRaises(TypeError):
            store.restore("peer", object())

    def test_level_rejects_non_integers_and_bools(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                pin = picr.Pin(level=bad, binding=True, last_refreshed=0)
                with self.assertRaises(TypeError):
                    store.restore("peer", pin)

    def test_level_rejects_values_outside_u8(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (-1, U8_MAX + 1):
            with self.subTest(value=bad):
                pin = picr.Pin(level=bad, binding=True, last_refreshed=0)
                with self.assertRaises(ValueError):
                    store.restore("peer", pin)

    def test_binding_rejects_non_bools(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in ("false", "yes", 1, 0, None):
            with self.subTest(value=bad):
                pin = picr.Pin(level=3, binding=bad, last_refreshed=0)
                with self.assertRaises(TypeError):
                    store.restore("peer", pin)

    def test_last_refreshed_rejects_non_integers_and_bools(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (1.5, "1", None, True, False):
            with self.subTest(value=bad):
                pin = picr.Pin(level=3, binding=True, last_refreshed=bad)
                with self.assertRaises(TypeError):
                    store.restore("peer", pin)

    def test_last_refreshed_rejects_values_outside_u64(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for bad in (-1, U64_MAX + 1):
            with self.subTest(value=bad):
                pin = picr.Pin(level=3, binding=True, last_refreshed=bad)
                with self.assertRaises(ValueError):
                    store.restore("peer", pin)

    def test_valid_domain_impossible_records_still_return_false(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for level in (picr.MAX_PQ_LEVEL + 1, U8_MAX):
            with self.subTest(level=level):
                self.assertFalse(
                    store.restore(
                        f"level-{level}",
                        picr.Pin(level=level, binding=True, last_refreshed=0),
                    )
                )
        self.assertFalse(
            store.restore(
                "empty",
                picr.Pin(level=0, binding=False, last_refreshed=0),
            )
        )

    def test_valid_domain_boundaries_restore(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        pin = picr.Pin(
            level=picr.MAX_PQ_LEVEL,
            binding=False,
            last_refreshed=U64_MAX,
        )
        self.assertTrue(store.restore("peer", pin))
        for now in (0, U64_MAX):
            with self.subTest(now=now):
                self.assertEqual(store.pin("peer", now), pin)


class StoreTimeValidationTests(unittest.TestCase):
    def test_public_time_arguments_reject_invalid_types(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        methods = (
            ("reset", store.reset),
            ("pin", store.pin),
            ("required_pq_level", store.required_pq_level),
            ("binding_expected", store.binding_expected),
        )
        for name, method in methods:
            for bad in (1.5, "1", None, True, False):
                with self.subTest(method=name, value=bad):
                    with self.assertRaises(TypeError):
                        method("peer", bad)

    def test_public_time_arguments_reject_values_outside_u64(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        methods = (
            ("reset", store.reset),
            ("pin", store.pin),
            ("required_pq_level", store.required_pq_level),
            ("binding_expected", store.binding_expected),
        )
        for name, method in methods:
            for bad in (-1, U64_MAX + 1):
                with self.subTest(method=name, value=bad):
                    with self.assertRaises(ValueError):
                        method("peer", bad)

    def test_public_time_arguments_accept_u64_boundaries(self) -> None:
        store = picr.PinStore(picr.PinPolicy())
        for now in (0, U64_MAX):
            store.reset("peer", now)
            store.pin("peer", now)
            store.required_pq_level("peer", now)
            store.binding_expected("peer", now)


if __name__ == "__main__":
    unittest.main()
