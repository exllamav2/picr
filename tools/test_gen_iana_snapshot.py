import contextlib
import hashlib
import io
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_iana_snapshot as gen  # noqa: E402

SAMPLE = (
    "Value,Description,DTLS-OK,Recommended,Reference,Comment\n"
    "0,Reserved,,,[RFC 8447],\n"
    "45-255,Unassigned,,,,\n"
    "4591,MLKEM1024X448,Y,N,[draft-preussmattsson-tls-mlkem1024-x448-01],PQ/T hybrid\n"
)


class ParseTests(unittest.TestCase):
    def test_range_rows_are_skipped(self):
        self.assertEqual([e["value"] for e in gen.parse_csv(SAMPLE)], [0, 4591])

    def test_fields_are_copied(self):
        entry = gen.parse_csv(SAMPLE)[1]
        self.assertEqual(entry["description"], "MLKEM1024X448")
        self.assertEqual(entry["dtls_ok"], "Y")
        self.assertEqual(entry["recommended"], "N")
        self.assertEqual(entry["reference"], "[draft-preussmattsson-tls-mlkem1024-x448-01]")

    def test_snapshot_hashes_csv_bytes(self):
        data = b"\xef\xbb\xbf" + SAMPLE.encode("utf-8")
        snap = gen.build_snapshot(data, gen.CSV_URL, "2026-12-14", "test")
        self.assertEqual(snap["csv_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(len(snap["entries"]), 2)


class CheckTests(unittest.TestCase):
    def test_committed_files_pass(self):
        self.assertEqual(gen.check(), [])

    def test_committed_snapshot_has_mlkem_rows(self):
        values = {e["value"] for e in gen.load_json(gen.SNAPSHOT_PATH)["entries"]
                  if gen.MARKER in e["description"]}
        self.assertTrue(set(range(0x11E9, 0x11F0)) <= values)

    def test_self_test_detects_0x11ef(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gen.self_test()
        self.assertEqual(rc, 0)
        self.assertIn("self-test ok: missing 0x11ef detected", buf.getvalue())

    def test_removed_codepoint_is_the_only_one_reported(self):
        snapshot = gen.load_json(gen.SNAPSHOT_PATH)
        standard = gen.load_json(gen.STANDARD_PATH)
        standard["suites"] = [s for s in standard["suites"] if s["id"] != "0x11ef"]
        missing = gen.find_missing(snapshot, standard)
        self.assertEqual([e["value"] for e in missing], [0x11EF])


if __name__ == "__main__":
    unittest.main()
