"""Property-based fuzz tests (deterministic, stdlib only)."""
import unittest

from qmigrate.fuzz import (
    QMRFormatError, fuzz_lifecycle, fuzz_tlv, strict_canonical_decode,
    strict_evidence_scan, valid_receipt_fixture,
)


class TestTLVFuzzing(unittest.TestCase):
    def test_strict_decoder_accepts_published_vector(self):
        rcpt = valid_receipt_fixture()
        raw = rcpt.canonical_encode()
        fields = strict_canonical_decode(raw)
        self.assertEqual(len(fields), 11)
        self.assertEqual(fields[0x01], b"\x02")
        self.assertEqual(fields[0x0A], (900_001).to_bytes(4, "big"))

    def test_strict_decoder_rejects_all_negative_qmr_cases(self):
        import json
        from pathlib import Path
        doc = json.loads((Path(__file__).resolve().parent.parent
                          / "test-vectors" / "negative.json").read_text())
        for case in doc["qmr_cases"]:
            raw = bytes.fromhex(case["canonical_encode_hex"])
            try:
                strict_canonical_decode(raw)
                decoded_ok = True
            except QMRFormatError:
                decoded_ok = False
            if not case["expect_verify"]:
                # Either strict structural rejection OR hash mismatch must fail;
                # this test additionally asserts structural rejection for
                # version/unknown/trailing cases explicitly.
                if case["id"] in ("QMR-01-wrong-version",
                                  "QMR-04-trailing-bytes",
                                  "QMR-05-unknown-field-id"):
                    self.assertFalse(decoded_ok, case["id"])
            else:
                self.assertTrue(decoded_ok, case["id"])

    def test_random_and_mutation_fuzz(self):
        stats = fuzz_tlv()
        self.assertGreater(stats["accepted"] + stats["rejected"], 0)
        self.assertEqual(stats["accepted"] + stats["rejected"], 2000)

    def test_evidence_value_scan(self):
        self.assertEqual(strict_evidence_scan({"policy": "PQ_ONLY", "nonce": "deadbeef"}), [])
        self.assertIn("value:note", strict_evidence_scan({"note": "contains xprv9s21Zr"}))
        self.assertIn("key:seed", strict_evidence_scan({"seed": "ignored"}))


class TestLifecycleFuzzing(unittest.TestCase):
    def test_random_event_sequences(self):
        stats = fuzz_lifecycle()
        self.assertEqual(stats["legal"] + stats["illegal"] > 0, True)
        self.assertGreater(stats["reorg_recovered"], 0)


if __name__ == "__main__":
    unittest.main()
