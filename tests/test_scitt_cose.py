"""Tests for SCITT PR-3: deterministic CBOR, COSE_Sign1, RFC 9942 vdp receipts, and PACMI bridge."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from continuity_receipt import keys, pacmi, scitt_cose, strict_json, verify

VECTORS = ROOT / "vectors"
SCITT_VECTORS = VECTORS / "scitt"


class TestDeterministicCbor(unittest.TestCase):
    def test_roundtrip_and_canonical_map_ordering(self):
        # Integer keys: 1 (0x01), 15 (0x0f), -1 (0x20), -8 (0x27)
        encoded = scitt_cose.cbor_encode({-8: "a", 15: "b", 1: "c", -1: "d"})
        # Sorted by encoded key bytes: 0x01 < 0x0f < 0x20 < 0x27
        decoded = scitt_cose.cbor_decode(encoded)
        self.assertEqual(list(decoded.keys()), [1, 15, -1, -8])
        self.assertEqual(decoded, {1: "c", 15: "b", -1: "d", -8: "a"})

    def test_rejects_non_minimal_integer(self):
        # 0x18 0x05 encodes 5 in 2 bytes instead of 1 byte (0x05)
        with self.assertRaises(scitt_cose.CborError):
            scitt_cose.cbor_decode(b"\x18\x05")

    def test_rejects_unsorted_and_duplicate_map_keys(self):
        # Map {2: 1, 1: 1} -> unsorted
        with self.assertRaises(scitt_cose.CborError):
            scitt_cose.cbor_decode(b"\xa2\x02\x01\x01\x01")
        # Map {1: 1, 1: 2} -> duplicate
        with self.assertRaises(scitt_cose.CborError):
            scitt_cose.cbor_decode(b"\xa2\x01\x01\x01\x02")

    def test_rejects_trailing_bytes(self):
        with self.assertRaises(scitt_cose.CborError):
            scitt_cose.cbor_decode(b"\x01\x00")


class TestScittVectorsAndBridge(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((SCITT_VECTORS / "manifest.json").read_text(encoding="utf-8"))
        self.bundle = strict_json.loads((VECTORS / "01_happy_minimal.json").read_text(encoding="utf-8"))

    def test_shared_scitt_vectors(self):
        ts_did = self.manifest["ts_did"]
        issuer_did = self.manifest["issuer_did"]
        for entry in self.manifest["vectors"]:
            raw = (SCITT_VECTORS / entry["file"]).read_bytes()
            if entry["kind"] == "statement":
                res = scitt_cose.verify_cose_sign1_statement(
                    raw, expected_issuer_did=issuer_did if entry["expected_valid"] else None
                )
            else:
                stmt_raw = (SCITT_VECTORS / entry["statement"]).read_bytes()
                res = scitt_cose.verify_scitt_receipt(raw, stmt_raw, ts_did)
            self.assertEqual(res.valid, entry["expected_valid"], f"{entry['file']}: {res.errors}")
            if entry["expected_alg"] is not None if "expected_alg" in entry else False:
                self.assertEqual(res.alg, entry["expected_alg"])
            if entry["expected_error"] is None:
                self.assertEqual(res.errors, [])
            else:
                self.assertEqual(res.errors, [entry["expected_error"]], entry["file"])
            if "tree_size" in entry and entry["expected_valid"]:
                self.assertEqual(res.tree_size, entry["tree_size"])
                self.assertEqual(res.leaf_index, entry["leaf_index"])
                self.assertIsNotNone(res.merkle_root)
                self.assertTrue(res.merkle_root.startswith("sha256:"))

    def test_scitt_anchor_type_accepted(self):
        self.assertIn("scitt", verify.ANCHOR_TYPES)

    def test_pacmi_truthful_scitt_bridge(self):
        # Default without COSE artifacts stays False
        r_default = pacmi.evaluate_pacmi(self.bundle)
        self.assertFalse(r_default.scitt_rfc9943_cose_compliant)
        self.assertFalse(r_default.scitt_envelope_compliant)

        stmt_valid = (SCITT_VECTORS / "01_statement_valid.cbor").read_bytes()
        rcpt_valid = (SCITT_VECTORS / "03_receipt_valid_multi.cbor").read_bytes()
        rcpt_bad = (SCITT_VECTORS / "04_receipt_tampered_path.cbor").read_bytes()
        ts_did = self.manifest["ts_did"]

        # Valid statement + valid receipt matching bundle receipt 0 -> True!
        r_valid = pacmi.evaluate_pacmi(
            self.bundle,
            scitt_statement_cose=stmt_valid,
            scitt_receipt_cose=rcpt_valid,
            scitt_ts_pubkey_did=ts_did,
        )
        self.assertTrue(r_valid.scitt_rfc9943_cose_compliant)
        self.assertTrue(r_valid.scitt_envelope_compliant)
        self.assertIn("COMPLIANT (COSE_Sign1 + RFC 9942 vdp verified)", pacmi.format_report_cli(r_valid))

        # Tampered proof -> False!
        r_tampered = pacmi.evaluate_pacmi(
            self.bundle,
            scitt_statement_cose=stmt_valid,
            scitt_receipt_cose=rcpt_bad,
            scitt_ts_pubkey_did=ts_did,
        )
        self.assertFalse(r_tampered.scitt_rfc9943_cose_compliant)
        self.assertFalse(r_tampered.scitt_envelope_compliant)

        # Wrong TS key -> False!
        other_did, _ = keys.generate(keys.deterministic_seed("scitt-pr3-wrong-ts"))
        r_wrong_ts = pacmi.evaluate_pacmi(
            self.bundle,
            scitt_statement_cose=stmt_valid,
            scitt_receipt_cose=rcpt_valid,
            scitt_ts_pubkey_did=other_did,
        )
        self.assertFalse(r_wrong_ts.scitt_rfc9943_cose_compliant)
        self.assertFalse(r_wrong_ts.scitt_envelope_compliant)

        # Unrelated bundle (statement doesn't match any receipt or bundle digest) -> False!
        other_bundle = strict_json.loads((VECTORS / "02_happy_full.json").read_text(encoding="utf-8"))
        r_mismatch = pacmi.evaluate_pacmi(
            other_bundle,
            scitt_statement_cose=stmt_valid,
            scitt_receipt_cose=rcpt_valid,
            scitt_ts_pubkey_did=ts_did,
        )
        self.assertFalse(r_mismatch.scitt_rfc9943_cose_compliant)
        self.assertFalse(r_mismatch.scitt_envelope_compliant)


if __name__ == "__main__":
    unittest.main()
