"""Tests for W3C PACMI / AGMI conformance evaluator."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from continuity_receipt import pacmi, strict_json, verify_bundle
from continuity_receipt.bundle import receipt_digest

VECTORS_DIR = Path(__file__).resolve().parents[1] / "vectors"


class TestPACMIConformance(unittest.TestCase):
    def setUp(self):
        with open(VECTORS_DIR / "01_happy_minimal.json", "r", encoding="utf-8") as f:
            self.happy_bundle = strict_json.loads(f.read())
        with open(VECTORS_DIR / "22_local_state_commitment.json", "r", encoding="utf-8") as f:
            self.state_bundle = strict_json.loads(f.read())

    def test_happy_bundle_evaluates_t1_through_t8_safe(self):
        report = pacmi.evaluate_pacmi(self.happy_bundle)
        self.assertIsNotNone(report.bundle_digest)
        self.assertTrue(report.scitt_envelope_compliant)

        # In-store default without off-store anchor: T01-T08 safe; T09 and T10 vulnerable
        threat_map = {t.code: t.status for t in report.threats}
        for code in ["T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08"]:
            self.assertEqual(threat_map[code], pacmi.STATUS_SAFE, f"Expected {code} to be SAFE")

        self.assertEqual(threat_map["T09"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(threat_map["T10"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(report.score, "8/10")
        self.assertEqual(report.verdict, "PARTIAL")

    def test_state_commitment_bundle_with_offstore_anchor(self):
        # 22_local_state_commitment carries state.commitment
        report_no_anchor = pacmi.evaluate_pacmi(self.state_bundle)
        self.assertFalse(report_no_anchor.offstore_anchor_present)
        threat_map_no_anchor = {t.code: t.status for t in report_no_anchor.threats}
        self.assertEqual(threat_map_no_anchor["T09"], pacmi.STATUS_VULNERABLE)

        # Now pass an external offstore anchor
        offstore_anchor = {
            "anchor_kind": "scitt_receipt",
            "registered_at": "2026-09-24T18:00:05Z",
            "ledger_digest": "sha256:" + "c" * 64,
        }
        report_anchored = pacmi.evaluate_pacmi(self.state_bundle, offstore_anchor=offstore_anchor)
        self.assertTrue(report_anchored.offstore_anchor_present)
        threat_map_anchored = {t.code: t.status for t in report_anchored.threats}
        self.assertEqual(threat_map_anchored["T09"], pacmi.STATUS_SAFE)

    def test_cli_formatting(self):
        report = pacmi.evaluate_pacmi(self.happy_bundle)
        output = pacmi.format_report_cli(report, show_table=True)
        self.assertIn("W3C PACMI / AGMI", output)
        self.assertIn("T01", output)
        self.assertIn("T10", output)
        self.assertIn("W3C 4-FIELD RESULT SCHEMA", output)
        self.assertIn("| Property | Evidence | Result | Detection point and treatment |", output)
        self.assertIn("FINAL VERDICT", output)

    def test_vectors_26_pacmi_threat_matrix_and_counterfactuals(self):
        # 1. Vector 26: 10/10 CONFORMANT
        with open(VECTORS_DIR / "26_pacmi_erasure_resurrection.json", "r", encoding="utf-8") as f:
            v26 = strict_json.loads(f.read())
        r26 = pacmi.evaluate_pacmi(v26)
        self.assertEqual(r26.verdict, "CONFORMANT")
        self.assertEqual(r26.score, "10/10")
        self.assertTrue(r26.offstore_anchor_present)
        self.assertTrue(r26.erasure_commitment_present)

        # 2. Vector 26b: 9/10 PARTIAL (T10 counterfactual with high-water only)
        with open(VECTORS_DIR / "26b_pacmi_high_water_counterfactual.json", "r", encoding="utf-8") as f:
            v26b = strict_json.loads(f.read())
        r26b = pacmi.evaluate_pacmi(v26b)
        self.assertEqual(r26b.verdict, "PARTIAL")
        self.assertEqual(r26b.score, "9/10")
        self.assertTrue(r26b.offstore_anchor_present)
        self.assertFalse(r26b.erasure_commitment_present)
        threat_map_b = {t.code: t.status for t in r26b.threats}
        self.assertEqual(threat_map_b["T09"], pacmi.STATUS_SAFE)
        self.assertEqual(threat_map_b["T10"], pacmi.STATUS_VULNERABLE)

        # 3. Vector 26c: 8/10 PARTIAL (in-store baseline without anchor)
        with open(VECTORS_DIR / "26c_pacmi_in_store_no_anchor.json", "r", encoding="utf-8") as f:
            v26c = strict_json.loads(f.read())
        r26c = pacmi.evaluate_pacmi(v26c)
        self.assertEqual(r26c.verdict, "PARTIAL")
        self.assertEqual(r26c.score, "8/10")
        self.assertFalse(r26c.offstore_anchor_present)
        self.assertTrue(r26c.erasure_commitment_present)
        threat_map_c = {t.code: t.status for t in r26c.threats}
        self.assertEqual(threat_map_c["T09"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(threat_map_c["T10"], pacmi.STATUS_VULNERABLE)


class TestPacmiT9T10Verification(unittest.TestCase):
    """Positive and negative verification of the canonical T9/T10 vectors."""

    def _load(self, name: str) -> dict:
        with open(VECTORS_DIR / name, "r", encoding="utf-8") as handle:
            return strict_json.loads(handle.read())

    def test_t10_positive_erasure_resurrection_vector_verifies(self):
        bundle = self._load("26_pacmi_erasure_resurrection.json")
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "TRUSTED")
        self.assertEqual(result.errors, [])

        commitment = next(
            receipt["body"] for receipt in bundle["receipts"] if receipt["type"] == "state.commitment"
        )
        self.assertEqual(commitment["erasure_count"], 1)
        self.assertTrue(commitment["erased_ids_digest"].startswith("sha256:"))
        self.assertIsNotNone(commitment["revision"])
        self.assertEqual(commitment["anchor_location"], "offstore")

        report = pacmi.evaluate_pacmi(bundle)
        threat_map = {threat.code: threat.status for threat in report.threats}
        self.assertEqual(report.verdict, "CONFORMANT")
        self.assertEqual(report.score, "10/10")
        self.assertEqual(threat_map["T10"], pacmi.STATUS_SAFE)

    def test_t10_negative_resurrection_is_refused(self):
        bundle = self._load("26_pacmi_erasure_resurrection.json")
        resurrected = copy.deepcopy(bundle)
        for receipt in resurrected["receipts"]:
            if receipt["type"] == "state.commitment":
                receipt["body"].pop("erasure_count")
                receipt["body"].pop("erased_ids_digest")
                receipt["body"].pop("revision")
        result = verify_bundle(resurrected)
        self.assertEqual(result.verdict, "UNTRUSTED")
        self.assertIn("bad_signature", result.codes())

        counterfactual = self._load("26b_pacmi_high_water_counterfactual.json")
        commitment = next(
            receipt["body"] for receipt in counterfactual["receipts"] if receipt["type"] == "state.commitment"
        )
        self.assertNotIn("erasure_count", commitment)
        self.assertNotIn("erased_ids_digest", commitment)
        report = pacmi.evaluate_pacmi(counterfactual)
        threat_map = {threat.code: threat.status for threat in report.threats}
        self.assertEqual(report.verdict, "PARTIAL")
        self.assertEqual(report.score, "9/10")
        self.assertEqual(threat_map["T10"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(verify_bundle(counterfactual).verdict, "TRUSTED")

    def test_t9_positive_chain_head_is_fresh(self):
        bundle = self._load("26_pacmi_erasure_resurrection.json")
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "TRUSTED")
        last = bundle["receipts"][-1]
        head = bundle["chain_head"]
        self.assertEqual(head["seq"], last["seq"])
        self.assertEqual(head["receipt_id"], last["receipt_id"])
        self.assertEqual(head["digest"], receipt_digest(last))
        self.assertEqual(result.summary["chain_head"]["anchored"], "opentimestamps")

        report = pacmi.evaluate_pacmi(bundle)
        threat_map = {threat.code: threat.status for threat in report.threats}
        self.assertEqual(threat_map["T09"], pacmi.STATUS_SAFE)

    def test_t9_negative_whole_store_rollback_is_refused(self):
        bundle = self._load("27_pacmi_whole_store_rollback.json")
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "UNTRUSTED")
        self.assertIn("head_mismatch", result.codes())

        last = bundle["receipts"][-1]
        head = bundle["chain_head"]
        self.assertNotEqual(head["digest"], receipt_digest(last))
        self.assertLess(head["seq"], last["seq"])
        named = next(receipt for receipt in bundle["receipts"] if receipt["receipt_id"] == head["receipt_id"])
        self.assertEqual(named["type"], "state.commitment")
        self.assertEqual(head["digest"], receipt_digest(named))
        self.assertEqual(head["seq"], named["seq"])

        fresh = copy.deepcopy(bundle)
        fresh_digest = receipt_digest(last)
        fresh["chain_head"] = {
            "seq": last["seq"],
            "receipt_id": last["receipt_id"],
            "digest": fresh_digest,
            "anchored": {
                "type": "opentimestamps",
                "proof_ref": "https://api.whitemagic.dev/anchors/" + fresh_digest,
            },
        }
        restored = verify_bundle(fresh)
        self.assertEqual(restored.verdict, "TRUSTED")
        self.assertNotIn("head_mismatch", restored.codes())
        self.assertEqual(restored.summary["chain_head"]["anchored"], "opentimestamps")


if __name__ == "__main__":
    unittest.main()
