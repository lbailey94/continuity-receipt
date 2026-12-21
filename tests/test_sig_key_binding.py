"""Regression tests for sig.key == issuer.id binding in verify_bundle."""
from __future__ import annotations

import copy
from pathlib import Path
import unittest

from continuity_receipt import strict_json
from continuity_receipt.verify import verify_bundle

VECTORS_DIR = Path(__file__).resolve().parents[1] / "vectors"


class TestSigKeyBinding(unittest.TestCase):
    def setUp(self):
        with open(VECTORS_DIR / "01_happy_minimal.json", "r", encoding="utf-8") as f:
            self.happy_bundle = strict_json.loads(f.read())

    def test_valid_sig_key_matches_issuer_id(self):
        res = verify_bundle(self.happy_bundle)
        self.assertEqual(res.errors, [])
        self.assertNotEqual(res.verdict, "UNTRUSTED")

    def test_mismatched_sig_key_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["receipts"][0]["sig"]["key"] = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertTrue(
            any(e.get("code") == "bad_signature" and "sig.key" in e.get("detail", "") for e in res.errors),
            f"Expected bad_signature sig.key mismatch error, got: {res.errors}",
        )

    def test_missing_sig_key_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        del bundle["receipts"][0]["sig"]["key"]
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertTrue(
            any(e.get("code") == "bad_signature" and "sig.key" in e.get("detail", "") for e in res.errors),
            f"Expected bad_signature sig.key mismatch error, got: {res.errors}",
        )

    def test_non_string_sig_key_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["receipts"][0]["sig"]["key"] = 12345
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertTrue(
            any(e.get("code") == "bad_signature" and "sig.key" in e.get("detail", "") for e in res.errors),
            f"Expected bad_signature sig.key mismatch error, got: {res.errors}",
        )


if __name__ == "__main__":
    unittest.main()
