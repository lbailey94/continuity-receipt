"""Unit and adversarial tests for CPR-Assurance/1.0 dual-actor attribution and signature_meaning."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from continuity_receipt import strict_json
from continuity_receipt.records import ASSURANCE_PROFILE_1_0, SIGNATURE_MEANINGS
from continuity_receipt.verify import verify_bundle

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]
VECTORS_DIR = ROOT / "vectors"
SCHEMA_DIR = ROOT / "schema"

VALID_DIGEST = "sha256:" + "a" * 64
WORKLOAD_KEY = "did:key:z6MkwWorkloadAgent11111111111111111111111111111"
HUMAN_KEY = "did:key:z6MkhHumanReviewer2222222222222222222222222222"


def _make_binding(meaning: str = "approved") -> dict:
    return {
        "workload_actor": {
            "key_id": WORKLOAD_KEY,
            "public_key": "ed25519:workload_pub_abc",
            "binary_digest": VALID_DIGEST,
        },
        "human_authority": {
            "key_id": HUMAN_KEY,
            "public_key": "ed25519:human_pub_xyz",
        },
        "signature_meaning": meaning,
    }


class TestAssuranceProfile(unittest.TestCase):
    def setUp(self):
        with open(VECTORS_DIR / "01_happy_minimal.json", "r", encoding="utf-8") as f:
            self.happy_bundle = strict_json.loads(f.read())

    def test_valid_authority_binding_all_signature_meanings(self):
        for meaning in SIGNATURE_MEANINGS:
            with self.subTest(meaning=meaning):
                bundle = copy.deepcopy(self.happy_bundle)
                bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
                bundle["authority_binding"] = _make_binding(meaning)
                bundle["review_gates"] = [
                    {
                        "gate_id": "gate-1",
                        "human_authority": {"key_id": HUMAN_KEY},
                        "signature_meaning": meaning,
                        "reviewed_at": "2026-01-01T00:00:00Z",
                    }
                ]
                res = verify_bundle(bundle)
                self.assertEqual(res.errors, [], f"unexpected errors for {meaning}: {res.errors}")
                self.assertNotEqual(res.verdict, "UNTRUSTED")

    def test_workload_key_masquerading_as_human_authority_rejected(self):
        for field in ("key_id", "public_key"):
            with self.subTest(field=field):
                bundle = copy.deepcopy(self.happy_bundle)
                bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
                binding = _make_binding("approved")
                binding["human_authority"][field] = binding["workload_actor"][field]
                bundle["authority_binding"] = binding
                res = verify_bundle(bundle)
                self.assertEqual(res.verdict, "UNTRUSTED")
                self.assertIn("authority_agent_mismatch", res.codes())

    def test_cross_field_workload_key_reuse_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
        binding = _make_binding("reviewed")
        binding["human_authority"] = {"key_id": binding["workload_actor"]["public_key"]}
        bundle["authority_binding"] = binding
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("authority_agent_mismatch", res.codes())

    def test_review_gate_reusing_bundle_workload_key_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
        bundle["authority_binding"] = _make_binding("authored")
        bundle["review_gates"] = [
            {
                "gate_id": "gate-spoof",
                "human_authority": {"key_id": WORKLOAD_KEY},
                "signature_meaning": "approved",
            }
        ]
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("authority_agent_mismatch", res.codes())

    def test_invalid_signature_meaning_rejected(self):
        for bad_meaning in ("endorsed", "", None, 42):
            with self.subTest(bad_meaning=bad_meaning):
                bundle = copy.deepcopy(self.happy_bundle)
                bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
                bundle["authority_binding"] = _make_binding("approved")
                bundle["authority_binding"]["signature_meaning"] = bad_meaning
                res = verify_bundle(bundle)
                self.assertEqual(res.verdict, "UNTRUSTED")
                self.assertIn("malformed", res.codes())

    def test_missing_or_invalid_binary_digest_rejected(self):
        for bad_digest in (None, "", "sha256:short", "md5:" + "a" * 32):
            with self.subTest(bad_digest=bad_digest):
                bundle = copy.deepcopy(self.happy_bundle)
                bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
                binding = _make_binding("authored")
                if bad_digest is None:
                    del binding["workload_actor"]["binary_digest"]
                else:
                    binding["workload_actor"]["binary_digest"] = bad_digest
                bundle["authority_binding"] = binding
                res = verify_bundle(bundle)
                self.assertEqual(res.verdict, "UNTRUSTED")
                self.assertIn("malformed", res.codes())

    def test_unsupported_assurance_profile_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["assurance_profile"] = "CPR-Assurance/9.9"
        bundle["authority_binding"] = _make_binding("approved")
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("version_unsupported", res.codes())

    def test_assurance_profile_without_binding_or_gates_rejected(self):
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("malformed", res.codes())

    def test_receipt_level_authority_binding_validated(self):
        bundle = copy.deepcopy(self.happy_bundle)
        binding = _make_binding("amended")
        binding["human_authority"]["key_id"] = WORKLOAD_KEY
        bundle["receipts"][0]["authority_binding"] = binding
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("authority_agent_mismatch", res.codes())

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_assurance_schema_validation(self):
        schema = json.loads((SCHEMA_DIR / "cpr-assurance-1.0.schema.json").read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        bundle = copy.deepcopy(self.happy_bundle)
        bundle["assurance_profile"] = ASSURANCE_PROFILE_1_0
        bundle["authority_binding"] = _make_binding("redacted")
        self.assertEqual(list(validator.iter_errors(bundle)), [])

        bad = copy.deepcopy(bundle)
        bad["authority_binding"]["signature_meaning"] = "unknown"
        self.assertTrue(list(validator.iter_errors(bad)))


if __name__ == "__main__":
    unittest.main()
