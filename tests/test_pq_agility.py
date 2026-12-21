"""Tests for SCITT RFC 9943 & PQ Algorithm-ID Agility (PR-2 / continuity-receipt/0.7)."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import jsonschema
except ImportError:  # pragma: no cover - CI installs jsonschema
    jsonschema = None

from continuity_receipt import canon, keys

SCHEMA_DIR = ROOT / "schema"
VECTORS = ROOT / "vectors"

MSG = b"continuity-receipt-pq-agility"
EXPECTED_SHA256 = "sha256:b924fa44d666b68b162961558712411b5a8bcaa2e67e87533aaa2d1acb86360b"
EXPECTED_SHA384 = "sha384:8bea4ba1a6347aca24890ccc4e908506e29267a0818a7127792d88796a0dfd24ff33a98ac4511c0dbfcf8a3c10509edb"
EXPECTED_SHA512 = "sha512:9c4e31d599e847b6acef6b8d558b421f9f623d90c0e8fd16f01e6c14586304212876a3c673818395e0edf365d6a91da83448caeff3a4416ef74c5336558f8860"


class TestPqAgilityRegistry(unittest.TestCase):
    def test_cose_alg_registry(self):
        self.assertEqual(
            keys.SUPPORTED_SIG_ALGS,
            {
                "ed25519": -8,
                "ml-dsa-44": -48,
                "ml-dsa-65": -49,
                "ml-dsa-87": -50,
            },
        )
        self.assertEqual(keys.COSE_ALG_TO_NAME[-8], "ed25519")
        self.assertEqual(keys.COSE_ALG_TO_NAME[-19], "ed25519")
        self.assertEqual(keys.COSE_ALG_TO_NAME[-48], "ml-dsa-44")
        self.assertEqual(keys.COSE_ALG_TO_NAME[-49], "ml-dsa-65")
        self.assertEqual(keys.COSE_ALG_TO_NAME[-50], "ml-dsa-87")
        self.assertEqual(keys.ENABLED_SIG_ALGS, frozenset({"ed25519"}))

    def test_verify_with_alg_ed25519_and_errors(self):
        did, priv = keys.generate(keys.deterministic_seed("pq-agility-test"))
        sig = keys.sign(priv, MSG)
        self.assertTrue(keys.verify_with_alg("ed25519", did, MSG, sig))
        self.assertFalse(keys.verify_with_alg("ed25519", did, b"tampered", sig))

        for pq_alg in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
            with self.assertRaises(keys.AlgorithmNotEnabledError) as ctx:
                keys.verify_with_alg(pq_alg, did, MSG, sig)
            self.assertIn(str(keys.SUPPORTED_SIG_ALGS[pq_alg]), str(ctx.exception))

        for bad_alg in ("rsa-2048", "ecdsa-p256", "ML-DSA-87", "", None):
            with self.assertRaises(keys.UnknownAlgorithmError):
                keys.verify_with_alg(bad_alg, did, MSG, sig)  # type: ignore[arg-type]

    def test_hash_agility_helpers(self):
        self.assertEqual(canon.SUPPORTED_HASH_ALGS, ("sha256", "sha384", "sha512"))
        self.assertEqual(canon.sha256_prefixed(MSG), EXPECTED_SHA256)
        self.assertEqual(canon.sha384_prefixed(MSG), EXPECTED_SHA384)
        self.assertEqual(canon.sha512_prefixed(MSG), EXPECTED_SHA512)
        self.assertEqual(canon.hash_prefixed("sha256", MSG), EXPECTED_SHA256)
        self.assertEqual(canon.hash_prefixed("sha384", MSG), EXPECTED_SHA384)
        self.assertEqual(canon.hash_prefixed("sha512", MSG), EXPECTED_SHA512)
        with self.assertRaises(ValueError):
            canon.hash_prefixed("md5", MSG)


class TestSchema07(unittest.TestCase):
    def setUp(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        self.schema_06 = json.loads((SCHEMA_DIR / "continuity-receipt-0.6.schema.json").read_text(encoding="utf-8"))
        self.schema_07 = json.loads((SCHEMA_DIR / "continuity-receipt-0.7.schema.json").read_text(encoding="utf-8"))
        self.v06 = jsonschema.Draft202012Validator(self.schema_06)
        self.v07 = jsonschema.Draft202012Validator(self.schema_07)
        self.base_bundle = json.loads((VECTORS / "02_happy_full.json").read_text(encoding="utf-8"))

    def test_06_schema_remains_strict_and_unchanged(self):
        self.assertEqual(self.schema_06["$defs"]["signature"]["properties"]["alg"], {"const": "ed25519"})
        self.assertEqual(self.schema_06["$defs"]["hash"]["pattern"], "^sha256:[0-9a-f]{64}$")
        self.assertNotIn("continuity-receipt/0.7", self.schema_06["properties"]["spec"]["enum"])

    def test_07_accepts_existing_06_vectors(self):
        manifest_06 = json.loads((VECTORS / "manifest-0.6.json").read_text(encoding="utf-8"))
        checked = 0
        for entry in manifest_06["vectors"]:
            if not entry.get("schema_valid", True):
                continue
            bundle = json.loads((VECTORS / entry["file"]).read_text(encoding="utf-8"))
            self.assertEqual(list(self.v06.iter_errors(bundle)), [], entry["file"])
            self.assertEqual(list(self.v07.iter_errors(bundle)), [], entry["file"])
            checked += 1
        self.assertGreater(checked, 0)

    def test_07_accepts_pq_alg_sha384_dual_sigs_and_scitt_anchor(self):
        bundle = copy.deepcopy(self.base_bundle)
        bundle["spec"] = "continuity-receipt/0.7"
        for receipt in bundle["receipts"]:
            receipt["spec"] = "continuity-receipt/0.7"
            if receipt.get("seq", 0) > 0:
                receipt["prev"] = EXPECTED_SHA384
            if receipt.get("type") == "task.decision":
                receipt["body"]["input_provenance"]["observed_sources_hash"] = (
                    "merkle-" + EXPECTED_SHA384
                )
        first = bundle["receipts"][0]
        first["sigs"] = [
            copy.deepcopy(first["sig"]),
            {
                "alg": "ml-dsa-87",
                "key": "did:akp:ml-dsa-87:example",
                "value": "AAAA",
            },
        ]
        bundle["receipts"][-1]["sig"]["alg"] = "ml-dsa-87"
        bundle["anchors"] = [
            {
                "target": first["receipt_id"],
                "hash": EXPECTED_SHA512,
                "anchor": {
                    "type": "scitt",
                    "value": "urn:ietf:params:scitt:receipt:example",
                },
            }
        ]
        errors = list(self.v07.iter_errors(bundle))
        self.assertEqual(errors, [], [e.message for e in errors[:5]])

    def test_07_rejects_unknown_alg_bad_sha384_and_empty_sigs(self):
        bundle = copy.deepcopy(self.base_bundle)
        bundle["spec"] = "continuity-receipt/0.7"
        bundle["receipts"][0]["spec"] = "continuity-receipt/0.7"
        bundle["receipts"][0]["sig"]["alg"] = "rsa-2048"
        self.assertTrue(list(self.v07.iter_errors(bundle)))

        bundle = copy.deepcopy(self.base_bundle)
        bundle["spec"] = "continuity-receipt/0.7"
        bundle["receipts"][0]["spec"] = "continuity-receipt/0.7"
        bundle["receipts"][0]["sigs"] = []
        self.assertTrue(list(self.v07.iter_errors(bundle)))

        bundle = copy.deepcopy(self.base_bundle)
        bundle["spec"] = "continuity-receipt/0.7"
        bundle["receipts"][0]["spec"] = "continuity-receipt/0.7"
        bundle["anchors"] = [
            {
                "target": bundle["receipts"][0]["receipt_id"],
                "hash": "sha384:" + "a" * 64,
                "anchor": {"type": "scitt"},
            }
        ]
        self.assertTrue(list(self.v07.iter_errors(bundle)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
