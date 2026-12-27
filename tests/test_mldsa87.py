"""Tests for SCITT PR-4 ML-DSA-87 pluggable provider adapter & parity vectors."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

from continuity_receipt import keys, mldsa87, scitt_cose

VECTORS_PQ = Path(__file__).resolve().parent.parent / "vectors" / "pq"
VECTORS_PQ_FIPS204 = Path(__file__).resolve().parent.parent / "vectors" / "pq_fips204"


class MlDsa87Tests(unittest.TestCase):
    def tearDown(self) -> None:
        mldsa87.clear_mldsa87_provider()

    def test_fips204_constants(self) -> None:
        self.assertEqual(mldsa87.ML_DSA_87_COSE_ALG, -50)
        self.assertEqual(mldsa87.ML_DSA_87_PUBLIC_KEY_LEN, 2592)
        self.assertEqual(mldsa87.ML_DSA_87_SIGNATURE_LEN, 4627)
        self.assertEqual(mldsa87.ML_DSA_87_SEED_LEN, 32)
        self.assertEqual(mldsa87.COSE_KTY_AKP, 7)

    def test_default_has_no_provider(self) -> None:
        self.assertIsNone(mldsa87.get_mldsa87_provider())
        with self.assertRaises(keys.AlgorithmNotEnabledError):
            mldsa87.mldsa87_sign(b"\x01" * 32, b"msg")
        with self.assertRaises(keys.AlgorithmNotEnabledError):
            mldsa87.mldsa87_verify(b"\x01" * 2592, b"msg", b"\x02" * 4627)

    def test_strict_length_validation(self) -> None:
        with self.assertRaisesRegex(mldsa87.MlDsa87ValidationError, "invalid_public_key_length:2591"):
            mldsa87.validate_mldsa87_public_key(b"\x00" * 2591)
        with self.assertRaisesRegex(mldsa87.MlDsa87ValidationError, "invalid_signature_length:4626"):
            mldsa87.validate_mldsa87_signature(b"\x00" * 4626)
        with self.assertRaisesRegex(mldsa87.MlDsa87ValidationError, "invalid_seed_length:31"):
            mldsa87.validate_mldsa87_seed(b"\x00" * 31)

    def test_akp_key_binding_and_cose_map(self) -> None:
        provider = mldsa87.DeterministicMockMlDsa87Provider()
        seed = hashlib.sha256(b"test-akp-seed").digest()
        pk = provider.derive_public_key(seed)
        binding = mldsa87.MlDsa87KeyBinding.from_public_key(pk)
        self.assertTrue(binding.kid.startswith(mldsa87.ML_DSA_87_KID_PREFIX))
        akp = binding.to_cose_akp_map(seed=seed)
        self.assertEqual(akp[mldsa87.COSE_KEY_KTY], mldsa87.COSE_KTY_AKP)
        self.assertEqual(akp[mldsa87.COSE_KEY_ALG], -50)
        self.assertEqual(akp[mldsa87.COSE_AKP_PUB], pk)
        self.assertEqual(akp[mldsa87.COSE_AKP_PRIV], seed)

    def test_pq_vector_corpus_with_and_without_provider(self) -> None:
        manifest = json.loads((VECTORS_PQ / "manifest.json").read_text())
        pk = (VECTORS_PQ / manifest["public_key_file"]).read_bytes()
        self.assertEqual(len(pk), 2592)
        self.assertEqual(mldsa87.mldsa87_kid_from_pubkey(pk), manifest["kid"])

        provider = mldsa87.DeterministicMockMlDsa87Provider()
        for entry in manifest["vectors"]:
            cose_bytes = (VECTORS_PQ / entry["file"]).read_bytes()

            # Without provider: must cleanly report algorithm_not_enabled:ml-dsa-87
            res_off = scitt_cose.verify_cose_sign1_statement(cose_bytes)
            self.assertEqual(res_off.valid, entry["expected_valid_without_provider"], entry["file"])
            self.assertEqual(res_off.alg, "ml-dsa-87", entry["file"])
            self.assertEqual(res_off.cose_alg, -50, entry["file"])
            self.assertIn(entry["expected_error_without_provider"], res_off.errors, entry["file"])

            # With explicit provider + public key
            res_on = scitt_cose.verify_cose_sign1_statement(
                cose_bytes,
                mldsa87_provider=provider,
                mldsa87_public_key=pk,
            )
            self.assertEqual(res_on.valid, entry["expected_valid_with_provider"], entry["file"])
            if entry["expected_error_with_provider"] is None:
                self.assertEqual(res_on.errors, [], entry["file"])
                self.assertEqual(res_on.kid, manifest["kid"], entry["file"])
            else:
                self.assertIn(entry["expected_error_with_provider"], res_on.errors, entry["file"])

    def test_missing_public_key_fails_closed(self) -> None:
        cose_bytes = (VECTORS_PQ / "01_mldsa87_statement_valid.cbor").read_bytes()
        provider = mldsa87.DeterministicMockMlDsa87Provider()
        res = scitt_cose.verify_cose_sign1_statement(cose_bytes, mldsa87_provider=provider)
        self.assertFalse(res.valid)
        self.assertIn("missing_mldsa87_public_key", res.errors)

    def test_hybrid_cosign_metadata_readiness(self) -> None:
        cosign_doc = json.loads((VECTORS_PQ / "05_mldsa87_cosign_metadata.json").read_text())
        summary = mldsa87.validate_cosign_entries(cosign_doc["sigs"])
        self.assertTrue(summary.valid)
        self.assertTrue(summary.is_hybrid)
        self.assertTrue(summary.has_pq)
        self.assertEqual(summary.algs, ("ed25519", "ml-dsa-87"))

        dup = cosign_doc["sigs"] + [cosign_doc["sigs"][0]]
        dup_summary = mldsa87.validate_cosign_entries(dup)
        self.assertFalse(dup_summary.valid)
        self.assertTrue(any(e.startswith("duplicate_cosig:") for e in dup_summary.errors))

        bad_len = [{"alg": "ml-dsa-87", "key": "urn:cpr:akp:test", "value": keys.b64u(b"\x01" * 100)}]
        bad_summary = mldsa87.validate_cosign_entries(bad_len)
        self.assertFalse(bad_summary.valid)
        self.assertIn("invalid_signature_length:0:100", bad_summary.errors)

    def test_process_wide_provider_registration(self) -> None:
        manifest = json.loads((VECTORS_PQ / "manifest.json").read_text())
        pk = (VECTORS_PQ / manifest["public_key_file"]).read_bytes()
        cose_bytes = (VECTORS_PQ / "01_mldsa87_statement_valid.cbor").read_bytes()

        mldsa87.register_mldsa87_provider(mldsa87.DeterministicMockMlDsa87Provider())
        res = scitt_cose.verify_cose_sign1_statement(cose_bytes, mldsa87_public_key=pk)
        self.assertTrue(res.valid)
        self.assertEqual(res.errors, [])

    def test_fips204_golden_vector_cross_runtime_parity(self) -> None:
        manifest = json.loads((VECTORS_PQ_FIPS204 / "manifest.json").read_text())
        pk = (VECTORS_PQ_FIPS204 / manifest["public_key_file"]).read_bytes()
        self.assertEqual(len(pk), mldsa87.ML_DSA_87_PUBLIC_KEY_LEN)
        self.assertEqual(mldsa87.mldsa87_kid_from_pubkey(pk), manifest["kid"])

        valid_bytes = (VECTORS_PQ_FIPS204 / "01_fips204_statement_valid.cbor").read_bytes()
        protected_bstr, _unprotected, payload_bstr, sig_bytes, protected_map = (
            scitt_cose._unwrap_cose_sign1(valid_bytes)
        )
        self.assertEqual(protected_map[scitt_cose.HDR_ALG], -50)
        self.assertEqual(protected_map[scitt_cose.HDR_KID].decode("utf-8"), manifest["kid"])
        self.assertEqual(len(sig_bytes), mldsa87.ML_DSA_87_SIGNATURE_LEN)
        self.assertEqual("sha256:" + hashlib.sha256(payload_bstr).hexdigest(), manifest["payload_digest"])
        expected_to_sign = scitt_cose._sig_structure(protected_bstr, payload_bstr, b"")
        self.assertEqual(
            "sha256:" + hashlib.sha256(expected_to_sign).hexdigest(),
            manifest["sig_structure_sha256"],
        )
        self.assertEqual(
            "sha256:" + hashlib.sha256(sig_bytes).hexdigest(),
            manifest["signature_sha256"],
        )

        class _PinnedFips204OracleProvider:
            name = "pinned-fips204-golden-oracle"

            def sign(self, seed: bytes, message: bytes) -> bytes:
                raise NotImplementedError("verify-only oracle")

            def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
                return public_key == pk and message == expected_to_sign and signature == sig_bytes

        oracle = _PinnedFips204OracleProvider()
        for entry in manifest["vectors"]:
            cose_bytes = (VECTORS_PQ_FIPS204 / entry["file"]).read_bytes()
            res_off = scitt_cose.verify_cose_sign1_statement(cose_bytes)
            self.assertEqual(res_off.valid, entry["expected_valid_without_provider"], entry["file"])
            self.assertIn(entry["expected_error_without_provider"], res_off.errors, entry["file"])

            res_on = scitt_cose.verify_cose_sign1_statement(
                cose_bytes,
                mldsa87_provider=oracle,
                mldsa87_public_key=pk,
            )
            self.assertEqual(res_on.valid, entry["expected_valid_fips204"], entry["file"])
            if entry["expected_error_fips204"] is None:
                self.assertEqual(res_on.errors, [], entry["file"])
                self.assertEqual(res_on.kid, manifest["kid"], entry["file"])
            else:
                self.assertIn(entry["expected_error_fips204"], res_on.errors, entry["file"])

        # Hybrid co-sign metadata validation with real FIPS 204 ML-DSA-87 signature bytes
        cosign_summary = mldsa87.validate_cosign_entries(
            [
                {"alg": "ed25519", "key": "did:key:z6Mkv222QjzPgZtXM7VTN5GQ8suugFHfVztwBK3of2mfF2fr", "value": keys.b64u(b"\x11" * 64)},
                {"alg": "ml-dsa-87", "key": manifest["kid"], "value": keys.b64u(sig_bytes)},
            ]
        )
        self.assertTrue(cosign_summary.valid, cosign_summary.errors)
        self.assertTrue(cosign_summary.is_hybrid)
        self.assertTrue(cosign_summary.has_pq)
        self.assertEqual(cosign_summary.algs, ("ed25519", "ml-dsa-87"))


if __name__ == "__main__":
    unittest.main()
