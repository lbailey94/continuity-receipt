"""Tests for Unified Offline PQC Audit Sidecar Bridge (AS-III Layer 3)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from continuity_receipt import audit_sidecar as sidecar
from continuity_receipt import keys, mldsa87, scitt_cose


def _sample_events() -> list[dict]:
    return [
        {
            "primitive": "wm-int8-gate",
            "model_id": "kekkai-int8-v2",
            "arithmetic": "exact_int8_i32_acc",
            "verdict": "allow",
            "rust_guard_passed": True,
            "blocked_by_domain_guard": False,
            "input_sha256": "sha256:" + "11" * 32,
            "score_q15": 128,
            "forseti_relation": "supersedes",
            "domain": "memory.slot",
        },
        {
            "primitive": "wm-step-journal",
            "journal_schema": "wm-step-journal/1.0",
            "run_id": "run-as3-001",
            "step_key": "landlock_exec",
            "idempotency_key": "landlock_exec:abcd",
            "input_hash": "a" * 64,
            "output_sha256": "b" * 64,
            "status": "COMPLETED",
            "landlock": {
                "abi": 8,
                "policy_hash": "sha384:" + "22" * 48,
                "enforced": True,
            },
        },
        {
            "primitive": "ple-spec-ledger",
            "task_id": "roof-deck-design",
            "phase": "Phase I",
            "spec_ledger_digest": "sha256:" + "33" * 32,
            "g_status": 1,
            "certified": True,
            "verifier_checks": ["ifcopenshell.validate", "ezdxf_insunits", "reloop_l2"],
        },
        {
            "schema": "continuity-receipt/0.7",
            "profile": "wm.pcpe.v1",
            "receipt_id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "issuer": {"id": "urn:cpr:akp:ml-dsa-87:sha384:test", "cose_alg": -50},
            "execution": {
                "tool_name": "whitemagic.eval",
                "input_digest": "sha384:" + "44" * 48,
                "output_digest": "sha384:" + "55" * 48,
                "exit_code": 0,
            },
            "gate": {
                "model_id": "kekkai-int8-v2",
                "arithmetic": "exact_int8_i32_acc",
                "rust_guard_passed": True,
                "verdict": "allow",
                "score_q15": 42,
            },
            "sandbox": {
                "engine": "mandalaos-gate-lite",
                "landlock_abi": 8,
                "policy_hash": "sha384:" + "66" * 48,
            },
            "payment": {
                "protocol": "x402/v2",
                "caip2_network": "eip155:8453",
                "tx_hash": "0x" + "ab" * 32,
            },
        },
    ]


class AuditSidecarTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_provider = mldsa87.DeterministicMockMlDsa87Provider()

    def test_unified_sidecar_bundle_mldsa87_roundtrip(self) -> None:
        seed = b"\x42" * 32
        pk = self.mock_provider.derive_public_key(seed)
        kid = mldsa87.mldsa87_kid_from_pubkey(pk)
        ts_priv = Ed25519PrivateKey.generate()
        ts_pub = ts_priv.public_key()
        ts_did = keys.pubkey_to_did_key(ts_pub)

        bundle = sidecar.emit_audit_sidecar_bundle(
            _sample_events(),
            seed,
            alg=-50,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
            ts_private_key=ts_priv,
            iat=1766400000,
        )
        self.assertEqual(bundle["schema"], sidecar.SIDECAR_BUNDLE_SCHEMA)
        self.assertEqual(bundle["statement_count"], 4)
        self.assertEqual(len(bundle["receipts_b64"]), 4)

        res = sidecar.verify_audit_sidecar_bundle(
            bundle,
            public_keys_by_kid={kid: pk},
            mldsa87_provider=self.mock_provider,
            ts_pubkey_did=ts_did,
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.statement_count, 4)
        self.assertEqual(
            res.primitives,
            [
                "wm-int8-gate",
                "wm-step-journal",
                "ple-spec-ledger",
                "wm.pcpe.v1",
            ],
        )
        self.assertEqual(res.merkle_root, bundle["merkle_root"])

    def test_primitive_adapters_fail_closed(self) -> None:
        # 1. Dual-veto violation in wm-int8-gate
        with self.assertRaisesRegex(sidecar.SidecarValidationError, "dual_veto_violation"):
            sidecar.ingest_int8_gate_decision(
                {
                    "model_id": "forseti-2",
                    "verdict": "allow",
                    "rust_guard_passed": False,
                    "input_sha256": "sha256:" + "00" * 32,
                }
            )

        # 2. Landlock ABI < 8 rejected in wm-step-journal
        with self.assertRaisesRegex(sidecar.SidecarValidationError, "Landlock ABI >= 8"):
            sidecar.ingest_step_journal_event(
                {
                    "journal_schema": "wm-step-journal/1.0",
                    "run_id": "r1",
                    "step_key": "s1",
                    "idempotency_key": "k1",
                    "input_hash": "a" * 64,
                    "status": "COMPLETED",
                    "landlock": {"abi": 5, "policy_hash": "sha384:1234"},
                }
            )

        # 3. PLE #080 certified=True with g_status=0 rejected
        with self.assertRaisesRegex(
            sidecar.SidecarValidationError, "certified=True requires g_status=1"
        ):
            sidecar.ingest_ple_certified_g1(
                {
                    "task_id": "roof-deck-design",
                    "spec_ledger_digest": "sha256:" + "11" * 32,
                    "g_status": 0,
                    "certified": True,
                    "verifier_checks": ["ifcopenshell.validate"],
                }
            )

        # 4. wm.pcpe.v1 gate veto rejected
        bad_pcpe = _sample_events()[3]
        bad_pcpe["gate"]["rust_guard_passed"] = False
        with self.assertRaisesRegex(sidecar.SidecarValidationError, "gate veto failed closed"):
            sidecar.ingest_pcpe_envelope(bad_pcpe)

    def test_pcpe_cose_sign1_interop(self) -> None:
        seed = b"\x55" * 32
        pk = self.mock_provider.derive_public_key(seed)
        pcpe_env = _sample_events()[3]
        cose_bytes = scitt_cose.emit_cose_sign1_statement_mldsa87(
            json.dumps(pcpe_env, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            seed,
            pk,
            provider=self.mock_provider,
            sub="whitemagic.eval",
            iat=1766400000,
        )
        norm = sidecar.ingest_pcpe_envelope(
            cose_bytes, mldsa87_provider=self.mock_provider, mldsa87_public_key=pk
        )
        self.assertEqual(norm["primitive"], "wm.pcpe.v1")
        self.assertTrue(norm["cose_verified"])
        self.assertEqual(norm["landlock_abi"], 8)

    def test_sidecar_tamper_and_cli(self) -> None:
        priv = Ed25519PrivateKey.generate()
        ts_priv = Ed25519PrivateKey.generate()
        ts_pub = ts_priv.public_key()
        ts_did = keys.pubkey_to_did_key(ts_pub)

        bundle = sidecar.emit_audit_sidecar_bundle(
            _sample_events(),
            priv,
            alg=-8,
            ts_private_key=ts_priv,
            iat=1766400000,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = Path(tmpdir) / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            self.assertEqual(
                sidecar.main(["verify", "--bundle", str(bundle_path), "--ts-did", ts_did]), 0
            )

        # Tamper merkle root -> fail closed
        bundle["merkle_root"] = "sha256:" + "00" * 32
        res = sidecar.verify_audit_sidecar_bundle(bundle, ts_pubkey_did=ts_did)
        self.assertFalse(res.valid)
        self.assertIn("bundle_merkle_root_mismatch", res.errors)


if __name__ == "__main__":
    unittest.main()
