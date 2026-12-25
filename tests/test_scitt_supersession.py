"""Tests for IETF 127 SCITT Cryptographic Supersession (supersedes / revokes / amends)."""
from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from continuity_receipt import mldsa87, scitt_supersession as ss

SEED_A = b"\x11" * 32
SEED_B = b"\x22" * 32
SEED_C = b"\x33" * 32

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors" / "scitt_supersession"


def _make_keypair(provider: mldsa87.DeterministicMockMlDsa87Provider, seed: bytes):
    pk = provider.derive_public_key(seed)
    kid = mldsa87.mldsa87_kid_from_pubkey(pk)
    return seed, pk, kid


class ScittSupersessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_provider = mldsa87.DeterministicMockMlDsa87Provider()

    def test_supersession_and_amendment_chain_valid_mldsa87(self) -> None:
        seed, pk, kid = _make_keypair(self.mock_provider, SEED_A)
        pkeys = {kid: pk}

        s1 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-1",
                domain="memory.slot",
                claim={"slot": "endpoint", "value": "v1"},
                valid_from=1000,
                tx_time=1000,
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        s2 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-2",
                domain="memory.slot",
                claim={"slot": "endpoint", "value": "v2"},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="stmt-1",
                reason="rotation",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        s3 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-3",
                domain="memory.slot",
                claim={"slot": "endpoint", "value": "v2-amended"},
                valid_from=3000,
                tx_time=3000,
                relation="amends",
                target_id="stmt-2",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )

        res = ss.verify_supersession_chain(
            [s1, s2, s3],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            trusted_issuers={kid},
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.status, "ACTIVE")
        self.assertEqual(res.active_statement_id, "stmt-3")
        self.assertEqual(res.chain_order, ["stmt-1", "stmt-2", "stmt-3"])
        self.assertEqual(res.superseded_ids, ["stmt-1", "stmt-2"])

        # Stale claim check: stmt-1 and stmt-2 must be rejected as active at latest time
        stale = ss.verify_active_claim(
            [s1, s2, s3], "stmt-1", public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(stale.valid)
        self.assertEqual(stale.status, "SUPERSEDED")
        self.assertTrue(
            any(e.startswith("stale_claim_superseded:stmt-1->stmt-3") for e in stale.errors)
        )

        # Bitemporal point-in-time query: at as_of=1500, stmt-1 WAS active
        as_of_res = ss.verify_active_claim(
            [s1, s2, s3],
            "stmt-1",
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            as_of=1500,
        )
        self.assertTrue(as_of_res.valid)
        self.assertEqual(as_of_res.active_statement_id, "stmt-1")

    def test_revocation_finality_and_post_revocation_rejection(self) -> None:
        seed, pk, kid = _make_keypair(self.mock_provider, SEED_A)
        pkeys = {kid: pk}

        s1 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-1",
                domain="spec.ledger",
                claim={"g_status": 1},
                valid_from=1000,
                tx_time=1000,
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        s2 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-2",
                domain="spec.ledger",
                claim={"revoked": True},
                valid_from=2000,
                tx_time=2000,
                relation="revokes",
                target_id="stmt-1",
                reason="compromised_key",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )

        res = ss.verify_supersession_chain(
            [s1, s2], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.status, "REVOKED")
        self.assertIsNone(res.active_statement_id)
        self.assertEqual(res.revoked_ids, ["stmt-1"])

        active_chk = ss.verify_active_claim(
            [s1, s2], "stmt-1", public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(active_chk.valid)
        self.assertEqual(active_chk.status, "REVOKED")
        self.assertIn("revoked_claim_rejected:stmt-1", active_chk.errors)

        # Attempting to supersede a revoked statement fails closed
        s3 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="stmt-3",
                domain="spec.ledger",
                claim={"g_status": 1},
                valid_from=3000,
                tx_time=3000,
                relation="supersedes",
                target_id="stmt-2",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        res_post = ss.verify_supersession_chain(
            [s1, s2, s3], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(res_post.valid)
        self.assertTrue(
            any("revoked_claim_cannot_be_superseded" in e for e in res_post.errors)
        )

    def test_fail_closed_cross_domain_untrusted_cycle_fork_and_regression(self) -> None:
        seed_a, pk_a, kid_a = _make_keypair(self.mock_provider, SEED_A)
        seed_b, pk_b, kid_b = _make_keypair(self.mock_provider, SEED_B)
        pkeys = {kid_a: pk_a, kid_b: pk_b}

        base = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="base",
                domain="safety.gate",
                claim={"v": 1},
                valid_from=1000,
                tx_time=1000,
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )

        # 1. Cross-domain supersession rejected
        cross = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="cross",
                domain="settlement.pcpe",
                claim={"v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="base",
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_cross = ss.verify_supersession_chain(
            [base, cross], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_cross.valid)
        self.assertTrue(any("cross_domain_supersession" in e for e in r_cross.errors))

        # 2. Untrusted authority (different issuer without delegation) rejected
        unauth = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="unauth",
                domain="safety.gate",
                claim={"v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="base",
            ),
            seed_b,
            mldsa87_public_key=pk_b,
            mldsa87_provider=self.mock_provider,
        )
        r_unauth = ss.verify_supersession_chain(
            [base, unauth], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_unauth.valid)
        self.assertTrue(any("untrusted_supersession_authority" in e for e in r_unauth.errors))

        # With explicit delegation, it succeeds
        r_deleg = ss.verify_supersession_chain(
            [base, unauth],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            delegated_authorities={kid_a: {kid_b}},
        )
        self.assertTrue(r_deleg.valid)

        # 3. Bitemporal regression rejected
        regress = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="regress",
                domain="safety.gate",
                claim={"v": 2},
                valid_from=900,
                tx_time=2000,
                relation="supersedes",
                target_id="base",
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_reg = ss.verify_supersession_chain(
            [base, regress], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_reg.valid)
        self.assertTrue(any("bitemporal_regression" in e for e in r_reg.errors))

        # 4. Fork rejected
        f1 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="f1",
                domain="safety.gate",
                claim={"v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="base",
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        f2 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="f2",
                domain="safety.gate",
                claim={"v": 3},
                valid_from=2500,
                tx_time=2500,
                relation="supersedes",
                target_id="base",
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_fork = ss.verify_supersession_chain(
            [base, f1, f2], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_fork.valid)
        self.assertTrue(any("conflicting_supersession_fork" in e for e in r_fork.errors))

    def test_cycle_detection_and_tamper_rejection(self) -> None:
        seed, pk, kid = _make_keypair(self.mock_provider, SEED_A)
        pkeys = {kid: pk}

        c1 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="c1",
                domain="memory.slot",
                claim={"v": 1},
                valid_from=1000,
                tx_time=1000,
                relation="supersedes",
                target_id="c2",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        c2 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="c2",
                domain="memory.slot",
                claim={"v": 2},
                valid_from=1000,
                tx_time=1000,
                relation="supersedes",
                target_id="c1",
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        r_cyc = ss.verify_supersession_chain(
            [c1, c2], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_cyc.valid)
        self.assertTrue(any("supersession_cycle_detected" in e for e in r_cyc.errors))

        # Tampered byte fails closed
        tampered = bytearray(c1)
        tampered[-10] ^= 0xFF
        r_tamp = ss.verify_supersession_chain(
            [bytes(tampered)], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_tamp.valid)
        self.assertTrue(any("cose_verify_failed" in e for e in r_tamp.errors))

    def test_golden_supersession_vectors(self) -> None:
        manifest_path = VECTORS_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file(), f"missing golden vector manifest: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        pk = (VECTORS_DIR / manifest["pubkey_file"]).read_bytes()
        kid = mldsa87.mldsa87_kid_from_pubkey(pk)
        self.assertEqual(kid, manifest["kid"])
        pkeys = {kid: pk}

        for vec in manifest["vectors"]:
            data = json.loads((VECTORS_DIR / vec["file"]).read_text(encoding="utf-8"))
            cose_list = [base64.b64decode(b) for b in data["statements_b64"]]
            res = ss.verify_supersession_chain(
                cose_list,
                public_keys_by_kid=pkeys,
                mldsa87_provider=self.mock_provider,
                trusted_issuers={kid},
            )
            self.assertIs(res.valid, vec["expected_valid"], vec["name"])
            self.assertEqual(res.status, vec["expected_status"], vec["name"])
            self.assertEqual(res.active_statement_id, vec["expected_active_id"], vec["name"])


if __name__ == "__main__":
    unittest.main()
