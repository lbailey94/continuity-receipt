"""Tests for IETF 127 SCITT Cryptographic Supersession (supersedes / revokes / amends)."""
from __future__ import annotations

import base64
import json
import hashlib
import unittest
from pathlib import Path

from continuity_receipt import keys, mldsa87, scitt_cose, scitt_supersession as ss

SEED_A = b"\x11" * 32
SEED_B = b"\x22" * 32
SEED_C = b"\x33" * 32

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors" / "scitt_supersession"


def _make_keypair(provider: mldsa87.DeterministicMockMlDsa87Provider, seed: bytes):
    pk = provider.derive_public_key(seed)
    kid = mldsa87.mldsa87_kid_from_pubkey(pk)
    return seed, pk, kid


def _stmt_digest(cose_bytes: bytes) -> str:
    return "sha384:" + hashlib.sha384(cose_bytes).hexdigest()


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
                target_digest=_stmt_digest(s1),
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
                target_digest=_stmt_digest(s2),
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
                target_digest=_stmt_digest(s1),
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
                target_digest=_stmt_digest(s2),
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
        base_digest = _stmt_digest(base)
        cross = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="cross",
                domain="settlement.pcpe",
                claim={"v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="base",
                target_digest=base_digest,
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
                target_digest=base_digest,
            ),
            seed_b,
            mldsa87_public_key=pk_b,
            mldsa87_provider=self.mock_provider,
        )
        r_unauth = ss.verify_supersession_chain(
            [base, unauth], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_unauth.valid)
        self.assertTrue(any("unauthorized_supersession_signer" in e for e in r_unauth.errors))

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
                target_digest=base_digest,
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
                target_digest=base_digest,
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
                target_digest=base_digest,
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
                target_digest=_stmt_digest(c1),
            ),
            seed,
            mldsa87_public_key=pk,
            mldsa87_provider=self.mock_provider,
        )
        r_cyc = ss.verify_supersession_chain(
            [c1, c2],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            require_target_digest=False,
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

    def test_issue45_mandatory_target_digest_and_delegation_grant(self) -> None:
        seed_a, pk_a, kid_a = _make_keypair(self.mock_provider, SEED_A)
        seed_b, pk_b, kid_b = _make_keypair(self.mock_provider, SEED_B)
        pkeys = {kid_a: pk_a, kid_b: pk_b}

        base = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="b1",
                domain="safety.gate",
                claim={"slot": "mode", "v": 1},
                valid_from=1000,
                tx_time=1000,
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        # Missing target_digest fails closed by default
        no_digest = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="b2",
                domain="safety.gate",
                claim={"slot": "mode", "v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="b1",
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_miss = ss.verify_supersession_chain(
            [base, no_digest], public_keys_by_kid=pkeys, mldsa87_provider=self.mock_provider
        )
        self.assertFalse(r_miss.valid)
        self.assertTrue(any("supersession_target_digest_mismatch" in e for e in r_miss.errors))

        # Signed delegation grant covering domain/relation/claims authorizes delegate
        delegated = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="b2-del",
                domain="safety.gate",
                claim={"slot": "mode", "v": 2},
                valid_from=2000,
                tx_time=2000,
                relation="supersedes",
                target_id="b1",
                target_digest=_stmt_digest(base),
            ),
            seed_b,
            mldsa87_public_key=pk_b,
            mldsa87_provider=self.mock_provider,
        )
        grant = ss.emit_delegation_grant(
            ss.build_delegation_grant_payload(
                grant_id="g1",
                delegate_kid=kid_b,
                domains=["safety.gate"],
                relations=["supersedes"],
                claims={"slot": "mode"},
                valid_from=1500,
                valid_until=2500,
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_ok = ss.verify_supersession_chain(
            [base, delegated],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            delegation_grants=[grant],
        )
        self.assertTrue(r_ok.valid)
        self.assertEqual(r_ok.freshness, "unanchored")
        self.assertIn("unanchored_tx_time", r_ok.provisional_reasons)

        # Out-of-scope grant (wrong relation) fails closed
        bad_grant = ss.emit_delegation_grant(
            ss.build_delegation_grant_payload(
                grant_id="g2",
                delegate_kid=kid_b,
                domains=["safety.gate"],
                relations=["amends"],
                valid_from=1500,
                valid_until=2500,
            ),
            seed_a,
            mldsa87_public_key=pk_a,
            mldsa87_provider=self.mock_provider,
        )
        r_bad = ss.verify_supersession_chain(
            [base, delegated],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            delegation_grants=[bad_grant],
        )
        self.assertFalse(r_bad.valid)
        self.assertTrue(any("unauthorized_supersession_signer" in e for e in r_bad.errors))

        # require_log_anchor=True returns PROVISIONAL when unanchored
        r_prov = ss.verify_supersession_chain(
            [base, delegated],
            public_keys_by_kid=pkeys,
            mldsa87_provider=self.mock_provider,
            delegation_grants=[grant],
            require_log_anchor=True,
        )
        self.assertFalse(r_prov.valid)
        self.assertEqual(r_prov.status, "PROVISIONAL")
        self.assertIn("unanchored_tx_time", r_prov.provisional_reasons)

    def test_issue45_receipt_supersession_and_log_backed_tx_time(self) -> None:
        did_a, sk_a = keys.generate(keys.deterministic_seed("issue45-a"))
        did_b, sk_b = keys.generate(keys.deterministic_seed("issue45-b"))
        ts_did, ts_sk = keys.generate(keys.deterministic_seed("issue45-ts"))

        target_receipt = {
            "receipt_id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "seq": 0,
            "type": "decision",
            "issuer": {"id": did_a},
            "sig": {"alg": "ed25519", "key": did_a, "value": "dummy"},
            "body": {"ok": True},
        }
        sec5_digest = ss.compute_target_receipt_digest(target_receipt)

        def _sign(sid, rel, tid, tdig, sk, tx=2000, vf=2000):
            return ss.emit_supersession_statement(
                ss.build_supersession_payload(
                    statement_id=sid,
                    domain="agent.session",
                    claim={"revoked": True},
                    valid_from=vf,
                    tx_time=tx,
                    relation=rel,
                    target_id=tid,
                    target_digest=tdig,
                ),
                sk,
                alg=-19,
            )

        ok_stmt = _sign("r1", "revokes", target_receipt["receipt_id"], sec5_digest, sk_a)
        # Unanchored with require_log_anchor=True -> PROVISIONAL
        r_prov = ss.verify_receipt_supersession_statement(ok_stmt, target_receipt)
        self.assertFalse(r_prov.valid)
        self.assertEqual(r_prov.status, "PROVISIONAL")
        self.assertIn("unanchored_tx_time", r_prov.provisional_reasons)

        # Anchored with real RFC 9942 COSE Receipt -> REVOKED, valid=True, freshness=anchored
        rcpt_r1 = scitt_cose.emit_scitt_receipt(ok_stmt, ts_sk, leaf_index=0, tree_size=1, iat=2001)
        r_anch = ss.verify_receipt_supersession_statement(
            ok_stmt, target_receipt, scitt_receipt=rcpt_r1, ts_pubkey_did=ts_did
        )
        self.assertTrue(r_anch.valid)
        self.assertEqual(r_anch.status, "REVOKED")
        self.assertEqual(r_anch.freshness, "anchored")
        self.assertTrue(r_anch.tx_time_anchored)

        # Wrong target_id with matching digest -> supersession_target_id_mismatch
        bad_id = _sign("r2", "revokes", "urn:uuid:wrong", sec5_digest, sk_a)
        r_id = ss.verify_receipt_supersession_statement(bad_id, target_receipt, require_log_anchor=False)
        self.assertFalse(r_id.valid)
        self.assertTrue(any("supersession_target_id_mismatch" in e for e in r_id.errors))

        # Wrong target_digest with matching target_id -> supersession_target_digest_mismatch
        bad_dig = _sign("r3", "revokes", target_receipt["receipt_id"], "sha256:" + "0" * 64, sk_a)
        r_dig = ss.verify_receipt_supersession_statement(bad_dig, target_receipt, require_log_anchor=False)
        self.assertFalse(r_dig.valid)
        self.assertTrue(any("supersession_target_digest_mismatch" in e for e in r_dig.errors))

        # Unauthorized signer -> unauthorized_supersession_signer
        unauth_stmt = _sign("r4", "revokes", target_receipt["receipt_id"], sec5_digest, sk_b)
        r_unauth = ss.verify_receipt_supersession_statement(unauth_stmt, target_receipt, require_log_anchor=False)
        self.assertFalse(r_unauth.valid)
        self.assertTrue(any("unauthorized_supersession_signer" in e for e in r_unauth.errors))

        # Backdated tx_time post-revocation amend caught by RFC 9942 log_seq ordering
        s0 = ss.emit_supersession_statement(
            ss.build_supersession_payload(
                statement_id="s0", domain="agent.session", claim={"v": 1}, valid_from=1000, tx_time=1000
            ),
            sk_a, alg=-19,
        )
        s1_rev = _sign("s1", "revokes", "s0", _stmt_digest(s0), sk_a, tx=3000, vf=2000)
        s2_backdated = _sign("s2", "amends", "s1", _stmt_digest(s1_rev), sk_a, tx=1500, vf=2500)
        h0 = scitt_cose.merkle_leaf_hash(s0)
        h1 = scitt_cose.merkle_leaf_hash(s1_rev)
        h2 = scitt_cose.merkle_leaf_hash(s2_backdated)
        h01 = scitt_cose.merkle_node_hash(h0, h1)
        log_map = {
            "s0": scitt_cose.emit_scitt_receipt(s0, ts_sk, leaf_index=0, tree_size=3, inclusion_path=[h1, h2], iat=1000),
            "s1": scitt_cose.emit_scitt_receipt(s1_rev, ts_sk, leaf_index=1, tree_size=3, inclusion_path=[h0, h2], iat=3000),
            "s2": scitt_cose.emit_scitt_receipt(s2_backdated, ts_sk, leaf_index=2, tree_size=3, inclusion_path=[h01], iat=4000),
        }
        r_back = ss.verify_supersession_chain(
            [s0, s1_rev, s2_backdated],
            scitt_receipts=log_map,
            ts_pubkey_did=ts_did,
            require_log_anchor=True,
            as_of=2600,
        )
        self.assertFalse(r_back.valid)
        self.assertTrue(any("revoked_claim_cannot_be_superseded" in e for e in r_back.errors))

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
            # Pre-draft-02 v1 golden vectors omit target_digest
            res = ss.verify_supersession_chain(
                cose_list,
                public_keys_by_kid=pkeys,
                mldsa87_provider=self.mock_provider,
                trusted_issuers={kid},
                require_target_digest=False,
            )
            self.assertIs(res.valid, vec["expected_valid"], vec["name"])
            self.assertEqual(res.status, vec["expected_status"], vec["name"])
            self.assertEqual(res.active_statement_id, vec["expected_active_id"], vec["name"])


if __name__ == "__main__":
    unittest.main()
