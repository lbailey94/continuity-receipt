"""Tests for W3C PACMI / AGMI conformance evaluator."""
from __future__ import annotations

import copy
import hashlib
import struct
import unittest
from pathlib import Path

from continuity_receipt import keys, pacmi, scitt_cose, strict_json, verification, verify_bundle
from continuity_receipt.anchor import ATT_BITCOIN, MAGIC
from continuity_receipt.canon import canonical_bytes, sha256_prefixed

VECTORS_DIR = Path(__file__).resolve().parents[1] / "vectors"


def _varuint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _varbytes(b: bytes) -> bytes:
    return _varuint(len(b)) + b


def _make_ots_proof_and_header(hex_digest: str, height: int = 800000) -> tuple[bytes, bytes]:
    raw_digest = bytes.fromhex(hex_digest.removeprefix("sha256:"))
    merkle = hashlib.sha256(raw_digest).digest()
    tree = b"\x08\x00" + ATT_BITCOIN + _varbytes(_varuint(height))
    proof = MAGIC + bytes([1]) + b"\x08" + raw_digest + tree
    header = (
        b"\x02\x00\x00\x00"
        + b"\x11" * 32
        + merkle
        + struct.pack("<I", 1_700_000_000)
        + b"\x00" * 8
    )
    return proof, header


def _issue_trusted_verification_receipt(bundle: dict) -> dict:
    did, priv = keys.generate(keys.deterministic_seed("pacmi-verifier-receipt"))
    res = verify_bundle(bundle)
    return verification.issue_verification_receipt(
        bundle,
        res,
        issuer=did,
        private_key=priv,
        verified_at="2026-10-01T12:05:00Z",
    )


class TestPACMIConformance(unittest.TestCase):
    def setUp(self):
        with open(VECTORS_DIR / "01_happy_minimal.json", "r", encoding="utf-8") as f:
            self.happy_bundle = strict_json.loads(f.read())
        with open(VECTORS_DIR / "22_local_state_commitment.json", "r", encoding="utf-8") as f:
            self.state_bundle = strict_json.loads(f.read())

    def test_happy_bundle_evaluates_t1_through_t8_safe(self):
        report = pacmi.evaluate_pacmi(self.happy_bundle)
        self.assertIsNotNone(report.bundle_digest)
        self.assertTrue(report.cpr_signed_chain_ready)
        self.assertFalse(report.scitt_rfc9943_cose_compliant)
        self.assertFalse(report.scitt_envelope_compliant)
        self.assertFalse(report.offstore_anchor_declared)
        self.assertFalse(report.offstore_anchor_verified)
        self.assertFalse(report.offstore_anchor_present)

        # In-store default without off-store anchor: T01-T08 safe; T09 and T10 vulnerable
        threat_map = {t.code: t.status for t in report.threats}
        for code in ["T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08"]:
            self.assertEqual(threat_map[code], pacmi.STATUS_SAFE, f"Expected {code} to be SAFE")

        self.assertEqual(threat_map["T09"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(threat_map["T10"], pacmi.STATUS_VULNERABLE)
        self.assertEqual(report.score, "8/10")
        self.assertEqual(report.verdict, "PARTIAL")

    def test_state_commitment_bundle_with_offstore_anchor(self):
        # 22_local_state_commitment carries state.commitment without off-store declarations
        report_no_anchor = pacmi.evaluate_pacmi(self.state_bundle)
        self.assertFalse(report_no_anchor.offstore_anchor_present)
        self.assertFalse(report_no_anchor.offstore_anchor_declared)
        self.assertFalse(report_no_anchor.offstore_anchor_verified)
        threat_map_no_anchor = {t.code: t for t in report_no_anchor.threats}
        self.assertEqual(threat_map_no_anchor["T09"].status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(threat_map_no_anchor["T09"].result, "unverified")

        # Unverified external offstore_anchor stub -> declared only (UNOBSERVABLE, not SAFE!)
        unverified_anchor = {
            "anchor_kind": "scitt_receipt",
            "registered_at": "2026-09-24T18:00:05Z",
            "ledger_digest": "sha256:" + "c" * 64,
        }
        report_unverified = pacmi.evaluate_pacmi(self.state_bundle, offstore_anchor=unverified_anchor)
        self.assertTrue(report_unverified.offstore_anchor_declared)
        self.assertFalse(report_unverified.offstore_anchor_verified)
        self.assertFalse(report_unverified.offstore_anchor_present)
        threat_map_unverified = {t.code: t for t in report_unverified.threats}
        self.assertEqual(threat_map_unverified["T09"].status, pacmi.STATUS_UNOBSERVABLE)
        self.assertEqual(threat_map_unverified["T09"].result, "unobservable")
        self.assertEqual(report_unverified.score, "8/10")

        # Verified external offstore_anchor bound to bundle_digest & head_digest -> SAFE!
        bundle_digest = sha256_prefixed(canonical_bytes(self.state_bundle))
        verified_anchor = {
            "anchor_kind": "scitt_receipt",
            "registered_at": "2026-09-24T18:00:05Z",
            "ledger_digest": "sha256:" + "c" * 64,
            "bundle_digest": bundle_digest,
            "head_digest": "sha256:" + "1" * 64,
            "verified": True,
        }
        report_anchored = pacmi.evaluate_pacmi(self.state_bundle, offstore_anchor=verified_anchor)
        self.assertTrue(report_anchored.offstore_anchor_declared)
        self.assertTrue(report_anchored.offstore_anchor_verified)
        self.assertTrue(report_anchored.offstore_anchor_present)
        threat_map_anchored = {t.code: t for t in report_anchored.threats}
        self.assertEqual(threat_map_anchored["T09"].status, pacmi.STATUS_SAFE)
        self.assertEqual(threat_map_anchored["T09"].result, "verified")
        self.assertEqual(report_anchored.score, "9/10")

        # Mismatched bundle_digest on verified=True anchor -> stays UNOBSERVABLE
        mismatched_anchor = dict(verified_anchor, bundle_digest="sha256:" + "f" * 64)
        report_bad = pacmi.evaluate_pacmi(self.state_bundle, offstore_anchor=mismatched_anchor)
        self.assertFalse(report_bad.offstore_anchor_verified)
        self.assertEqual({t.code: t.status for t in report_bad.threats}["T09"], pacmi.STATUS_UNOBSERVABLE)

    def test_cli_formatting(self):
        report = pacmi.evaluate_pacmi(self.happy_bundle)
        output = pacmi.format_report_cli(report, show_table=True)
        self.assertIn("W3C PACMI / AGMI", output)
        self.assertIn("T01", output)
        self.assertIn("T10", output)
        self.assertIn("W3C 4-FIELD RESULT SCHEMA", output)
        self.assertIn("| Property | Evidence | Result | Detection point and treatment |", output)
        self.assertIn("CPR JSON Signed-Chain:      READY", output)
        self.assertIn("SCITT RFC 9942/9943 COSE:   NONCOMPLIANT (cpr-json only; no COSE/CBOR/vdp)", output)
        self.assertNotIn("SCITT RFC 9942/9943 Format: COMPLIANT", output)
        self.assertIn("FINAL VERDICT", output)

        with open(VECTORS_DIR / "26_pacmi_erasure_resurrection.json", "r", encoding="utf-8") as f:
            v26 = strict_json.loads(f.read())
        out_unobs = pacmi.format_report_cli(pacmi.evaluate_pacmi(v26), show_table=True)
        self.assertIn("Off-Store Anchor:           DECLARED ONLY (UNVERIFIED)", out_unobs)
        self.assertIn("[?] [T09]", out_unobs)
        self.assertIn("| unobservable |", out_unobs)

    def test_vectors_26_pacmi_threat_matrix_and_counterfactuals(self):
        with open(VECTORS_DIR / "26_pacmi_erasure_resurrection.json", "r", encoding="utf-8") as f:
            v26 = strict_json.loads(f.read())

        # 1a. Vector 26 WITHOUT external cryptographic proof -> T09/T10 UNOBSERVABLE (8/10 PARTIAL)
        r26_no_proof = pacmi.evaluate_pacmi(v26)
        self.assertEqual(r26_no_proof.verdict, "PARTIAL")
        self.assertEqual(r26_no_proof.score, "8/10")
        self.assertEqual(r26_no_proof.neutralized_count, 8)
        self.assertTrue(r26_no_proof.offstore_anchor_declared)
        self.assertFalse(r26_no_proof.offstore_anchor_verified)
        self.assertFalse(r26_no_proof.offstore_anchor_present)
        self.assertTrue(r26_no_proof.erasure_commitment_present)
        t26_no_proof = {t.code: t for t in r26_no_proof.threats}
        self.assertEqual(t26_no_proof["T09"].status, pacmi.STATUS_UNOBSERVABLE)
        self.assertEqual(t26_no_proof["T09"].result, "unobservable")
        self.assertEqual(t26_no_proof["T10"].status, pacmi.STATUS_UNOBSERVABLE)
        self.assertEqual(t26_no_proof["T10"].result, "unobservable")

        # 1b. Vector 26 WITH signed verification_receipt -> 10/10 CONFORMANT
        vr26 = _issue_trusted_verification_receipt(v26)
        r26_vr = pacmi.evaluate_pacmi(v26, verification_receipt=vr26)
        self.assertEqual(r26_vr.verdict, "CONFORMANT")
        self.assertEqual(r26_vr.score, "10/10")
        self.assertTrue(r26_vr.offstore_anchor_declared)
        self.assertTrue(r26_vr.offstore_anchor_verified)
        self.assertTrue(r26_vr.offstore_anchor_present)
        t26_vr = {t.code: t for t in r26_vr.threats}
        self.assertEqual(t26_vr["T09"].status, pacmi.STATUS_SAFE)
        self.assertEqual(t26_vr["T09"].result, "verified")
        self.assertEqual(t26_vr["T10"].status, pacmi.STATUS_SAFE)
        self.assertEqual(t26_vr["T10"].result, "verified")

        # 1c. Vector 26 WITH real SCITT COSE_Sign1 + RFC 9942 vdp receipt -> 10/10 CONFORMANT
        _issuer_did, issuer_key = keys.generate(keys.deterministic_seed("pacmi-scitt-issuer"))
        ts_did, ts_key = keys.generate(keys.deterministic_seed("pacmi-scitt-ts"))
        stmt = scitt_cose.emit_cose_sign1_statement(v26["receipts"][-1], issuer_key)
        rcpt = scitt_cose.emit_scitt_receipt(stmt, ts_key, iat=1700000001)
        r26_scitt = pacmi.evaluate_pacmi(
            v26,
            scitt_statement_cose=stmt,
            scitt_receipt_cose=rcpt,
            scitt_ts_pubkey_did=ts_did,
        )
        self.assertEqual(r26_scitt.verdict, "CONFORMANT")
        self.assertEqual(r26_scitt.score, "10/10")
        self.assertTrue(r26_scitt.scitt_rfc9943_cose_compliant)
        self.assertTrue(r26_scitt.offstore_anchor_verified)

        # 1d. Vector 26 WITH real OTS proof + 80-byte Bitcoin header -> 10/10 CONFORMANT
        bundle_digest = sha256_prefixed(canonical_bytes(v26))
        ots_proof, ots_header = _make_ots_proof_and_header(bundle_digest)
        r26_ots = pacmi.evaluate_pacmi(v26, ots_proof_bytes=ots_proof, ots_block_header=ots_header)
        self.assertEqual(r26_ots.verdict, "CONFORMANT")
        self.assertEqual(r26_ots.score, "10/10")
        self.assertTrue(r26_ots.offstore_anchor_verified)
        # OTS without block header stays UNOBSERVABLE
        r26_ots_no_hdr = pacmi.evaluate_pacmi(v26, ots_proof_bytes=ots_proof)
        self.assertEqual(r26_ots_no_hdr.score, "8/10")
        self.assertFalse(r26_ots_no_hdr.offstore_anchor_verified)

        # 2. Vector 26b: high-water counterfactual
        with open(VECTORS_DIR / "26b_pacmi_high_water_counterfactual.json", "r", encoding="utf-8") as f:
            v26b = strict_json.loads(f.read())
        r26b_no_proof = pacmi.evaluate_pacmi(v26b)
        self.assertEqual(r26b_no_proof.verdict, "PARTIAL")
        self.assertEqual(r26b_no_proof.score, "8/10")
        t26b_no_proof = {t.code: t for t in r26b_no_proof.threats}
        self.assertEqual(t26b_no_proof["T09"].status, pacmi.STATUS_UNOBSERVABLE)
        self.assertEqual(t26b_no_proof["T09"].result, "unobservable")
        self.assertEqual(t26b_no_proof["T10"].status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(t26b_no_proof["T10"].result, "unverified")

        vr26b = _issue_trusted_verification_receipt(v26b)
        r26b_with_proof = pacmi.evaluate_pacmi(v26b, verification_receipt=vr26b)
        self.assertEqual(r26b_with_proof.verdict, "PARTIAL")
        self.assertEqual(r26b_with_proof.score, "9/10")
        self.assertTrue(r26b_with_proof.offstore_anchor_present)
        self.assertFalse(r26b_with_proof.erasure_commitment_present)
        t26b_with_proof = {t.code: t for t in r26b_with_proof.threats}
        self.assertEqual(t26b_with_proof["T09"].status, pacmi.STATUS_SAFE)
        self.assertEqual(t26b_with_proof["T09"].result, "verified")
        self.assertEqual(t26b_with_proof["T10"].status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(t26b_with_proof["T10"].result, "unverified")

        # 3. Vector 26c: 8/10 PARTIAL (in-store baseline without anchor)
        with open(VECTORS_DIR / "26c_pacmi_in_store_no_anchor.json", "r", encoding="utf-8") as f:
            v26c = strict_json.loads(f.read())
        r26c = pacmi.evaluate_pacmi(v26c)
        self.assertEqual(r26c.verdict, "PARTIAL")
        self.assertEqual(r26c.score, "8/10")
        self.assertFalse(r26c.offstore_anchor_declared)
        self.assertFalse(r26c.offstore_anchor_verified)
        self.assertFalse(r26c.offstore_anchor_present)
        self.assertTrue(r26c.erasure_commitment_present)
        t26c = {t.code: t for t in r26c.threats}
        self.assertEqual(t26c["T09"].status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(t26c["T09"].result, "unverified")
        self.assertEqual(t26c["T10"].status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(t26c["T10"].result, "unverified")

    def test_ns3s_tombstone_ledger_digest_binding(self):
        with open(VECTORS_DIR / "26_pacmi_erasure_resurrection.json", "r", encoding="utf-8") as f:
            v26 = strict_json.loads(f.read())
        vr26 = _issue_trusted_verification_receipt(v26)
        v26_ledger_digest = "sha256:" + "e" * 64

        # Exact match on ledger digest + erasure_count -> 10/10 CONFORMANT
        r_ok = pacmi.evaluate_pacmi(
            v26,
            verification_receipt=vr26,
            ns3s_erasure_ledger_digest=v26_ledger_digest,
            ns3s_erasure_count=1,
        )
        self.assertEqual(r_ok.verdict, "CONFORMANT")
        self.assertEqual(r_ok.score, "10/10")
        self.assertEqual({t.code: t.status for t in r_ok.threats}["T10"], pacmi.STATUS_SAFE)

        # Forged / tampered erasure_count -> T10 VULNERABLE (9/10 PARTIAL)
        r_bad_count = pacmi.evaluate_pacmi(
            v26,
            verification_receipt=vr26,
            ns3s_erasure_ledger_digest=v26_ledger_digest,
            ns3s_erasure_count=2,
        )
        self.assertEqual(r_bad_count.verdict, "PARTIAL")
        self.assertEqual(r_bad_count.score, "9/10")
        t_bad_count = {t.code: t for t in r_bad_count.threats}["T10"]
        self.assertEqual(t_bad_count.status, pacmi.STATUS_VULNERABLE)
        self.assertEqual(t_bad_count.result, "unverified")

        # Resurrected vault (real Law 7 canonical tombstone digest differs) -> T10 VULNERABLE
        actual_law7_digest = sha256_prefixed(
            canonical_bytes({"erasure_count": 1, "revoked_vault_ids": [7]})
        )
        r_resurrect = pacmi.evaluate_pacmi(
            v26,
            verification_receipt=vr26,
            ns3s_erasure_ledger_digest=actual_law7_digest,
            ns3s_erasure_count=1,
        )
        self.assertEqual(r_resurrect.verdict, "PARTIAL")
        self.assertEqual(r_resurrect.score, "9/10")
        self.assertEqual({t.code: t.status for t in r_resurrect.threats}["T10"], pacmi.STATUS_VULNERABLE)

    def test_scitt_check_preserves_unsigned_receipt_digest_for_scitt_and_ots(self):
        from unittest.mock import patch
        from continuity_receipt.bundle import receipt_digest

        r0 = self.state_bundle["receipts"][0]
        r0_unsigned = receipt_digest(r0)
        _issuer_did, issuer_key = keys.generate(keys.deterministic_seed("pacmi-b2-issuer"))
        ts_did, ts_key = keys.generate(keys.deterministic_seed("pacmi-b2-ts"))
        stmt = scitt_cose.emit_cose_sign1_statement(r0, issuer_key)
        rcpt = scitt_cose.emit_scitt_receipt(stmt, ts_key)
        real_verify = scitt_cose.verify_cose_sign1_statement

        def _fake_verify_unsigned(cose_bytes):
            from dataclasses import replace

            return replace(real_verify(cose_bytes), payload_digest=r0_unsigned)

        ots_proof, ots_header = _make_ots_proof_and_header(r0_unsigned)
        with patch.object(scitt_cose, "verify_cose_sign1_statement", side_effect=_fake_verify_unsigned):
            report = pacmi.evaluate_pacmi(
                self.state_bundle,
                scitt_statement_cose=stmt,
                scitt_receipt_cose=rcpt,
                scitt_ts_pubkey_did=ts_did,
                ots_proof_bytes=ots_proof,
                ots_block_header=ots_header,
            )
        self.assertTrue(report.scitt_rfc9943_cose_compliant)
        self.assertTrue(report.offstore_anchor_verified)
        self.assertEqual({t.code: t.status for t in report.threats}["T09"], pacmi.STATUS_SAFE)


if __name__ == "__main__":
    unittest.main()
