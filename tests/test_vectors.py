"""Verify every vector against its expected verdict (vectors/manifest.json)."""
import json
import contextlib
import io
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from continuity_receipt import keys, records, verify_bundle  # noqa: E402
from continuity_receipt.bundle import TaskChain, receipt_digest  # noqa: E402

VECTORS = ROOT / "vectors"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text(encoding="utf-8"))
MANIFEST["vectors"] += json.loads((VECTORS / "manifest-0.5.json").read_text(encoding="utf-8"))["vectors"]
MANIFEST["vectors"] += json.loads((VECTORS / "manifest-0.6.json").read_text(encoding="utf-8"))["vectors"]


class TestVectors(unittest.TestCase):
    def test_all_vectors(self):
        for entry in MANIFEST["vectors"]:
            name = entry["file"]
            path = VECTORS / name
            self.assertTrue(path.exists(), f"missing vector {name}; run tools/make_vectors.py")
            bundle = json.loads(path.read_text(encoding="utf-8"))
            result = verify_bundle(bundle, require_anchor=entry["require_anchor"])
            self.assertEqual(
                result.verdict,
                entry["expected_verdict"],
                f"{name}: {result.verdict} != {entry['expected_verdict']} — {result.errors}",
            )
            self.assertEqual(
                result.codes(),
                entry["expected_codes"],
                f"{name}: expected codes {entry['expected_codes']}, got {result.codes()}",
            )
            if entry.get("expected_code"):
                self.assertEqual(
                    entry.get("primary_code"),
                    entry["expected_code"],
                    f"{name}: primary_code != expected_code",
                )
                self.assertIn(
                    entry["expected_code"],
                    result.codes(),
                    f"{name}: expected error {entry['expected_code']}, got {result.codes()}",
                )

    def test_unsupported_spec_refused(self):
        bundle = json.loads((VECTORS / "01_happy_minimal.json").read_text(encoding="utf-8"))
        bundle["spec"] = "continuity-receipt/9.9"
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "UNTRUSTED")
        self.assertIn("version_unsupported", result.codes())


class TestChainHead(unittest.TestCase):
    """0.6 chain_head: commitment semantics beyond the verdict table."""

    def test_head_anchor_missing_is_provisional(self):
        bundle = json.loads((VECTORS / "25d_head_anchor_missing.json").read_text(encoding="utf-8"))
        result = verify_bundle(bundle, require_anchor=True)
        self.assertEqual(result.verdict, "PROVISIONAL")
        self.assertIn("head_anchor_missing", result.provisional_reasons)

    def test_head_absent_makes_no_claim(self):
        bundle = json.loads((VECTORS / "24_authority_grant.json").read_text(encoding="utf-8"))
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "TRUSTED")
        self.assertNotIn("chain_head", result.summary)

    def test_head_anchored_reports_summary(self):
        bundle = json.loads((VECTORS / "25f_head_anchor_valid.json").read_text(encoding="utf-8"))
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "TRUSTED")
        self.assertEqual(result.summary.get("chain_head", {}).get("anchored"), "opentimestamps")

    def test_head_shape_refused(self):
        bundle = json.loads((VECTORS / "25a_head_valid.json").read_text(encoding="utf-8"))
        bundle["chain_head"] = "not-an-object"
        result = verify_bundle(bundle)
        self.assertEqual(result.verdict, "UNTRUSTED")
        self.assertIn("malformed", result.codes())


class TestTruthfulObservability(unittest.TestCase):
    """0.6 negative_scope, cross_layer_anchors, and causal_relations checks."""

    def _resign(self, bundle: dict) -> dict:
        did, key = keys.generate(keys.deterministic_seed("truthful-obs-06-vector-key"))
        prev = None
        for idx, r in enumerate(bundle["receipts"]):
            r["seq"] = idx
            r["prev"] = prev
            unsigned = {k: v for k, v in r.items() if k != "sig"}
            r["sig"] = records.sign_receipt(unsigned, key, did)["sig"]
            prev = receipt_digest(r)
        return bundle

    def test_27c_require_anchor_marks_declared_only_provisional(self):
        bundle = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        default_res = verify_bundle(bundle, require_anchor=False)
        self.assertEqual(default_res.verdict, "TRUSTED")
        self.assertEqual(
            default_res.summary.get("unobservable_anchors"),
            ["stiefel_ns3s:sha256:" + "a" * 64],
        )

        strict_res = verify_bundle(bundle, require_anchor=True)
        self.assertEqual(strict_res.verdict, "PROVISIONAL")
        self.assertIn(
            "cross_layer_anchor_unverified:stiefel_ns3s:sha256:" + "a" * 64,
            strict_res.provisional_reasons,
        )

    def test_27d_emits_both_erased_content_and_relation_unknown(self):
        bundle = json.loads(
            (VECTORS / "27d_relation_unknown_and_disclosed_erasure.json").read_text(encoding="utf-8")
        )
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "INSUFFICIENT_EVIDENCE")
        self.assertTrue(any(r.startswith("erased_content:") for r in res.insufficient_reasons))
        self.assertIn("relation_unknown:sha256:" + "b" * 64, res.insufficient_reasons)

    def test_negative_scope_unchecked_status_verified_refused_and_summary_recorded(self):
        bundle = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        bundle.pop("cross_layer_anchors", None)
        bundle["receipts"][3]["body"]["negative_scope"] = {
            "unchecked": [{"item": "net_egress_body", "status": "unobservable"}],
            "claims": [{"item": "pass_verified", "status": "verified", "proof_ref": receipt_digest(bundle["receipts"][0])}],
        }
        self._resign(bundle)
        ok_res = verify_bundle(bundle)
        self.assertEqual(ok_res.verdict, "TRUSTED")
        self.assertEqual(ok_res.summary.get("unobservable_claims"), ["net_egress_body"])

        # Setting unchecked status to verified triggers claim_contradiction
        bundle["receipts"][3]["body"]["negative_scope"]["unchecked"][0]["status"] = "verified"
        self._resign(bundle)
        bad_res = verify_bundle(bundle)
        self.assertEqual(bad_res.verdict, "UNTRUSTED")
        self.assertEqual(bad_res.codes(), ["claim_contradiction"])

    def test_cross_layer_proof_attached_and_invalid_shapes(self):
        bundle = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        r0_digest = receipt_digest(bundle["receipts"][0])
        bundle["cross_layer_anchors"] = [
            {
                "layer": "scitt",
                "anchor_type": "cose_vdp",
                "reference": r0_digest,
                "binding_mode": "proof_attached",
                "proof_ref": r0_digest,
            }
        ]
        ok_res = verify_bundle(bundle)
        self.assertEqual(ok_res.verdict, "TRUSTED")
        self.assertNotIn("unobservable_anchors", ok_res.summary)

        bundle["cross_layer_anchors"][0]["proof_ref"] = "sha256:" + "9" * 64
        unbacked = verify_bundle(bundle)
        self.assertEqual(unbacked.verdict, "UNTRUSTED")
        self.assertEqual(unbacked.codes(), ["unbacked_verification_claim"])

        bundle["cross_layer_anchors"][0]["binding_mode"] = "bogus"
        bad_shape = verify_bundle(bundle)
        self.assertEqual(bad_shape.verdict, "UNTRUSTED")
        self.assertEqual(bad_shape.codes(), ["anchor_invalid"])

    def test_causal_relations_future_ref_is_insufficient(self):
        bundle = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        bundle.pop("cross_layer_anchors", None)
        term_digest = receipt_digest(bundle["receipts"][-1])
        bundle["receipts"][2]["body"]["causal_relations"] = [
            {"ref": term_digest, "relation": "parent"}
        ]
        self._resign(bundle)
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "INSUFFICIENT_EVIDENCE")
        self.assertIn(f"relation_unknown:{term_digest}", res.insufficient_reasons)

    def test_self_backing_proof_ref_refused_unless_anchored(self):
        from continuity_receipt.verify import _is_backed_ref

        bundle = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        bundle.pop("cross_layer_anchors", None)
        r0_digest = receipt_digest(bundle["receipts"][0])
        r3_digest = receipt_digest(bundle["receipts"][3])

        # Self-backing refused unless backed by an anchors[] entry
        self.assertFalse(_is_backed_ref(r3_digest, r3_digest, {r3_digest}, set()))
        self.assertTrue(_is_backed_ref(r3_digest, r3_digest, {r3_digest}, {r3_digest}))
        # Distinct sig-verified receipt digest accepted
        self.assertTrue(_is_backed_ref(r0_digest, r3_digest, {r0_digest, r3_digest}, set()))
        # Bundle-level (self_digest=None) accepts sig-verified receipt digest
        self.assertTrue(_is_backed_ref(r0_digest, None, {r0_digest}, set()))

        # End-to-end: distinct receipt digest in negative_scope.claims stays TRUSTED
        bundle["receipts"][3]["body"]["negative_scope"] = {
            "claims": [{"item": "egress_isolated", "status": "verified", "proof_ref": r0_digest}]
        }
        self._resign(bundle)
        self.assertEqual(verify_bundle(bundle).verdict, "TRUSTED")

    def test_backed_refs_duplicate_receipt_id_anchored_and_07_refused(self):
        import copy

        base = json.loads((VECTORS / "27c_cross_layer_declared_only.json").read_text(encoding="utf-8"))
        base.pop("cross_layer_anchors", None)
        r0_digest = base["receipts"][1]["prev"]
        r0_id = base["receipts"][0]["receipt_id"]

        # 0.7 remains schema-only and is not activated in SUPPORTED_SPECS.
        v07 = copy.deepcopy(base)
        v07["spec"] = "continuity-receipt/0.7"
        res_07 = verify_bundle(v07)
        self.assertEqual(res_07.verdict, "UNTRUSTED")
        self.assertIn("version_unsupported", res_07.codes())

        # Tamper r0 signature so r0 is excluded from sig_refs while keeping r0's unsigned digest.
        unanchored = copy.deepcopy(base)
        unanchored["receipts"][0]["sig"]["value"] = "A" * 86
        unanchored["receipts"][3]["body"]["negative_scope"] = {
            "claims": [{"item": "egress_isolated", "status": "verified", "proof_ref": r0_digest}]
        }
        res_unanchored = verify_bundle(unanchored)
        self.assertIn("bad_signature", res_unanchored.codes())
        self.assertIn("unbacked_verification_claim", res_unanchored.codes())

        # Adding a valid anchors[] entry for r0 backs proof_ref via anchor_refs.
        anchored = copy.deepcopy(unanchored)
        anchored["anchors"] = [
            {"target": r0_id, "hash": r0_digest, "anchor": {"type": "opentimestamps", "proof": "demo"}}
        ]
        res_anchored = verify_bundle(anchored)
        self.assertIn("bad_signature", res_anchored.codes())
        self.assertNotIn("unbacked_verification_claim", res_anchored.codes())

        # Appending a malformed duplicate receipt with the same receipt_id clears the last-wins anchor target.
        dup_malformed = copy.deepcopy(anchored)
        dup_malformed["receipts"].append(
            {"spec": "continuity-receipt/0.6", "receipt_id": r0_id, "type": "unknown.malformed"}
        )
        res_dup = verify_bundle(dup_malformed)
        self.assertIn("unbacked_verification_claim", res_dup.codes())


class TestPrimitives(unittest.TestCase):
    def test_raw_json_rejects_duplicate_members_and_cli_inputs(self):
        from continuity_receipt import strict_json, verify
        from continuity_receipt import verification

        self.assertEqual(strict_json.loads('{"a":1,"nested":{"b":2}}')["a"], 1)
        with self.assertRaisesRegex(ValueError, "duplicate JSON object member"):
            strict_json.loads('{"nested":{"b":1,"b":2}}')
        with tempfile.TemporaryDirectory() as directory:
            duplicate_bundle = Path(directory) / "bundle.json"
            duplicate_bundle.write_text('{"spec":"continuity-receipt/0.4","spec":"continuity-receipt/0.4","receipts":[]}', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(verify.main([str(duplicate_bundle)]), 1)
            duplicate_verification = Path(directory) / "verification.json"
            duplicate_verification.write_text('{"kind":"x","nested":{"v":1,"v":2}}', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(verification.main([str(duplicate_verification)]), 2)

    def test_canonical_determinism(self):
        from continuity_receipt.canon import canonical_bytes

        first = canonical_bytes({"b": 1, "a": [1, 2, {"d": "x", "c": True}]})
        second = canonical_bytes({"a": [1, 2, {"c": True, "d": "x"}], "b": 1})
        self.assertEqual(first, second)

    def test_float_rejected(self):
        from continuity_receipt.canon import canonical_bytes

        with self.assertRaises(ValueError):
            canonical_bytes({"amount": 1.5})

    def test_did_key_roundtrip(self):
        did, key = keys.generate(keys.deterministic_seed("roundtrip"))
        pub = key.public_key()
        self.assertEqual(keys.pubkey_to_did_key(pub), did)
        self.assertIsNotNone(keys.did_key_to_pubkey(did))

    def test_chain_link_tamper_detected(self):
        did, key = keys.generate(keys.deterministic_seed("chain"))
        chain = TaskChain(spec="continuity-receipt/0.2")
        chain.add("session.pass.created", "gate", did, key, {
            "gate_id": "g", "mandala_class": "gate-lite",
            "quotas": {}, "expires_at": "2026-09-18T00:00:00Z",
            "policy_version": "p", "mandate_ref": "sha256:" + "0" * 64,
            "agent_id": "did:key:zTest",
        })
        chain.add("task.termination", "gate", did, key, {
            "reason": "completed", "limits_at_stop": {}, "remaining": {},
        })
        digest_before = receipt_digest(chain.receipts[1])
        chain.receipts[1]["body"]["reason"] = "killed"
        self.assertNotEqual(digest_before, receipt_digest(chain.receipts[1]))

    def test_attestation_view_excludes_attestation(self):
        did, key = keys.generate(keys.deterministic_seed("attest-view"))
        body = {
            "request_hash": "sha256:" + "1" * 64,
            "response_hash": "sha256:" + "2" * 64,
            "counterparty": {"id": did},
        }
        body["counterparty"]["attestation"] = records.sign_body_attestation(body, key, did)
        view = records.attestation_view(body)
        self.assertNotIn("attestation", view["counterparty"])

    def test_supported_specs(self):
        self.assertIn("continuity-receipt/0.1", records.SUPPORTED_SPECS)
        self.assertIn("continuity-receipt/0.2", records.SUPPORTED_SPECS)
        self.assertIn("continuity-receipt/0.3", records.SUPPORTED_SPECS)
        self.assertIn("continuity-receipt/0.4", records.SUPPORTED_SPECS)
        self.assertIn("continuity-receipt/0.5", records.SUPPORTED_SPECS)
        self.assertEqual(records.SPEC_ID, "continuity-receipt/0.5")


if __name__ == "__main__":
    unittest.main(verbosity=2)
