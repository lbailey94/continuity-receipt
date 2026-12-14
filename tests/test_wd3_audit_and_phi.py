"""WD3-06 tests: 12-stage audit ordering, fail_fast, eval_time replay, and PHI disclosure invariants."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from continuity_receipt import disclose, keys, records, verify_bundle
from continuity_receipt.bundle import TaskChain, receipt_digest
from continuity_receipt.canon import canonical_bytes, commit_field
from continuity_receipt.disclose import main as disclose_main
from continuity_receipt.verify import main as verify_main

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors"

MULTI_CODE_EXPECTED = {
    "03_tampered_body.json": ["bad_signature", "chain_break"],
    "14a_revoked_key.json": ["key_revoked", "key_revoked", "key_revoked", "key_revoked"],
    "17b_offeree_mismatch.json": ["offeree_mismatch", "agreement_issuer_mismatch"],
    "22f_legacy_state_type.json": ["unknown_type", "chain_break"],
    "24c_authority_before_grant.json": ["authority_before_grant", "authority_before_grant"],
    "24e_authority_agent_mismatch.json": ["authority_agent_mismatch", "authority_agent_mismatch"],
    "24g_legacy_authority_type.json": ["unknown_type", "chain_break"],
}


def load_all_manifest_entries() -> list[dict]:
    entries = []
    for name in ("manifest.json", "manifest-0.5.json", "manifest-0.6.json"):
        entries.extend(json.loads((VECTORS / name).read_text(encoding="utf-8"))["vectors"])
    return entries


def make_statement(did: str, key, revoked_at: str) -> dict:
    statement = {"key": did, "revoked_at": revoked_at}
    statement["sig"] = {
        "alg": "ed25519",
        "value": keys.sign(key, canonical_bytes(statement)),
    }
    return statement


def make_phi_bundle(did: str, key, issued_at: str = "2026-01-10T00:00:00Z") -> dict:
    chain = TaskChain(spec="continuity-receipt/0.5")
    for seq, (rtype, body) in enumerate(
        [
            (
                "session.pass.created",
                {
                    "gate_id": "gate-phi-test",
                    "mandala_class": "local",
                    "quotas": {"cpu_ms": 1000, "mem_mb": 128, "disk_mb": 16, "wall_ms": 60000},
                    "expires_at": "2026-12-31T00:00:00Z",
                    "policy_version": "1.0.0",
                    "mandate_ref": "sha256:" + "1" * 64,
                    "agent_id": "agent-phi",
                },
            ),
            (
                "delivery.attestation",
                {
                    "request_hash": "sha256:" + "2" * 64,
                    "response_hash": "sha256:" + "3" * 64,
                    "counterparty": {"id": "counterparty-phi"},
                    "spec_ref": "PATIENT_PHI_ALPHA_9981",
                    "quality_flags": ["PHI_BETA_TOKEN_4412"],
                },
            ),
            (
                "task.termination",
                {
                    "reason": "completed",
                    "limits_at_stop": {"cpu_ms": 10, "wall_ms": 100, "spend_minor": 0, "currency": "USD"},
                    "remaining": {"cpu_ms": 990, "wall_ms": 59900},
                },
            ),
        ]
    ):
        prev = receipt_digest(chain.receipts[-1]) if chain.receipts else None
        env = records.new_envelope(
            chain.task_id,
            "gate",
            did,
            rtype,
            seq,
            prev,
            body,
            spec="continuity-receipt/0.5",
            issued_at=issued_at,
        )
        chain.receipts.append(records.sign_receipt(env, key, did))
    return chain.bundle()


class TestAuditOrderingAndFailFast(unittest.TestCase):
    def test_all_80_vectors_exact_ordered_expected_codes(self):
        entries = load_all_manifest_entries()
        self.assertEqual(len(entries), 80)
        for entry in entries:
            bundle = json.loads((VECTORS / entry["file"]).read_text(encoding="utf-8"))
            result = verify_bundle(bundle, require_anchor=entry["require_anchor"])
            self.assertEqual(result.verdict, entry["expected_verdict"], entry["file"])
            self.assertEqual(result.codes(), entry["expected_codes"], entry["file"])
            self.assertEqual(entry["primary_code"], entry["expected_code"], entry["file"])
            self.assertNotIn("fail_fast", result.summary, entry["file"])
            self.assertNotIn("evaluation", result.summary, entry["file"])

        for filename, expected in MULTI_CODE_EXPECTED.items():
            matched = [e for e in entries if e["file"] == filename]
            self.assertEqual(len(matched), 1, filename)
            self.assertEqual(matched[0]["expected_codes"], expected, filename)

    def test_fail_fast_returns_primary_code_on_all_42_untrusted_vectors(self):
        entries = load_all_manifest_entries()
        untrusted_count = 0
        for entry in entries:
            bundle = json.loads((VECTORS / entry["file"]).read_text(encoding="utf-8"))
            result = verify_bundle(
                bundle,
                require_anchor=entry["require_anchor"],
                fail_fast=True,
            )
            self.assertIs(result.summary.get("fail_fast"), True, entry["file"])
            self.assertEqual(result.verdict, entry["expected_verdict"], entry["file"])
            if entry["expected_verdict"] == "UNTRUSTED":
                untrusted_count += 1
                self.assertEqual(len(result.errors), 1, entry["file"])
                self.assertEqual(result.codes(), [entry["primary_code"]], entry["file"])
                for key in ("receipts", "types", "issuers", "terminated", "settled"):
                    self.assertIn(key, result.summary, f"{entry['file']} missing {key}")
            else:
                self.assertEqual(result.errors, [], entry["file"])
        self.assertEqual(untrusted_count, 42)

    def test_cli_fail_fast_verify_and_disclose(self):
        vector_path = VECTORS / "03_tampered_body.json"
        for runner, argv in (
            (verify_main, [str(vector_path), "--fail-fast"]),
            (disclose_main, ["verify", "--bundle", str(vector_path), "--fail-fast"]),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = runner(argv)
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["verdict"], "UNTRUSTED")
            self.assertEqual([e["code"] for e in payload["errors"]], ["bad_signature"])
            self.assertIs(payload["summary"]["fail_fast"], True)


class TestEvalTimeSnapshotReplay(unittest.TestCase):
    def setUp(self):
        self.did, self.key = keys.generate(keys.deterministic_seed("wd3-eval-time"))
        self.other_did, self.other_key = keys.generate(keys.deterministic_seed("wd3-eval-time-other"))

    def test_invalid_eval_time_rejected_fail_closed(self):
        bundle = make_phi_bundle(self.did, self.key)
        for bad_ts in ("not-a-timestamp", "2026-01-10", "2026-01-10T00:00:60Z", ""):
            result = verify_bundle(bundle, eval_time=bad_ts)
            self.assertEqual(result.verdict, "UNTRUSTED", bad_ts)
            self.assertEqual(result.codes(), ["malformed"], bad_ts)
            self.assertNotIn("evaluation", result.summary, bad_ts)

    def test_receipt_after_eval_time_is_insufficient_evidence(self):
        bundle = make_phi_bundle(self.did, self.key, issued_at="2026-06-02T00:00:00Z")
        result = verify_bundle(bundle, eval_time="2026-06-01T00:00:00Z")
        self.assertEqual(result.verdict, "INSUFFICIENT_EVIDENCE")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.summary["evaluation"], {"eval_time": "2026-06-01T00:00:00Z"})
        expected_reasons = [f"after_eval_time:{r['receipt_id']}" for r in bundle["receipts"]]
        self.assertEqual(result.insufficient_reasons, expected_reasons)

    def test_revocation_snapshot_replay_and_fail_closed_bad_sig(self):
        bundle = make_phi_bundle(self.did, self.key, issued_at="2026-01-10T00:00:00Z")
        stmt_early_other = make_statement(self.other_did, self.other_key, "2026-01-05T00:00:00Z")
        stmt_late_issuer = make_statement(self.did, self.key, "2026-01-08T00:00:00Z")
        # At 2026-01-06: only stmt_early_other (<= eval_time) applies; issuer revocation is ignored,
        # while receipts issued on 2026-01-10 are after eval_time. Let's also test with issued_at <= eval_time:
        bundle_early = make_phi_bundle(self.did, self.key, issued_at="2026-01-10T00:00:00Z")
        stmt_after_eval = make_statement(self.did, self.key, "2026-02-01T00:00:00Z")

        # Snapshot before issuer revocation (2026-01-15): trusted, 1 of 2 revocations applied.
        res_before = verify_bundle(
            bundle_early,
            external_revocations=[stmt_early_other, stmt_after_eval],
            eval_time="2026-01-15T00:00:00Z",
        )
        self.assertEqual(res_before.verdict, "TRUSTED")
        self.assertEqual(
            res_before.summary["evaluation"],
            {
                "eval_time": "2026-01-15T00:00:00Z",
                "revocations_applied": 1,
                "revocations_total": 2,
            },
        )

        # Snapshot at/after issuer revocation (2026-02-01), with bundle issued after revocation:
        bundle_late = make_phi_bundle(self.did, self.key, issued_at="2026-02-05T00:00:00Z")
        res_after = verify_bundle(
            bundle_late,
            external_revocations=[stmt_early_other, stmt_after_eval],
            eval_time="2026-02-10T00:00:00Z",
        )
        self.assertEqual(res_after.verdict, "UNTRUSTED")
        self.assertEqual(res_after.codes(), ["key_revoked", "key_revoked", "key_revoked"])
        self.assertEqual(
            res_after.summary["evaluation"],
            {
                "eval_time": "2026-02-10T00:00:00Z",
                "revocations_applied": 2,
                "revocations_total": 2,
            },
        )

        # Forged statement dated AFTER eval_time must still fail closed!
        forged = make_statement(self.did, self.other_key, "2099-01-01T00:00:00Z")
        res_forged = verify_bundle(
            bundle_early,
            external_revocations=[forged],
            eval_time="2026-01-15T00:00:00Z",
        )
        self.assertEqual(res_forged.verdict, "UNTRUSTED")
        self.assertEqual(res_forged.codes(), ["bad_revocation"])
        self.assertEqual(
            res_forged.summary["evaluation"],
            {
                "eval_time": "2026-01-15T00:00:00Z",
                "revocations_applied": 0,
                "revocations_total": 1,
            },
        )

        # Also test CLI --eval-time + --revocations in both verify.main and disclose.main.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bpath = tmp_path / "bundle.json"
            rpath = tmp_path / "revocations.json"
            bpath.write_text(json.dumps(bundle_early), encoding="utf-8")
            rpath.write_text(
                json.dumps(
                    {
                        "kind": "continuity-receipt-revocations",
                        "version": 1,
                        "statements": [stmt_early_other, stmt_after_eval],
                    }
                ),
                encoding="utf-8",
            )
            for runner, argv in (
                (verify_main, [str(bpath), "--revocations", str(rpath), "--eval-time", "2026-01-15T00:00:00Z"]),
                (
                    disclose_main,
                    ["verify", "--bundle", str(bpath), "--revocations", str(rpath), "--eval-time", "2026-01-15T00:00:00Z"],
                ),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = runner(argv)
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["verdict"], "TRUSTED")
                self.assertEqual(payload["summary"]["evaluation"]["revocations_applied"], 1)
                self.assertEqual(payload["summary"]["evaluation"]["revocations_total"], 2)


class TestPhiSelectiveDisclosureInvariants(unittest.TestCase):
    def setUp(self):
        self.did, self.key = keys.generate(keys.deterministic_seed("wd3-phi-disclosure"))
        self.bundle = make_phi_bundle(self.did, self.key)

    def test_required_field_redaction_refused(self):
        for req_path in (
            "receipts[0].body.gate_id",
            "receipts[1].body.request_hash",
            "receipts[2].body.reason",
        ):
            with self.assertRaises(ValueError):
                disclose.redact(self.bundle, [req_path], signer=(self.key, self.did))

        # Manual required-field redaction in a signed bundle is rejected as redacted_required.
        tampered = copy.deepcopy(self.bundle)
        tampered["receipts"][2]["body"]["reason"] = {
            "redacted": True,
            "commit": commit_field("aa" * 16, "completed"),
        }
        tampered["receipts"][2] = records.sign_receipt(
            {k: v for k, v in tampered["receipts"][2].items() if k != "sig"},
            self.key,
            self.did,
        )
        res = verify_bundle(tampered)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("redacted_required", res.codes())

    def test_zero_plaintext_and_salt_leakage_and_minimal_reveal_isolation(self):
        path_a = "receipts[1].body.spec_ref"
        path_b = "receipts[1].body.quality_flags"
        salt_a = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        salt_b = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

        redacted, full_map = disclose.redact(
            self.bundle,
            [path_a, path_b],
            salts={path_a: salt_a, path_b: salt_b},
            signer=(self.key, self.did),
        )

        res_redacted = verify_bundle(redacted)
        self.assertEqual(res_redacted.verdict, "PROVISIONAL")
        self.assertEqual(res_redacted.errors, [])
        self.assertEqual(
            sorted(res_redacted.provisional_reasons),
            sorted([f"redacted_without_disclosure:{path_a}", f"redacted_without_disclosure:{path_b}"]),
        )

        # Zero leakage of plaintexts or salts in redacted bundle and VerifyResult.as_dict()
        redacted_blob = json.dumps(redacted)
        result_blob = json.dumps(res_redacted.as_dict())
        for secret in ("PATIENT_PHI_ALPHA_9981", "PHI_BETA_TOKEN_4412", salt_a, salt_b):
            self.assertNotIn(secret, redacted_blob)
            self.assertNotIn(secret, result_blob)

        # Minimal reveal(path_a): discloses ONLY path_a; zero trace of path_b's plaintext or salt.
        partial_pkg = disclose.reveal(redacted, full_map, [path_a])
        partial_blob = json.dumps(partial_pkg)
        self.assertIn("PATIENT_PHI_ALPHA_9981", partial_blob)
        self.assertIn(salt_a, partial_blob)
        self.assertNotIn("PHI_BETA_TOKEN_4412", partial_blob)
        self.assertNotIn(salt_b, partial_blob)

        res_partial = verify_bundle(partial_pkg)
        self.assertEqual(res_partial.verdict, "PROVISIONAL")
        self.assertEqual(res_partial.errors, [])
        self.assertEqual(res_partial.provisional_reasons, [f"redacted_without_disclosure:{path_b}"])
        self.assertNotIn("PHI_BETA_TOKEN_4412", json.dumps(res_partial.as_dict()))
        self.assertNotIn(salt_b, json.dumps(res_partial.as_dict()))

        # Full reveal verifies as TRUSTED.
        full_pkg = disclose.reveal(redacted, full_map, [path_a, path_b])
        res_full = verify_bundle(full_pkg)
        self.assertEqual(res_full.verdict, "TRUSTED")

        # commit_mismatch when disclosed value is altered.
        bad_pkg = copy.deepcopy(full_pkg)
        bad_pkg["disclosure_map"][path_a]["value"] = "TAMPERED_PHI_VALUE"
        res_bad = verify_bundle(bad_pkg)
        self.assertEqual(res_bad.verdict, "UNTRUSTED")
        self.assertEqual(res_bad.codes(), ["commit_mismatch"])

    def test_erased_content_is_insufficient_evidence_with_intact_signatures(self):
        erased_bundle = copy.deepcopy(self.bundle)
        salt = "33" * 16
        erased_bundle["receipts"][1]["body"]["spec_ref"] = {
            "redacted": True,
            "commit": commit_field(salt, "PATIENT_PHI_ALPHA_9981"),
            "erased": True,
        }
        disclose._resign_tail(erased_bundle, 1, (self.key, self.did))

        res = verify_bundle(erased_bundle)
        self.assertEqual(res.verdict, "INSUFFICIENT_EVIDENCE")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.insufficient_reasons, ["erased_content:receipts[1].body.spec_ref"])
        self.assertNotIn("bad_signature", res.codes())
        self.assertNotIn("PATIENT_PHI_ALPHA_9981", json.dumps(erased_bundle))
        self.assertNotIn("PATIENT_PHI_ALPHA_9981", json.dumps(res.as_dict()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
