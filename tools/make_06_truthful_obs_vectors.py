#!/usr/bin/env python3
"""Create the 0.6 truthful observability & contradiction-gating vectors (27a-27d).

Vectors:
- 27a_c3_claim_contradiction.json (UNTRUSTED, claim_contradiction)
- 27b_unbacked_verification_claim.json (UNTRUSTED, unbacked_verification_claim)
- 27c_cross_layer_declared_only.json (TRUSTED default with summary.unobservable_anchors)
- 27d_relation_unknown_and_disclosed_erasure.json (INSUFFICIENT_EVIDENCE, erased_content + relation_unknown)
"""
from __future__ import annotations

import json
import shutil
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from continuity_receipt import disclose, keys, records, verify_bundle  # noqa: E402
from continuity_receipt.bundle import TaskChain, receipt_digest  # noqa: E402
from continuity_receipt.canon import commit_field  # noqa: E402

SPEC = "continuity-receipt/0.6"
OUT = ROOT / "vectors"
RUST_VECTORS = ROOT / "rust" / "fixtures" / "vectors"
DID, KEY = keys.generate(keys.deterministic_seed("truthful-obs-06-vector-key"))
SHA = "sha256:" + "1" * 64
POLICY = "truthful-obs-policy/1"
GRANT_ID = "urn:uuid:00000000-0000-7000-8000-000000000027"


def _build_base_chain(label: str, *, extra_decision: dict | None = None, extra_execution: dict | None = None, extra_delivery: dict | None = None, extra_termination: dict | None = None, cross_layer_bundle: list | None = None) -> dict:
    counter = 0
    original = records.uuid7

    def next_uuid():
        nonlocal counter
        counter += 1
        return uuid.uuid5(uuid.NAMESPACE_URL, f"continuity-receipt/0.6/{label}/{counter}")

    records.uuid7 = next_uuid
    try:
        chain = TaskChain(
            task_id="urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"continuity-receipt/0.6/{label}")),
            spec=SPEC,
        )

        def add(kind: str, body: dict, second: int):
            chain.add(kind, "agent", DID, KEY, body, issued_at=f"2026-10-01T12:00:{second:02d}Z")

        add(
            "session.pass.created",
            {
                "gate_id": "local:truthful-obs",
                "mandala_class": "local",
                "quotas": {"cpu_ms": 0, "mem_mb": 0, "disk_mb": 0, "wall_ms": 0},
                "expires_at": "2026-10-02T12:00:00Z",
                "policy_version": POLICY,
                "mandate_ref": SHA,
                "agent_id": "local-agent",
            },
            0,
        )
        pass_digest = receipt_digest(chain.receipts[-1])

        add(
            "authority.grant",
            {
                "grant_id": GRANT_ID,
                "principal": {"id": "did:web:lab.example", "assurance": "self_asserted"},
                "agent": DID,
                "scope": ["memory.read", "receipts.emit"],
                "granted_at": "2026-10-01T12:00:01Z",
                "review_policy": "none",
                "constraints": {"memory.read": {"max_rows": 100}},
                "policy_ref": SHA,
                "gate_ref": "urn:local:gate-pass:0027",
                "expires_at": "2026-10-02T12:00:00Z",
            },
            1,
        )
        grant_digest = receipt_digest(chain.receipts[-1])

        decision_body = {
            "action": "observability.verify",
            "action_args_hash": SHA,
            "model": {"provider": "local", "id": "none"},
            "input_provenance": {
                "policy_id": POLICY,
                "allowed_sources": ["local"],
                "observed_sources_hash": SHA,
            },
            "decision": "allow",
            "policy_version": POLICY,
            "authority_ref": grant_digest,
        }
        if extra_decision:
            decision_body.update(extra_decision)
        add("task.decision", decision_body, 2)
        decision_digest = receipt_digest(chain.receipts[-1])

        execution_body = {
            "tool_calls": [{"name": "verify", "args_hash": SHA, "result_hash": SHA}],
            "egress": [],
            "resources": {"cpu_ms": 0, "mem_peak_mb": 0, "disk_peak_mb": 0},
            "sandbox_class": "none",
            "authority_ref": grant_digest,
        }
        if extra_execution:
            if extra_execution == "__USE_PASS_REF__":
                execution_body["negative_scope"] = {
                    "unchecked": [
                        {
                            "item": "egress_payload_contents",
                            "status": "unobservable",
                            "reason": "off-host egress payload omitted",
                        }
                    ],
                    "claims": [
                        {
                            "item": "egress_payload_contents",
                            "status": "verified",
                            "proof_ref": pass_digest,
                        }
                    ],
                }
            else:
                execution_body.update(extra_execution)
        add("task.execution", execution_body, 3)

        if extra_delivery is not None:
            delivery_body = {
                "request_hash": SHA,
                "response_hash": "sha256:" + "2" * 64,
                "counterparty": {"id": "counterparty-local"},
                "authority_ref": grant_digest,
            }
            delivery_body.update(extra_delivery)
            add("delivery.attestation", delivery_body, 4)

        termination_body = {
            "reason": "completed",
            "limits_at_stop": {},
            "remaining": {},
        }
        if extra_termination == "__CAUSAL_MIXED__":
            termination_body["causal_relations"] = [
                {"ref": decision_digest, "relation": "parent"},
                {"ref": "sha256:" + "b" * 64, "relation": "unknown"},
            ]
        elif extra_termination:
            termination_body.update(extra_termination)
        add("task.termination", termination_body, 5)

        bundle = chain.bundle()
        if cross_layer_bundle is not None:
            bundle["cross_layer_anchors"] = cross_layer_bundle
        return bundle
    finally:
        records.uuid7 = original


def build_vectors() -> list[tuple[str, dict, dict]]:
    # 27a: C-3 Claim contradiction
    v27a = _build_base_chain("27a-c3-claim-contradiction", extra_execution="__USE_PASS_REF__")

    # 27b: Unbacked verification claim
    v27b = _build_base_chain(
        "27b-unbacked-verification-claim",
        extra_execution={
            "negative_scope": {
                "unchecked": [
                    {
                        "item": "kernel_syscall_trace",
                        "status": "unchecked",
                        "reason": "ptrace trace not enabled",
                    }
                ],
                "claims": [
                    {
                        "item": "sandbox_policy_enforced",
                        "status": "verified",
                        "proof_ref": "sha256:" + "0" * 64,
                    }
                ],
            }
        },
    )

    # 27c: Cross-layer anchor declared_only
    v27c = _build_base_chain(
        "27c-cross-layer-declared-only",
        cross_layer_bundle=[
            {
                "layer": "stiefel_ns3s",
                "anchor_type": "tombstone_ledger",
                "reference": "sha256:" + "a" * 64,
                "binding_mode": "declared_only",
            }
        ],
    )

    # 27d: Relation unknown + disclosed erasure
    erased_commit = commit_field("00" * 16, "erased-spec-ref-secret")
    v27d = _build_base_chain(
        "27d-relation-unknown-and-erasure",
        extra_delivery={
            "spec_ref": {
                "redacted": True,
                "commit": erased_commit,
                "erased": True,
            }
        },
        extra_termination="__CAUSAL_MIXED__",
    )

    specs = [
        (
            "27a_c3_claim_contradiction.json",
            v27a,
            {
                "expected_verdict": "UNTRUSTED",
                "expected_code": "claim_contradiction",
                "primary_code": "claim_contradiction",
                "expected_codes": ["claim_contradiction"],
                "require_anchor": False,
                "note": "0.6 C-3 contradiction refusal: verified claim contradicts negative_scope.unchecked",
                "schema_valid": True,
            },
        ),
        (
            "27b_unbacked_verification_claim.json",
            v27b,
            {
                "expected_verdict": "UNTRUSTED",
                "expected_code": "unbacked_verification_claim",
                "primary_code": "unbacked_verification_claim",
                "expected_codes": ["unbacked_verification_claim"],
                "require_anchor": False,
                "note": "0.6 refuses verified claim whose proof_ref does not resolve in bundle",
                "schema_valid": True,
            },
        ),
        (
            "27c_cross_layer_declared_only.json",
            v27c,
            {
                "expected_verdict": "TRUSTED",
                "expected_code": None,
                "primary_code": None,
                "expected_codes": [],
                "require_anchor": False,
                "note": "0.6 cross_layer_anchors with declared_only records summary.unobservable_anchors",
                "schema_valid": True,
            },
        ),
        (
            "27d_relation_unknown_and_disclosed_erasure.json",
            v27d,
            {
                "expected_verdict": "INSUFFICIENT_EVIDENCE",
                "expected_code": None,
                "primary_code": None,
                "expected_codes": [],
                "require_anchor": False,
                "note": "0.6 causal_relations unknown and disclosed erasure both yield INSUFFICIENT_EVIDENCE",
                "schema_valid": True,
            },
        ),
    ]
    return specs


def main() -> int:
    manifest_path = OUT / "manifest-0.6.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing = [e for e in manifest["vectors"] if not e["file"].startswith("27")]

    for filename, bundle, meta in build_vectors():
        res = verify_bundle(bundle, require_anchor=meta["require_anchor"])
        assert res.verdict == meta["expected_verdict"], (filename, res.as_dict())
        assert res.codes() == meta["expected_codes"], (filename, res.codes())
        path = OUT / filename
        path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        shutil.copy2(path, RUST_VECTORS / filename)
        existing.append({"file": filename, **meta})
        print(f"wrote {filename}: verdict={res.verdict} codes={res.codes()}")

    manifest["vectors"] = existing
    manifest_text = json.dumps(manifest, indent=2) + "\n"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    (RUST_VECTORS / "manifest-0.6.json").write_text(manifest_text, encoding="utf-8")

    lines = [
        "# Continuity Receipt 0.6 candidate vectors",
        "",
        "Published 0.1–0.5 fixtures and their manifests remain frozen. Generated by `tools/make_06_vectors.py`, `tools/make_06_head_vectors.py`, `tools/make_06_pacmi_vectors.py`, and `tools/make_06_truthful_obs_vectors.py`.",
        "",
        "| Vector | Expected verdict | Primary error | Notes |",
        "|---|---|---|---|",
    ]
    for row in existing:
        lines.append(
            f"| {row['file']} | {row['expected_verdict']} | {row['expected_code'] or '—'} | {row['note']} |"
        )
    index_text = "\n".join(lines) + "\n"
    (OUT / "INDEX_0.6.md").write_text(index_text, encoding="utf-8")
    (RUST_VECTORS / "INDEX_0.6.md").write_text(index_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
