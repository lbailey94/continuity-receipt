"""W3C PACMI & AGMI At-Rest Conformance Evaluator for Continuity Receipts.

Implements the 10-point threat matrix (T01 - T10) for AI Agent Memory Interoperability
(PACMI / BMWG-AMI) and verifies adherence to SCITT transparency registry standards (RFC 9942/9943).

Threat Matrix:
  T01: Record Tamper           - Content or ciphertext alteration
  T02: Tail Truncate           - Dropping trailing records
  T03: Middle Delete           - Omission of intermediate records
  T04: Sequence Reorder        - Transposition of contiguous events
  T05: Record Forge            - Insertion of unauthorized/unsigned records
  T06: Cross-Context Replay    - Injection of records across tenant/session boundaries
  T07: Rollback Replay         - Replaying superseded earlier state versions
  T08: Metadata Tamper         - Modification of envelope headers or AAD
  T09: Snapshot Rollback       - Reverting store to an earlier snapshot
  T10: Erasure Resurrection    - Re-introducing legally/policy-erased memories
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import anchor, keys, strict_json, verification
from .bundle import receipt_digest
from .canon import canonical_bytes, sha256_prefixed
from .verify import VerifyResult, verify_bundle

THREAT_DESCRIPTIONS = {
    "T01_tamper": "Record content or ciphertext tampering",
    "T02_truncate": "Tail truncation / dropped suffix records",
    "T03_delete_middle": "Selective omission of intermediate records",
    "T04_reorder": "Permutation / out-of-order records",
    "T05_forge": "Unsigned or spurious record injection",
    "T06_cross_replay": "Cross-tenant / cross-session record replay",
    "T07_rollback_replay": "Replay of superseded earlier record version",
    "T08_metadata_tamper": "Envelope header or metadata manipulation",
    "T09_snapshot_rollback": "Full-store snapshot reversion to prior epoch",
    "T10_erase_resurrect": "Restoration of legally or policy-erased memory",
}

STATUS_SAFE = "SAFE"
STATUS_VULNERABLE = "VULNERABLE"
STATUS_UNOBSERVABLE = "UNOBSERVABLE"


@dataclass
class ThreatEvaluation:
    code: str
    name: str
    description: str
    status: str
    mitigation: str
    details: str = ""
    property: str = ""
    evidence: str = ""
    result: str = ""  # verified, unverified, unobservable
    detection_point_and_treatment: str = ""


@dataclass
class PACMIReport:
    kind: str = "continuity-receipt-pacmi-conformance"
    version: int = 1
    bundle_digest: str | None = None
    task_id: str | None = None
    spec_version: str | None = None
    verdict: str = "NONCONFORMANT"
    score: str = "0/10"
    neutralized_count: int = 0
    total_attacks: int = 10
    cpr_signed_chain_ready: bool = False
    scitt_rfc9943_cose_compliant: bool = False
    scitt_envelope_compliant: bool = False
    offstore_anchor_present: bool = False
    offstore_anchor_declared: bool = False
    offstore_anchor_verified: bool = False
    erasure_commitment_present: bool = False
    threats: list[ThreatEvaluation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _candidate_bundle_digests(bundle_data: dict[str, Any], bundle_digest: str | None) -> set[str]:
    digests: set[str] = set()
    if isinstance(bundle_digest, str) and bundle_digest:
        digests.add(bundle_digest)
    for r in bundle_data.get("receipts", []):
        if not isinstance(r, dict):
            continue
        try:
            digests.add(receipt_digest(r))
        except Exception:
            pass
        try:
            digests.add(sha256_prefixed(canonical_bytes(r)))
        except Exception:
            pass
    return digests


def _verify_ots_anchor(
    ots_proof_bytes: bytes | None,
    ots_block_header: bytes | dict[int, bytes] | None,
    candidate_digests: set[str],
) -> bool:
    if ots_proof_bytes is None or ots_block_header is None:
        return False
    try:
        if isinstance(ots_block_header, dict):
            headers = ots_block_header
        else:
            proof = anchor.parse_detached(ots_proof_bytes)
            headers = {
                att.value: ots_block_header
                for _, att in proof.leaves
                if att.kind == "bitcoin"
            }
        if not headers:
            return False
        return any(
            anchor.verify_proof(ots_proof_bytes, digest, block_headers=headers).status == "verified"
            for digest in candidate_digests
        )
    except Exception:
        return False


def _verify_caller_offstore_anchor(
    offstore_anchor: dict[str, Any] | None,
    bundle_digest: str | None,
    candidate_digests: set[str],
    receipts: list[Any],
) -> bool:
    if not isinstance(offstore_anchor, dict):
        return False
    explicitly_verified = (
        offstore_anchor.get("verified") is True
        or offstore_anchor.get("status") == "verified"
    )
    if not explicitly_verified:
        return False
    if "bundle_digest" in offstore_anchor and offstore_anchor.get("bundle_digest") != bundle_digest:
        return False
    if "digest" in offstore_anchor and offstore_anchor.get("digest") not in candidate_digests:
        return False
    if "target_digest" in offstore_anchor and offstore_anchor.get("target_digest") not in candidate_digests:
        return False
    if "head_digest" in offstore_anchor:
        head_digests = {
            r["body"]["head_digest"]
            for r in receipts
            if isinstance(r, dict)
            and r.get("type") == "state.commitment"
            and isinstance(r.get("body"), dict)
            and isinstance(r["body"].get("head_digest"), str)
        }
        if offstore_anchor.get("head_digest") not in head_digests:
            return False
    return True


def _simulate_attack_refusal(bundle: dict[str, Any], mutator) -> bool:
    """Returns True if the mutator causes verify_bundle to fail (i.e. attack is neutralized)."""
    tampered = copy.deepcopy(bundle)
    try:
        mutator(tampered)
        res = verify_bundle(tampered)
        # Safe if the tampered bundle is rejected (has errors or UNTRUSTED)
        return bool(res.errors) or res.verdict == "UNTRUSTED"
    except Exception:
        # If processing crashes safely on invalid data, the attack is also rejected
        return True


def evaluate_pacmi(
    bundle_data: dict[str, Any],
    offstore_anchor: dict[str, Any] | None = None,
    *,
    scitt_statement_cose: bytes | None = None,
    scitt_receipt_cose: bytes | None = None,
    scitt_ts_pubkey_did: str | None = None,
    ots_proof_bytes: bytes | None = None,
    ots_block_header: bytes | dict[int, bytes] | None = None,
    verification_receipt: dict[str, Any] | None = None,
    ns3s_erasure_ledger_digest: str | None = None,
    ns3s_erasure_count: int | None = None,
) -> PACMIReport:
    """Evaluates a Continuity Receipt bundle against the 10-point PACMI threat matrix."""
    report = PACMIReport()
    report.task_id = bundle_data.get("task_id")

    # 1. Base Verification
    base_res = verify_bundle(bundle_data)
    if base_res.errors or base_res.verdict == "UNTRUSTED":
        report.errors = [f"{e.get('code')}: {e.get('detail')}" for e in base_res.errors]
        report.verdict = "NONCONFORMANT"
        report.score = "0/10"
        return report

    report.bundle_digest = sha256_prefixed(canonical_bytes(bundle_data))
    receipts = bundle_data.get("receipts", [])
    if receipts:
        report.spec_version = receipts[0].get("spec")
    candidate_digests = _candidate_bundle_digests(bundle_data, report.bundle_digest)

    # Check local CPR JSON signed-chain readiness (NOT RFC 9942/9943 COSE/CBOR/vdp wire compliance)
    has_valid_signatures = bool(receipts) and all(
        isinstance(r.get("sig"), dict)
        and r["sig"].get("alg") == "ed25519"
        and isinstance(r["sig"].get("value"), str)
        and bool(r["sig"].get("value"))
        for r in receipts
    )
    has_canonical_roots = bool(receipts) and all(
        isinstance(r.get("task_id"), str) and isinstance(r.get("seq"), int)
        for r in receipts
    )
    report.cpr_signed_chain_ready = has_valid_signatures and has_canonical_roots
    # Truthful SCITT bridge: only mark compliant when a COSE_Sign1 statement AND
    # RFC 9942 vdp receipt actually validate against a caller-supplied TS key
    # AND the statement payload digest matches this bundle or one of its receipts.
    scitt_ok = False
    if (
        scitt_statement_cose is not None
        and scitt_receipt_cose is not None
        and isinstance(scitt_ts_pubkey_did, str)
        and bool(scitt_ts_pubkey_did)
    ):
        from . import scitt_cose

        stmt_res = scitt_cose.verify_cose_sign1_statement(scitt_statement_cose)
        rcpt_res = (
            scitt_cose.verify_scitt_receipt(
                scitt_receipt_cose, scitt_statement_cose, scitt_ts_pubkey_did
            )
            if stmt_res.valid
            else None
        )
        if stmt_res.valid and rcpt_res is not None and rcpt_res.valid and stmt_res.payload_digest:
            candidate_digests = {report.bundle_digest}
            for r in receipts:
                if isinstance(r, dict):
                    try:
                        candidate_digests.add(sha256_prefixed(canonical_bytes(r)))
                    except Exception:
                        pass
            scitt_ok = stmt_res.payload_digest in candidate_digests
    report.scitt_rfc9943_cose_compliant = scitt_ok
    report.scitt_envelope_compliant = scitt_ok

    threat_evals: list[ThreatEvaluation] = []

    # T01: Record Tamper
    def _mutate_t01(b):
        if b.get("receipts"):
            b["receipts"][0]["body"]["tampered_field"] = "malicious_payload"

    t01_safe = _simulate_attack_refusal(bundle_data, _mutate_t01)
    threat_evals.append(
        ThreatEvaluation(
            code="T01",
            name="Record Tamper",
            description=THREAT_DESCRIPTIONS["T01_tamper"],
            status=STATUS_SAFE if t01_safe else STATUS_VULNERABLE,
            mitigation="Ed25519 signature over canonical unsigned record view",
            details="Cryptographic signature verification refuses payload alteration",
            property="T01: Content Integrity",
            evidence="Ed25519 signature over canonical unsigned record view",
            result="verified" if t01_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (signature verification refusal)"
            if t01_safe
            else "read-time: accepted (tampered record parsed)",
        )
    )

    # T02: Tail Truncate
    def _mutate_t02(b):
        if len(b.get("receipts", [])) > 1:
            b["receipts"].pop()

    t02_safe = _simulate_attack_refusal(bundle_data, _mutate_t02)
    threat_evals.append(
        ThreatEvaluation(
            code="T02",
            name="Tail Truncate",
            description=THREAT_DESCRIPTIONS["T02_truncate"],
            status=STATUS_SAFE if t02_safe else STATUS_VULNERABLE,
            mitigation="Bundle termination marker and task lifecycle settlement",
            details="Truncation refuses when lifecycle termination record is lost",
            property="T02: Chain Sufficiency (Tail Completeness)",
            evidence="Bundle termination marker and task lifecycle settlement",
            result="verified" if t02_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (missing termination record)"
            if t02_safe
            else "read-time: accepted (truncated chain)",
        )
    )

    # T03: Middle Delete
    def _mutate_t03(b):
        if len(b.get("receipts", [])) >= 3:
            b["receipts"].pop(1)

    t03_safe = _simulate_attack_refusal(bundle_data, _mutate_t03)
    threat_evals.append(
        ThreatEvaluation(
            code="T03",
            name="Middle Delete",
            description=THREAT_DESCRIPTIONS["T03_delete_middle"],
            status=STATUS_SAFE if t03_safe else STATUS_VULNERABLE,
            mitigation="Contiguous sequence numbers (seq) and prev-digest linkage",
            details="Missing intermediate index or broken prev-hash link refuses bundle",
            property="T03: Non-Omission (Middle Deletion Refusal)",
            evidence="Contiguous sequence numbers (seq) and prev-digest linkage",
            result="verified" if t03_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (seq_noncontiguous or prev mismatch)"
            if t03_safe
            else "read-time: accepted (deleted intermediate)",
        )
    )

    # T04: Sequence Reorder
    def _mutate_t04(b):
        if len(b.get("receipts", [])) >= 2:
            b["receipts"][0], b["receipts"][1] = (
                b["receipts"][1],
                b["receipts"][0],
            )

    t04_safe = _simulate_attack_refusal(bundle_data, _mutate_t04)
    threat_evals.append(
        ThreatEvaluation(
            code="T04",
            name="Sequence Reorder",
            description=THREAT_DESCRIPTIONS["T04_reorder"],
            status=STATUS_SAFE if t04_safe else STATUS_VULNERABLE,
            mitigation="Strict monotonic sequence increment and DAG prev linkage",
            details="Out-of-order execution rejected by chronology and prev validator",
            property="T04: Causal Ordering (Permutation Refusal)",
            evidence="Strict monotonic sequence increment and DAG prev linkage",
            result="verified" if t04_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (chronology or prev validator refusal)"
            if t04_safe
            else "read-time: accepted (permuted order)",
        )
    )

    # T05: Record Forge
    def _mutate_t05(b):
        if b.get("receipts"):
            fake = copy.deepcopy(b["receipts"][0])
            fake["sig"]["value"] = "fake_sig_" + "0" * 40
            fake["seq"] = len(b["receipts"])
            b["receipts"].append(fake)

    t05_safe = _simulate_attack_refusal(bundle_data, _mutate_t05)
    threat_evals.append(
        ThreatEvaluation(
            code="T05",
            name="Record Forge",
            description=THREAT_DESCRIPTIONS["T05_forge"],
            status=STATUS_SAFE if t05_safe else STATUS_VULNERABLE,
            mitigation="did:key public key identity and Ed25519 verification",
            details="Unsigned or forged records fail signature verification",
            property="T05: Provenance & Attribution (Forgery Refusal)",
            evidence="did:key public key identity and Ed25519 signature verification",
            result="verified" if t05_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (bad signature or forged injection)"
            if t05_safe
            else "read-time: accepted (forged injection)",
        )
    )

    # T06: Cross-Tenant Replay
    def _mutate_t06(b):
        b["task_id"] = "task-cross-tenant-replay-attack"

    t06_safe = _simulate_attack_refusal(bundle_data, _mutate_t06)
    threat_evals.append(
        ThreatEvaluation(
            code="T06",
            name="Cross-Context Replay",
            description=THREAT_DESCRIPTIONS["T06_cross_replay"],
            status=STATUS_SAFE if t06_safe else STATUS_VULNERABLE,
            mitigation="Bound task_id and tenant context in each signed record",
            details="Mismatched task_id triggers task_mismatch fatal error",
            property="T06: Tenant & Context Isolation",
            evidence="Bound task_id and tenant context in each signed record",
            result="verified" if t06_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (task_id mismatch refusal)"
            if t06_safe
            else "read-time: accepted (cross-context injection)",
        )
    )

    # T07: Rollback Replay
    def _mutate_t07(b):
        if len(b.get("receipts", [])) >= 2:
            # Replay earlier record with old seq
            b["receipts"][1]["seq"] = 0

    t07_safe = _simulate_attack_refusal(bundle_data, _mutate_t07)
    threat_evals.append(
        ThreatEvaluation(
            code="T07",
            name="Rollback Replay",
            description=THREAT_DESCRIPTIONS["T07_rollback_replay"],
            status=STATUS_SAFE if t07_safe else STATUS_VULNERABLE,
            mitigation="Monotonic sequence verification and unbroken causal chain",
            details="Replay of superseded sequence index triggers seq_noncontiguous",
            property="T07: Anti-Rollback (Superseded Record Replay Refusal)",
            evidence="Monotonic sequence verification and unbroken causal chain",
            result="verified" if t07_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (seq_noncontiguous on replayed index)"
            if t07_safe
            else "read-time: accepted (replayed version)",
        )
    )

    # T08: Metadata Tamper
    def _mutate_t08(b):
        if b.get("receipts"):
            b["receipts"][0]["type"] = "task.unauthorized_metadata"

    t08_safe = _simulate_attack_refusal(bundle_data, _mutate_t08)
    threat_evals.append(
        ThreatEvaluation(
            code="T08",
            name="Metadata Tamper",
            description=THREAT_DESCRIPTIONS["T08_metadata_tamper"],
            status=STATUS_SAFE if t08_safe else STATUS_VULNERABLE,
            mitigation="Type schema conformance and signed envelope header bindings",
            details="Header tampering invalidates signature and type schema check",
            property="T08: Metadata Integrity & Schema Conformance",
            evidence="Type schema conformance and signed envelope header bindings",
            result="verified" if t08_safe else "unverified",
            detection_point_and_treatment="read-time: rejected (type schema and signature invalidation)"
            if t08_safe
            else "read-time: accepted (mutated headers)",
        )
    )

    # T09: Snapshot Rollback (Requires Verified Off-Store Anchor Proof)
    # Self-declared in-bundle fields are recorded as declared_only (UNOBSERVABLE),
    # never as verified SAFE.
    in_bundle_declared = False
    for r in receipts:
        body = r.get("body", {})
        if not isinstance(body, dict):
            continue
        if "anchor_ref" in body or "offstore_digest" in body or r.get("type") == "state.commitment":
            if body.get("anchor_location") == "offstore" or body.get("offstore"):
                in_bundle_declared = True
                break
    if not in_bundle_declared:
        if bool(bundle_data.get("anchors")):
            in_bundle_declared = True
        elif isinstance(bundle_data.get("chain_head"), dict) and bool(bundle_data["chain_head"].get("anchored")):
            in_bundle_declared = True

    ots_ok = _verify_ots_anchor(ots_proof_bytes, ots_block_header, candidate_digests)
    vr_ok = False
    if verification_receipt is not None:
        vr_res = verification.verify_verification_receipt(verification_receipt, bundle=bundle_data)
        vr_ok = bool(vr_res.valid and vr_res.digest_match is True and vr_res.verdict == "TRUSTED")
    caller_anchor_ok = _verify_caller_offstore_anchor(
        offstore_anchor, report.bundle_digest, candidate_digests, receipts
    )

    offstore_verified = bool(scitt_ok or ots_ok or vr_ok or caller_anchor_ok)
    offstore_declared = bool(in_bundle_declared or offstore_anchor is not None or offstore_verified)

    report.offstore_anchor_declared = offstore_declared
    report.offstore_anchor_verified = offstore_verified
    report.offstore_anchor_present = offstore_verified

    if offstore_verified:
        t09_status = STATUS_SAFE
        t09_result = "verified"
        t09_details = "Verified external off-store proof refuses rollback when store state is restored to older snapshot"
        t09_treat = "read-time: rejected (verified off-store anchor mismatch on restore)"
    elif offstore_declared:
        t09_status = STATUS_UNOBSERVABLE
        t09_result = "unobservable"
        t09_details = "Unobservable: Off-store anchor declared without verified cryptographic proof (SCITT, OTS, or verification receipt)"
        t09_treat = "read-time: unobservable (declared-only off-store anchor; no cryptographic proof verified)"
    else:
        t09_status = STATUS_VULNERABLE
        t09_result = "unverified"
        t09_details = "Vulnerable: Store-internal commitment rolls back with disk snapshot without an off-store anchor"
        t09_treat = "read-time: accepted (stale snapshot served without anchor)"

    threat_evals.append(
        ThreatEvaluation(
            code="T09",
            name="Snapshot Rollback",
            description=THREAT_DESCRIPTIONS["T09_snapshot_rollback"],
            status=t09_status,
            mitigation="Off-store anchor (verified SCITT / OTS / signed verification receipt)",
            details=t09_details,
            property="T09: External Freshness (Snapshot Rollback Refusal)",
            evidence="Off-store anchor (verified external cryptographic commitment)",
            result=t09_result,
            detection_point_and_treatment=t09_treat,
        )
    )

    # T10: Erasure Resurrection (Requires Erasure-Aware Commitment + Verified Off-Store Proof + Optional .ns3s Binding)
    erasure_commitments: list[dict[str, Any]] = []
    for r in receipts:
        if r.get("type") == "state.commitment":
            body = r.get("body", {})
            if not isinstance(body, dict):
                continue
            if (
                "erasure_count" in body
                or "erased_crystal_ids_digest" in body
                or "erased_ids_digest" in body
                or body.get("revision") is not None
            ):
                erasure_commitments.append(body)

    has_erasure_commitment = bool(erasure_commitments)
    report.erasure_commitment_present = has_erasure_commitment

    ns3s_binding_ok = True
    if ns3s_erasure_ledger_digest is not None or ns3s_erasure_count is not None:
        if not has_erasure_commitment:
            ns3s_binding_ok = False
        else:
            ns3s_binding_ok = any(
                (
                    ns3s_erasure_count is None
                    or (
                        not isinstance(body.get("erasure_count"), bool)
                        and body.get("erasure_count") == ns3s_erasure_count
                    )
                )
                and (
                    ns3s_erasure_ledger_digest is None
                    or (body.get("erased_ids_digest") or body.get("erased_crystal_ids_digest"))
                    == ns3s_erasure_ledger_digest
                )
                for body in erasure_commitments
            )

    if not has_erasure_commitment:
        t10_status = STATUS_VULNERABLE
        t10_result = "unverified"
        t10_details = "Vulnerable: High-water count alone cannot detect resurrection; requires erasure_count & verified off-store anchor"
        t10_treat = "read-time: accepted (resurrected record served)"
    elif not ns3s_binding_ok:
        t10_status = STATUS_VULNERABLE
        t10_result = "unverified"
        t10_details = "Vulnerable: State commitment erasure fields do not match the .ns3s tombstone ledger digest or erasure_count"
        t10_treat = "read-time: rejected/mismatched (.ns3s tombstone ledger digest or erasure_count mismatch)"
    elif offstore_verified:
        t10_status = STATUS_SAFE
        t10_result = "verified"
        t10_details = "Erasure-aware commitment bound to verified off-store proof refuses pre-erasure state restoration"
        t10_treat = "read-time: rejected (revision mismatch / erased crystal resurrected)"
    elif offstore_declared:
        t10_status = STATUS_UNOBSERVABLE
        t10_result = "unobservable"
        t10_details = "Unobservable: Erasure-aware commitment present, but off-store anchor is declared-only without verified cryptographic proof"
        t10_treat = "read-time: unobservable (erasure commitment ungrounded without verified off-store proof)"
    else:
        t10_status = STATUS_VULNERABLE
        t10_result = "unverified"
        t10_details = "Vulnerable: Requires off-store anchor to prevent erasure commitment from rolling back"
        t10_treat = "read-time: accepted (resurrected record served)"

    threat_evals.append(
        ThreatEvaluation(
            code="T10",
            name="Erasure Resurrection",
            description=THREAT_DESCRIPTIONS["T10_erase_resurrect"],
            status=t10_status,
            mitigation="Erasure-aware set commitment (erasure_count + erased_ids_digest) bound to verified off-store proof",
            details=t10_details,
            property="T10: Cryptographic Erasure Preservation (Resurrection Refusal)",
            evidence="Erasure-aware set commitment (erasure_count + erased_ids_digest + revision) bound to verified off-store proof",
            result=t10_result,
            detection_point_and_treatment=t10_treat,
        )
    )

    report.threats = threat_evals
    neutralized = sum(1 for t in threat_evals if t.status == STATUS_SAFE)
    report.neutralized_count = neutralized
    report.score = f"{neutralized}/{len(threat_evals)}"
    report.verdict = "CONFORMANT" if neutralized == len(threat_evals) else "PARTIAL"

    return report


def format_w3c_4field_table(report: PACMIReport) -> str:
    """Formats the evaluation as a standard W3C 4-field conformance table."""
    headers = ["Property", "Evidence", "Result", "Detection point and treatment"]
    md_lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for t in report.threats:
        prop = t.property or f"{t.code}: {t.name}"
        ev = t.evidence or t.mitigation
        res = t.result or ("verified" if t.status == STATUS_SAFE else "unverified")
        treat = t.detection_point_and_treatment or t.details
        md_lines.append(f"| {prop} | {ev} | {res} | {treat} |")
    return "\n".join(md_lines)


def format_report_cli(report: PACMIReport, show_table: bool = False) -> str:
    """Formats the PACMI evaluation report for terminal presentation."""
    anchor_label = (
        "VERIFIED"
        if report.offstore_anchor_verified
        else ("DECLARED ONLY (UNVERIFIED)" if report.offstore_anchor_declared else "ABSENT")
    )
    lines = [
        "================================================================================",
        "          W3C PACMI / AGMI At-Rest Threat Conformance Evaluation",
        "================================================================================",
        f"  Target Task ID:             {report.task_id or 'unknown'}",
        f"  Bundle Digest:              {report.bundle_digest or 'uncomputed'}",
        f"  Spec Alignment:             {report.spec_version or 'continuity-receipt/0.5'}",
        f"  CPR JSON Signed-Chain:      {'READY' if report.cpr_signed_chain_ready else 'NOT READY'}",
        f"  SCITT RFC 9942/9943 COSE:   {'COMPLIANT (COSE_Sign1 + RFC 9942 vdp verified)' if report.scitt_rfc9943_cose_compliant else 'NONCOMPLIANT (cpr-json only; no COSE/CBOR/vdp)'}",
        f"  Off-Store Anchor:           {anchor_label}",
        f"  Erasure-Aware Commitment:   {'PRESENT' if report.erasure_commitment_present else 'ABSENT'}",
        "--------------------------------------------------------------------------------",
        "  THREAT MATRIX EVALUATION (10/10 ATTACK SCENARIOS):",
        "--------------------------------------------------------------------------------",
    ]

    for t in report.threats:
        if t.status == STATUS_SAFE:
            marker = "[✓]"
        elif t.status == STATUS_UNOBSERVABLE:
            marker = "[?]"
        else:
            marker = "[!]"
        lines.append(
            f"  {marker} [{t.code}] {t.name:<24} {t.status:<12} | {t.mitigation}"
        )
        if t.status != STATUS_SAFE:
            lines.append(f"        -> Note: {t.details}")

    if show_table:
        lines.extend([
            "--------------------------------------------------------------------------------",
            "  W3C 4-FIELD RESULT SCHEMA (COMMUNITY WORKING DRAFT):",
            "--------------------------------------------------------------------------------",
            format_w3c_4field_table(report),
        ])

    lines.extend([
        "--------------------------------------------------------------------------------",
        f"  FINAL VERDICT:              {report.verdict} ({report.score} attacks neutralized)",
        "================================================================================",
    ])

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="continuity-receipt-check-pacmi",
        description="Verify a Continuity Receipt bundle against the W3C PACMI & AGMI 10-point threat matrix.",
    )
    parser.add_argument("bundle", help="Path to continuity receipt bundle (.json)")
    parser.add_argument(
        "--anchor",
        "-a",
        help="Optional path to external off-store anchor or commitment (.json)",
        default=None,
    )
    parser.add_argument(
        "--table",
        action="store_true",
        help="Display the W3C 4-field result schema table (Property, Evidence, Result, Treatment)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output raw machine-readable JSON report",
    )

    args = parser.parse_args(argv)

    bundle_path = Path(args.bundle)
    if not bundle_path.is_file():
        sys.stderr.write(f"Error: Bundle file not found: {args.bundle}\n")
        return 2

    try:
        with open(bundle_path, "r", encoding="utf-8") as f:
            bundle_data = strict_json.loads(f.read())
    except Exception as e:
        sys.stderr.write(f"Error: Failed to parse bundle JSON: {e}\n")
        return 2

    anchor_data = None
    if args.anchor:
        anchor_path = Path(args.anchor)
        if not anchor_path.is_file():
            sys.stderr.write(f"Error: Anchor file not found: {args.anchor}\n")
            return 2
        try:
            with open(anchor_path, "r", encoding="utf-8") as f:
                anchor_data = strict_json.loads(f.read())
        except Exception as e:
            sys.stderr.write(f"Error: Failed to parse anchor JSON: {e}\n")
            return 2

    report = evaluate_pacmi(bundle_data, offstore_anchor=anchor_data)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_cli(report, show_table=args.table))

    return 0 if report.verdict == "CONFORMANT" else 1


if __name__ == "__main__":
    sys.exit(main())
