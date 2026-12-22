"""Unified Offline PQC Audit Sidecar Bridge (AS-III Layer 3).

Zero-dep offline conformance module and CLI bridge inside ``continuity-receipt``
that ingests, normalizes, signs (``ML-DSA-87`` ``alg=-50``, ``kty=AKP``
``COSE_Sign1``), and verifies receipt-carrying bundles across all 4 landed
WhiteMagic primitives:

1. ``wm-int8-gate`` (``Kekkai-Int8 v2`` + ``Forseti`` slot-update decisions)
2. ``wm-step-journal`` / Landlock ABI 8 confinement audit events
3. ``PLE #080`` ``SPEC_LEDGER`` / ``Certified G=1`` verifier evidence
4. ``wm.pcpe.v1`` (``C1..C7``) settlement envelopes (schema-compatible offline
   interop check without mutating ``wt-wmpay-pcpe``)
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import json
import sys
from typing import Any, Mapping, Sequence

from . import canon, keys, mldsa87, scitt_cose, scitt_supersession, strict_json

SIDECAR_BUNDLE_SCHEMA = "scitt.audit_sidecar.v1"
SUPPORTED_PRIMITIVES: frozenset[str] = frozenset(
    {
        "wm-int8-gate",
        "wm-step-journal",
        "ple-spec-ledger",
        "wm.pcpe.v1",
    }
)
SUPPORTED_PCPE_ALGS: frozenset[int] = frozenset({-8, -19, -50})
SUPPORTED_PAYMENT_PROTOCOLS: frozenset[str] = frozenset({"x402/v2", "mpp"})


class SidecarValidationError(ValueError):
    """Raised when a primitive event or sidecar bundle fails closed."""


def _h384(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


# ---------------------------------------------------------------------------
# Primitive Adapters (Fail-Closed Normalization & Invariant Checks)
# ---------------------------------------------------------------------------


def ingest_int8_gate_decision(event: Mapping[str, Any]) -> dict[str, Any]:
    """Ingest and validate a ``wm-int8-gate`` (Kekkai-Int8 v2 / Forseti) decision."""
    if not isinstance(event, Mapping):
        raise SidecarValidationError("wm-int8-gate event must be a mapping")

    model_id = event.get("model_id")
    verdict = event.get("verdict")
    if not isinstance(model_id, str) or not model_id.strip():
        raise SidecarValidationError("wm-int8-gate missing model_id")
    if verdict not in ("allow", "deny"):
        raise SidecarValidationError(f"wm-int8-gate invalid verdict: {verdict!r}")

    rust_guard_passed = event.get("rust_guard_passed")
    if not isinstance(rust_guard_passed, bool):
        raise SidecarValidationError("wm-int8-gate missing boolean rust_guard_passed")

    blocked_by_domain_guard = bool(event.get("blocked_by_domain_guard", False))
    # Two-Key Dual-Veto invariant: neural/slot allow cannot override deterministic guard veto
    if verdict == "allow" and (not rust_guard_passed or blocked_by_domain_guard):
        raise SidecarValidationError(
            "wm-int8-gate dual_veto_violation: verdict=allow with failed/blocked rust guard"
        )

    input_digest = event.get("input_sha256") or event.get("input_digest")
    if not isinstance(input_digest, str) or not input_digest.strip():
        raise SidecarValidationError("wm-int8-gate missing input_sha256/input_digest")

    record: dict[str, Any] = {
        "primitive": "wm-int8-gate",
        "model_id": model_id,
        "arithmetic": event.get("arithmetic", "exact_int8_i32_acc"),
        "verdict": verdict,
        "rust_guard_passed": rust_guard_passed,
        "blocked_by_domain_guard": blocked_by_domain_guard,
        "input_digest": input_digest,
    }
    if "score_q15" in event:
        if isinstance(event["score_q15"], bool) or not isinstance(event["score_q15"], int):
            raise SidecarValidationError("wm-int8-gate score_q15 must be integer")
        record["score_q15"] = event["score_q15"]
    if "forseti_relation" in event and event["forseti_relation"] is not None:
        rel = event["forseti_relation"]
        if rel not in scitt_supersession.SUPERSESSION_RELATIONS and rel != "keep":
            raise SidecarValidationError(f"wm-int8-gate invalid forseti_relation: {rel!r}")
        record["forseti_relation"] = rel
    if "domain" in event and isinstance(event["domain"], str):
        record["domain"] = event["domain"]
    return record


def ingest_step_journal_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Ingest and validate a ``wm-step-journal`` + Landlock ABI 8 audit event."""
    if not isinstance(event, Mapping):
        raise SidecarValidationError("wm-step-journal event must be a mapping")

    schema = event.get("journal_schema", "wm-step-journal/1.0")
    if schema != "wm-step-journal/1.0":
        raise SidecarValidationError(f"unsupported journal_schema: {schema!r}")

    for field_name in ("run_id", "step_key", "idempotency_key", "input_hash"):
        val = event.get(field_name)
        if not isinstance(val, str) or not val.strip():
            raise SidecarValidationError(f"wm-step-journal missing {field_name}")

    status = event.get("status")
    if status not in ("RUNNING", "COMPLETED", "FAILED", "CACHED", "SKIPPED"):
        raise SidecarValidationError(f"wm-step-journal invalid status: {status!r}")

    landlock = event.get("landlock")
    if not isinstance(landlock, Mapping):
        raise SidecarValidationError("wm-step-journal missing landlock confinement block")
    abi = landlock.get("abi")
    if isinstance(abi, bool) or not isinstance(abi, int) or abi < 8:
        raise SidecarValidationError(f"wm-step-journal requires Landlock ABI >= 8, got {abi!r}")
    policy_hash = landlock.get("policy_hash")
    if not isinstance(policy_hash, str) or not policy_hash.strip():
        raise SidecarValidationError("wm-step-journal missing landlock.policy_hash")

    return {
        "primitive": "wm-step-journal",
        "journal_schema": schema,
        "run_id": event["run_id"],
        "step_key": event["step_key"],
        "idempotency_key": event["idempotency_key"],
        "input_hash": event["input_hash"],
        "output_sha256": event.get("output_sha256"),
        "status": status,
        "landlock": {
            "abi": abi,
            "policy_hash": policy_hash,
            "enforced": bool(landlock.get("enforced", True)),
        },
    }


def ingest_ple_certified_g1(event: Mapping[str, Any]) -> dict[str, Any]:
    """Ingest and validate a ``PLE #080`` ``SPEC_LEDGER`` / ``Certified G=1`` event."""
    if not isinstance(event, Mapping):
        raise SidecarValidationError("ple-spec-ledger event must be a mapping")

    task_id = event.get("task_id")
    spec_ledger_digest = event.get("spec_ledger_digest")
    if not isinstance(task_id, str) or not task_id.strip():
        raise SidecarValidationError("ple-spec-ledger missing task_id")
    if not isinstance(spec_ledger_digest, str) or not spec_ledger_digest.strip():
        raise SidecarValidationError("ple-spec-ledger missing spec_ledger_digest")

    g_status = event.get("g_status")
    certified = bool(event.get("certified", False))
    if g_status not in (0, 1) or isinstance(g_status, bool):
        raise SidecarValidationError(f"ple-spec-ledger invalid g_status: {g_status!r}")
    if certified and g_status != 1:
        raise SidecarValidationError("ple-spec-ledger certified=True requires g_status=1")

    checks = event.get("verifier_checks")
    if not isinstance(checks, Sequence) or isinstance(checks, (str, bytes)) or len(checks) == 0:
        raise SidecarValidationError("ple-spec-ledger missing non-empty verifier_checks")

    record: dict[str, Any] = {
        "primitive": "ple-spec-ledger",
        "task_id": task_id,
        "phase": event.get("phase", "Phase I"),
        "spec_ledger_digest": spec_ledger_digest,
        "g_status": g_status,
        "certified": certified,
        "verifier_checks": list(checks),
    }
    if "supersedes_ledger_id" in event and event["supersedes_ledger_id"]:
        record["supersedes_ledger_id"] = event["supersedes_ledger_id"]
    return record


def verify_pcpe_v1_schema(envelope: Mapping[str, Any]) -> None:
    """Schema-compatible offline C1..C7 check for ``wm.pcpe.v1`` envelopes."""
    if not isinstance(envelope, Mapping):
        raise SidecarValidationError("wm.pcpe.v1 envelope must be a mapping")
    if envelope.get("profile") != "wm.pcpe.v1":
        raise SidecarValidationError(f"unexpected PCPE profile: {envelope.get('profile')!r}")
    if not isinstance(envelope.get("receipt_id"), str) or not envelope["receipt_id"]:
        raise SidecarValidationError("wm.pcpe.v1 missing receipt_id")

    issuer = envelope.get("issuer")
    if not isinstance(issuer, Mapping) or issuer.get("cose_alg") not in SUPPORTED_PCPE_ALGS:
        raise SidecarValidationError("wm.pcpe.v1 invalid issuer/cose_alg")

    execution = envelope.get("execution")
    if not isinstance(execution, Mapping) or not execution.get("tool_name"):
        raise SidecarValidationError("wm.pcpe.v1 missing execution.tool_name")

    gate = envelope.get("gate")
    if not isinstance(gate, Mapping):
        raise SidecarValidationError("wm.pcpe.v1 missing gate")
    if not gate.get("rust_guard_passed") or gate.get("verdict") != "allow":
        raise SidecarValidationError("wm.pcpe.v1 gate veto failed closed")
    if gate.get("arithmetic") != "exact_int8_i32_acc":
        raise SidecarValidationError("wm.pcpe.v1 requires exact_int8_i32_acc")

    sandbox = envelope.get("sandbox")
    if not isinstance(sandbox, Mapping) or not sandbox.get("policy_hash"):
        raise SidecarValidationError("wm.pcpe.v1 missing sandbox.policy_hash")
    ll_abi = sandbox.get("landlock_abi")
    if isinstance(ll_abi, bool) or not isinstance(ll_abi, int) or ll_abi < 6:
        raise SidecarValidationError("wm.pcpe.v1 invalid sandbox.landlock_abi")

    payment = envelope.get("payment")
    if not isinstance(payment, Mapping):
        raise SidecarValidationError("wm.pcpe.v1 missing payment")
    if payment.get("protocol") not in SUPPORTED_PAYMENT_PROTOCOLS:
        raise SidecarValidationError(f"wm.pcpe.v1 unsupported payment protocol: {payment.get('protocol')!r}")
    if not payment.get("tx_hash"):
        raise SidecarValidationError("wm.pcpe.v1 missing payment.tx_hash")


def ingest_pcpe_envelope(
    envelope_or_cose: bytes | Mapping[str, Any],
    *,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    mldsa87_public_key: bytes | None = None,
) -> dict[str, Any]:
    """Ingest a ``wm.pcpe.v1`` dict or ``COSE_Sign1`` envelope and verify C1..C7 schema."""
    cose_verified = False
    cose_digest: str | None = None
    if isinstance(envelope_or_cose, (bytes, bytearray, memoryview)):
        raw_cose = bytes(envelope_or_cose)
        res = scitt_cose.verify_cose_sign1_statement(
            raw_cose,
            mldsa87_provider=mldsa87_provider,
            mldsa87_public_key=mldsa87_public_key,
        )
        if not res.valid:
            raise SidecarValidationError(f"wm.pcpe.v1 COSE_Sign1 invalid: {','.join(res.errors)}")
        _, _, payload_bstr, _, _ = scitt_cose._unwrap_cose_sign1(raw_cose)
        envelope = strict_json.loads(payload_bstr.decode("utf-8"))
        cose_verified = True
        cose_digest = _h384(raw_cose)
    else:
        envelope = envelope_or_cose

    if isinstance(envelope, Mapping) and envelope.get("primitive") == "wm.pcpe.v1" and "profile" not in envelope:
        for req_f in ("receipt_id", "tool_name", "tx_hash", "policy_hash", "envelope_digest"):
            if not isinstance(envelope.get(req_f), str) or not envelope.get(req_f):
                raise SidecarValidationError(f"wm.pcpe.v1 normalized record missing {req_f}")
        if envelope.get("payment_protocol") not in SUPPORTED_PAYMENT_PROTOCOLS:
            raise SidecarValidationError("wm.pcpe.v1 normalized record invalid payment_protocol")
        ll_abi = envelope.get("landlock_abi")
        if isinstance(ll_abi, bool) or not isinstance(ll_abi, int) or ll_abi < 6:
            raise SidecarValidationError("wm.pcpe.v1 normalized record invalid landlock_abi")
        return dict(envelope)

    verify_pcpe_v1_schema(envelope)
    return {
        "primitive": "wm.pcpe.v1",
        "receipt_id": envelope["receipt_id"],
        "tool_name": envelope["execution"]["tool_name"],
        "tx_hash": envelope["payment"]["tx_hash"],
        "payment_protocol": envelope["payment"]["protocol"],
        "policy_hash": envelope["sandbox"]["policy_hash"],
        "landlock_abi": envelope["sandbox"]["landlock_abi"],
        "cose_verified": cose_verified,
        "envelope_digest": cose_digest or _h384(canon.canonical_bytes(dict(envelope))),
    }


def ingest_primitive_event(
    event: Mapping[str, Any] | bytes,
    *,
    primitive: str | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    mldsa87_public_key: bytes | None = None,
) -> dict[str, Any]:
    """Dispatch and normalize any of the 4 supported primitive events."""
    if isinstance(event, (bytes, bytearray, memoryview)):
        return ingest_pcpe_envelope(
            bytes(event),
            mldsa87_provider=mldsa87_provider,
            mldsa87_public_key=mldsa87_public_key,
        )
    if not isinstance(event, Mapping):
        raise SidecarValidationError("event must be a mapping or COSE_Sign1 bytes")
    kind = primitive or event.get("primitive")
    if kind is None:
        if event.get("profile") == "wm.pcpe.v1":
            kind = "wm.pcpe.v1"
        elif "journal_schema" in event:
            kind = "wm-step-journal"
        elif "spec_ledger_digest" in event:
            kind = "ple-spec-ledger"
        elif "model_id" in event:
            kind = "wm-int8-gate"

    if kind == "wm-int8-gate":
        return ingest_int8_gate_decision(event)
    if kind == "wm-step-journal":
        return ingest_step_journal_event(event)
    if kind == "ple-spec-ledger":
        return ingest_ple_certified_g1(event)
    if kind == "wm.pcpe.v1":
        return ingest_pcpe_envelope(event)
    raise SidecarValidationError(f"unsupported primitive kind: {kind!r}")


# ---------------------------------------------------------------------------
# Unified Offline PQC Audit Sidecar Bundle Emission & Verification
# ---------------------------------------------------------------------------


@dataclass
class SidecarVerifyResult:
    """Result of offline verification of a unified PQC audit sidecar bundle."""

    valid: bool
    statement_count: int = 0
    primitives: list[str] = field(default_factory=list)
    merkle_root: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "statement_count": self.statement_count,
            "primitives": list(self.primitives),
            "merkle_root": self.merkle_root,
            "errors": list(self.errors),
        }


def emit_audit_sidecar_bundle(
    records: Sequence[Mapping[str, Any]],
    signer: Any,
    *,
    alg: int = mldsa87.ML_DSA_87_COSE_ALG,
    mldsa87_public_key: bytes | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    ts_private_key: Any | None = None,
    iat: int = 0,
) -> dict[str, Any]:
    """Sign normalized primitive records with ML-DSA-87 (alg=-50) and Merkle-seal."""
    if not records:
        raise SidecarValidationError("records must be non-empty")

    normalized = [ingest_primitive_event(r) for r in records]
    statements_cose: list[bytes] = []
    for idx, rec in enumerate(normalized):
        if alg == mldsa87.ML_DSA_87_COSE_ALG:
            if mldsa87_public_key is None:
                raise ValueError("mldsa87_public_key is required for ML-DSA-87 (alg=-50)")
            stmt = scitt_cose.emit_cose_sign1_statement_mldsa87(
                canon.canonical_bytes(rec),
                signer,
                mldsa87_public_key,
                provider=mldsa87_provider,
                sub=f"{rec['primitive']}:{idx}",
                iat=iat,
            )
        elif alg in (-8, -19):
            stmt = scitt_cose.emit_cose_sign1_statement(rec, signer, alg="ed25519")
        else:
            raise ValueError(f"unsupported COSE alg: {alg}")
        statements_cose.append(stmt)

    root, _ = scitt_cose.build_merkle_inclusion_proof(statements_cose, 0)
    receipts_b64: list[str] = []
    if ts_private_key is not None:
        for idx, stmt in enumerate(statements_cose):
            _, path = scitt_cose.build_merkle_inclusion_proof(statements_cose, idx)
            rcpt = scitt_cose.emit_scitt_receipt(
                stmt,
                ts_private_key,
                leaf_index=idx,
                tree_size=len(statements_cose),
                inclusion_path=path,
                iat=iat,
            )
            receipts_b64.append(base64.b64encode(rcpt).decode("ascii"))

    return {
        "schema": SIDECAR_BUNDLE_SCHEMA,
        "cose_alg": alg,
        "statement_count": len(statements_cose),
        "merkle_root": "sha256:" + root.hex(),
        "statements_b64": [base64.b64encode(s).decode("ascii") for s in statements_cose],
        "receipts_b64": receipts_b64,
    }


def verify_audit_sidecar_bundle(
    bundle: Mapping[str, Any],
    *,
    public_keys_by_kid: Mapping[str, bytes] | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    ts_pubkey_did: str | None = None,
) -> SidecarVerifyResult:
    """Verify an offline PQC audit sidecar bundle end-to-end (fail-closed)."""
    if not isinstance(bundle, Mapping) or bundle.get("schema") != SIDECAR_BUNDLE_SCHEMA:
        return SidecarVerifyResult(valid=False, errors=["invalid_sidecar_bundle_schema"])

    stmts_b64 = bundle.get("statements_b64")
    if not isinstance(stmts_b64, list) or not stmts_b64:
        return SidecarVerifyResult(valid=False, errors=["empty_statements"])

    receipts_b64 = bundle.get("receipts_b64") or []
    if receipts_b64 and len(receipts_b64) != len(stmts_b64):
        return SidecarVerifyResult(valid=False, errors=["receipt_count_mismatch"])

    statements_cose: list[bytes] = []
    primitives: list[str] = []

    for idx, b64_item in enumerate(stmts_b64):
        try:
            raw_stmt = base64.b64decode(b64_item, validate=True)
            _, _, payload_bstr, _, protected = scitt_cose._unwrap_cose_sign1(raw_stmt)
        except Exception as exc:
            return SidecarVerifyResult(valid=False, errors=[f"stmt[{idx}]:decode_error:{exc}"])

        cose_alg = protected.get(scitt_cose.HDR_ALG)
        raw_kid = protected.get(scitt_cose.HDR_KID)
        kid = bytes(raw_kid).decode("utf-8") if isinstance(raw_kid, (bytes, bytearray)) else str(raw_kid or "")
        pk_bytes = (public_keys_by_kid or {}).get(kid) if cose_alg == mldsa87.ML_DSA_87_COSE_ALG else None

        res = scitt_cose.verify_cose_sign1_statement(
            raw_stmt,
            expected_issuer_did=kid or None,
            mldsa87_provider=mldsa87_provider,
            mldsa87_public_key=pk_bytes,
        )
        if not res.valid:
            return SidecarVerifyResult(
                valid=False,
                errors=[f"stmt[{idx}]:cose_verify_failed:{','.join(res.errors)}"],
            )

        try:
            payload = strict_json.loads(payload_bstr.decode("utf-8"))
            norm = ingest_primitive_event(payload)
        except Exception as exc:
            return SidecarVerifyResult(
                valid=False,
                errors=[f"stmt[{idx}]:primitive_invariant_failed:{exc}"],
            )

        statements_cose.append(raw_stmt)
        primitives.append(norm["primitive"])

    root, _ = scitt_cose.build_merkle_inclusion_proof(statements_cose, 0)
    expected_root_str = "sha256:" + root.hex()
    if bundle.get("merkle_root") != expected_root_str:
        return SidecarVerifyResult(valid=False, errors=["bundle_merkle_root_mismatch"])

    if receipts_b64:
        if not ts_pubkey_did:
            return SidecarVerifyResult(valid=False, errors=["missing_ts_pubkey_did_for_vdp"])
        for idx, rcpt_b64 in enumerate(receipts_b64):
            try:
                rcpt_bytes = base64.b64decode(rcpt_b64, validate=True)
            except Exception as exc:
                return SidecarVerifyResult(valid=False, errors=[f"rcpt[{idx}]:b64_error:{exc}"])
            vres = scitt_cose.verify_scitt_receipt(rcpt_bytes, statements_cose[idx], ts_pubkey_did)
            if not vres.valid or vres.merkle_root != expected_root_str:
                return SidecarVerifyResult(
                    valid=False,
                    errors=[f"rcpt[{idx}]:vdp_verify_failed:{','.join(vres.errors)}"],
                )

    return SidecarVerifyResult(
        valid=True,
        statement_count=len(statements_cose),
        primitives=primitives,
        merkle_root=expected_root_str,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cpr-sidecar",
        description="Unified Offline PQC Audit Sidecar Bridge (scitt.audit_sidecar.v1)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ver = sub.add_parser("verify", help="Verify an offline audit sidecar bundle JSON")
    p_ver.add_argument("--bundle", required=True, help="Path to scitt.audit_sidecar.v1 JSON")
    p_ver.add_argument("--ts-did", default=None, help="Transparency Service did:key for vdp receipts")
    args = parser.parse_args(argv)

    if args.cmd == "verify":
        with open(args.bundle, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
        res = verify_audit_sidecar_bundle(bundle, ts_pubkey_did=args.ts_did)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
