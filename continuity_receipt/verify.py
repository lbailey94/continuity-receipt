"""Continuity Receipt bundle verification (0.1 + 0.2).

Verdicts: TRUSTED | PROVISIONAL | INSUFFICIENT_EVIDENCE | UNTRUSTED
(IETF CTQ-aligned semantics; see spec §7).
"""
import json
import os
import re
import sys
from dataclasses import dataclass, field as dc_field

from . import agreements, keys, records
from . import strict_json
from .bundle import receipt_digest
from .canon import canonical_bytes, commit_field, sha256_prefixed
from .revocations import merge_statements, verify_statements

ANCHOR_TYPES = ("opentimestamps", "public-chain", "scitt", "custom")
PROVENANCE_PREFIXES = ("sha256:", "merkle-sha256:")
MAX_RECEIPTS = 10_000
MAX_NESTING_DEPTH = 64
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MERKLE_RE = re.compile(r"^merkle-sha256:[0-9a-f]{64}$")
_SCALAR_TYPES = (str, int, bool, type(None), float)
# Pre-wired for 0.7 candidate; SUPPORTED_SPECS activates 0.1-0.6 only.
_OBS_SPECS = ("continuity-receipt/0.6", "continuity-receipt/0.7")


@dataclass
class VerifyResult:
    verdict: str = "TRUSTED"
    errors: list = dc_field(default_factory=list)
    provisional_reasons: list = dc_field(default_factory=list)
    insufficient_reasons: list = dc_field(default_factory=list)
    summary: dict = dc_field(default_factory=dict)

    def codes(self) -> list[str]:
        return [entry["code"] for entry in self.errors]

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "errors": self.errors,
            "provisional_reasons": self.provisional_reasons,
            "insufficient_reasons": self.insufficient_reasons,
            "summary": self.summary,
        }


class _FailFastAbort(Exception):
    """Internal control-flow signal raised on the first fatal error when fail_fast=True."""


def _fatal(result: VerifyResult, code: str, detail: str, receipt_id: str | None = None):
    result.errors.append({"code": code, "detail": detail, "receipt_id": receipt_id})
    if getattr(result, "_fail_fast", False):
        raise _FailFastAbort()


def _populate_summary(result: VerifyResult, receipts: list, well_formed: list) -> None:
    types = [r.get("type") for r in well_formed]
    summary = {
        "receipts": len(receipts),
        "types": types,
        "issuers": sorted(
            {
                r["issuer"]["id"]
                for r in well_formed
                if isinstance(r.get("issuer"), dict) and isinstance(r["issuer"].get("id"), str)
            }
        ),
        "terminated": "task.termination" in types,
        "settled": "settlement" in types,
    }
    result.summary = {**summary, **result.summary}


def _try_digest(receipt: dict) -> str | None:
    """receipt_digest for a well-formed receipt; None when not canonically encodable."""
    try:
        return receipt_digest(receipt)
    except (TypeError, ValueError):
        return None


def _try_canonical_and_digest(receipt: dict) -> tuple[bytes | None, str | None]:
    """Compute unsigned canonical bytes + sha256 receipt_digest in a single pass."""
    try:
        raw = canonical_bytes(records.unsigned_view(receipt))
        return raw, sha256_prefixed(raw)
    except (TypeError, ValueError):
        return None, None


def _scan_depth_and_redactions(node, limit: int) -> tuple[bool, bool]:
    """Iterative depth probe + redaction existence flag in a single tree pass."""
    stack = [(node, 1)]
    has_redactions = False
    while stack:
        current, depth = stack.pop()
        if depth > limit:
            return True, has_redactions
        t = type(current)
        if t is dict:
            is_d = True
        elif t is list:
            is_d = False
        elif isinstance(current, dict):
            is_d = True
        elif isinstance(current, list):
            is_d = False
        else:
            continue
        if is_d:
            if not has_redactions and current.get("redacted") is True:
                has_redactions = True
            if current:
                nxt = depth + 1
                if nxt > limit:
                    return True, has_redactions
                for value in current.values():
                    vt = type(value)
                    if vt is dict or vt is list or (vt not in _SCALAR_TYPES and isinstance(value, (dict, list))):
                        stack.append((value, nxt))
        elif current:
            nxt = depth + 1
            if nxt > limit:
                return True, has_redactions
            for value in current:
                vt = type(value)
                if vt is dict or vt is list or (vt not in _SCALAR_TYPES and isinstance(value, (dict, list))):
                    stack.append((value, nxt))
    return False, has_redactions


def _depth_exceeded(node, limit: int) -> bool:
    """Iterative depth probe so hostile nesting cannot exhaust the stack."""
    too_deep, _ = _scan_depth_and_redactions(node, limit)
    return too_deep


def _iter_redactions(node, path, out):
    stack = [(node, path)]
    while stack:
        current, cur_path = stack.pop()
        t = type(current)
        if t is dict or (t is not list and isinstance(current, dict)):
            if current.get("redacted") is True:
                out.append((cur_path, current))
                continue
            prefix = f"{cur_path}." if cur_path else ""
            for key, value in current.items():
                vt = type(value)
                if vt is dict or vt is list or (vt not in _SCALAR_TYPES and isinstance(value, (dict, list))):
                    stack.append((value, f"{prefix}{key}"))
        elif t is list or isinstance(current, list):
            for index, value in enumerate(current):
                vt = type(value)
                if vt is dict or vt is list or (vt not in _SCALAR_TYPES and isinstance(value, (dict, list))):
                    stack.append((value, f"{cur_path}[{index}]"))


def _check_shape(result: VerifyResult, bundle: dict, receipts: list) -> None:
    """Whole-shape validation before any semantic check.

    Structural violations (a value of the wrong JSON type where the format
    requires an object, list, or string) are recorded up front as
    ``malformed``/``bad_revocation``/``anchor_invalid``, so every later pass
    can rely on shape — and hostile input cannot reach a code path that would
    raise. Semantic checks stay in their own passes.
    """
    for index, receipt in enumerate(receipts):
        if not isinstance(receipt, dict):
            _fatal(result, "malformed", f"receipt {index} is not an object")
            continue
        rid = receipt.get("receipt_id") if isinstance(receipt.get("receipt_id"), str) else None
        if not isinstance(receipt.get("body"), dict):
            _fatal(result, "malformed", "body is not an object", rid)
        if not isinstance(receipt.get("issuer"), dict):
            _fatal(result, "malformed", "issuer is not an object", rid)
    anchors = bundle.get("anchors")
    if anchors is not None and not isinstance(anchors, list):
        _fatal(result, "malformed", "anchors is not a list")
    elif isinstance(anchors, list):
        for anchor in anchors:
            if not isinstance(anchor, dict):
                _fatal(result, "anchor_invalid", "anchor entry is not an object")
    revocations = bundle.get("revocations")
    if revocations is not None and not isinstance(revocations, list):
        _fatal(result, "bad_revocation", "revocations must be a list")
    elif isinstance(revocations, list):
        for statement in revocations:
            if not isinstance(statement, dict):
                _fatal(result, "bad_revocation", "revocation statements must be objects")
    disclosure_map = bundle.get("disclosure_map")
    if disclosure_map is not None and not isinstance(disclosure_map, dict):
        _fatal(result, "malformed", "disclosure_map is not an object")
    chain_head = bundle.get("chain_head")
    if chain_head is not None and not isinstance(chain_head, dict):
        _fatal(result, "malformed", "chain_head is not an object")


def verify_bundle(
    bundle: dict,
    require_anchor: bool = False,
    external_revocations: list | None = None,
    fail_fast: bool = False,
    eval_time: str | None = None,
) -> VerifyResult:
    result = VerifyResult()
    result._fail_fast = bool(fail_fast)
    if fail_fast:
        result.summary["fail_fast"] = True

    eval_dt = None
    if eval_time is not None:
        if not records.validate_timestamp(eval_time):
            result.errors.append(
                {
                    "code": "malformed",
                    "detail": f"eval_time not RFC 3339 UTC: {eval_time!r}",
                    "receipt_id": None,
                }
            )
            if (
                fail_fast
                and isinstance(bundle, dict)
                and not _depth_exceeded(bundle, MAX_NESTING_DEPTH)
                and isinstance(bundle.get("receipts"), list)
                and 0 < len(bundle["receipts"]) <= MAX_RECEIPTS
            ):
                _populate_summary(
                    result,
                    bundle["receipts"],
                    [r for r in bundle["receipts"] if isinstance(r, dict)],
                )
            return _finish(result)
        eval_dt = records.parse_timestamp(eval_time)
        result.summary["evaluation"] = {"eval_time": eval_time}

    if not isinstance(bundle, dict):
        result.errors.append(
            {"code": "malformed", "detail": "bundle is not an object", "receipt_id": None}
        )
        return _finish(result)
    too_deep, has_redactions = _scan_depth_and_redactions(bundle, MAX_NESTING_DEPTH)
    if too_deep:
        result.errors.append(
            {
                "code": "nesting_too_deep",
                "detail": f"bundle nesting exceeds depth {MAX_NESTING_DEPTH}",
                "receipt_id": None,
            }
        )
        return _finish(result)
    result._has_redactions = has_redactions

    receipts = bundle.get("receipts")
    if bundle.get("spec") not in records.SUPPORTED_SPECS:
        result.errors.append(
            {
                "code": "version_unsupported",
                "detail": f"spec={bundle.get('spec')!r}",
                "receipt_id": None,
            }
        )
        if fail_fast and isinstance(receipts, list) and 0 < len(receipts) <= MAX_RECEIPTS:
            _populate_summary(
                result,
                receipts,
                [r for r in receipts if isinstance(r, dict)],
            )
        return _finish(result)

    if not isinstance(receipts, list) or not receipts:
        result.errors.append(
            {"code": "malformed", "detail": "bundle has no receipts", "receipt_id": None}
        )
        return _finish(result)
    if len(receipts) > MAX_RECEIPTS:
        result.errors.append(
            {
                "code": "too_many_receipts",
                "detail": f"{len(receipts)} receipts exceeds limit {MAX_RECEIPTS}",
                "receipt_id": None,
            }
        )
        return _finish(result)

    well_formed = [r for r in receipts if isinstance(r, dict)]
    try:
        _check_shape(result, bundle, receipts)

        task_id = bundle.get("task_id")
        expected_prev = None
        digest_cache: dict[int, str | None] = {}
        sig_verified: dict[int, bool] = {}

        for index, receipt in enumerate(receipts):
            if not isinstance(receipt, dict):
                continue
            rid = receipt.get("receipt_id")
            if receipt.get("spec") not in records.SUPPORTED_SPECS:
                _fatal(result, "version_unsupported", f"receipt spec={receipt.get('spec')!r}", rid)
            if receipt.get("task_id") != task_id:
                _fatal(result, "task_mismatch", "receipt task_id != bundle task_id", rid)
            record_type = receipt.get("type")
            if record_type not in records.RECORD_TYPES or (
                record_type == "state.commitment" and receipt.get("spec") not in ("continuity-receipt/0.5", "continuity-receipt/0.6")
            ) or (
                record_type == "authority.grant" and receipt.get("spec") != "continuity-receipt/0.6"
            ):
                _fatal(result, "unknown_type", f"type={record_type!r}", rid)
                continue
            body = receipt.get("body")
            if not isinstance(body, dict):
                continue
            missing = [
                name
                for name in records.required_fields(record_type, receipt.get("spec"))
                if name not in body
            ]
            if missing:
                _fatal(result, "malformed", f"missing body fields {missing}", rid)
            if receipt.get("spec") in ("continuity-receipt/0.5", "continuity-receipt/0.6"):
                _check_05_body(result, record_type, body, rid)
            if receipt.get("spec") == "continuity-receipt/0.6":
                _check_06_body(result, record_type, body, rid)

            issued_at_raw = receipt.get("issued_at")
            if not records.validate_timestamp(issued_at_raw):
                _fatal(result, "malformed", f"issued_at not RFC 3339 UTC: {issued_at_raw!r}", rid)
            elif eval_dt is not None and records.parse_timestamp(issued_at_raw) > eval_dt:
                rid_text = rid if isinstance(rid, str) else ""
                result.insufficient_reasons.append(f"after_eval_time:{rid_text}")

            if receipt.get("seq") != index:
                _fatal(result, "chain_break", f"seq {receipt.get('seq')} != position {index}", rid)
            if receipt.get("prev") != expected_prev:
                _fatal(result, "chain_break", "prev digest mismatch", rid)
            message, digest = _try_canonical_and_digest(receipt)
            digest_cache[id(receipt)] = digest
            if digest is None:
                _fatal(result, "malformed", "receipt is not canonically encodable (floats are rejected)", rid)
                expected_prev = None
            else:
                expected_prev = digest

            issuer = receipt.get("issuer")
            sig = receipt.get("sig")
            if (
                not isinstance(sig, dict)
                or sig.get("alg") != "ed25519"
                or not isinstance(sig.get("value"), str)
                or not sig.get("value")
            ):
                _fatal(result, "bad_signature", "missing or unsupported sig", rid)
            else:
                issuer_id = issuer.get("id", "") if isinstance(issuer, dict) else ""
                sig_key = sig.get("key")
                if not isinstance(issuer_id, str) or not issuer_id:
                    _fatal(result, "bad_signature", "missing issuer id", rid)
                elif not isinstance(sig_key, str) or sig_key != issuer_id:
                    _fatal(result, "bad_signature", "sig.key does not match issuer.id", rid)
                elif message is None:
                    _fatal(result, "bad_signature", "receipt is not canonically encodable", rid)
                elif not keys.verify(issuer_id, message, sig["value"]):
                    _fatal(result, "bad_signature", "signature does not verify", rid)
                else:
                    sig_verified[id(receipt)] = True

        disclosure_map = bundle.get("disclosure_map")
        if not isinstance(disclosure_map, dict):
            disclosure_map = None
        _check_cross_record(result, well_formed)
        _check_agreements(result, well_formed, digest_cache)
        _check_authority(result, well_formed, digest_cache)
        _check_assurance_authority_binding(result, bundle, well_formed)
        _check_redactions(result, well_formed, disclosure_map or {}, bundle=bundle)
        _check_attestations(result, well_formed)
        _check_provenance(result, well_formed)
        _check_revocations(result, bundle, well_formed, external_revocations, eval_dt=eval_dt)
        _check_anchors(result, bundle, well_formed, require_anchor, digest_cache)
        _check_chain_head(result, bundle, well_formed, require_anchor, digest_cache)
        sig_refs, anchor_refs = _collect_backed_refs(bundle, receipts, digest_cache, sig_verified)
        _check_negative_scope(result, well_formed, digest_cache, sig_refs, anchor_refs)
        _check_cross_layer_anchors(result, bundle, well_formed, require_anchor, digest_cache, sig_refs, anchor_refs)
        _check_causal_relations(result, receipts, digest_cache)
    except _FailFastAbort:
        pass

    _populate_summary(result, receipts, well_formed)
    return _finish(result)


def _check_05_body(result: VerifyResult, record_type: str, body: dict, rid) -> None:
    """Validate the 0.5 vocabulary without changing older receipt semantics."""
    if record_type == "session.pass.created" and body.get("mandala_class") not in (
        "gate-lite", "gate-hard", "local"
    ):
        _fatal(result, "malformed", "mandala_class must be gate-lite, gate-hard, or local", rid)
    if record_type == "task.execution" and body.get("sandbox_class") not in (
        "bwrap", "landlock", "bwrap-landlock", "microvm-ch", "microvm-fc", "none"
    ):
        _fatal(result, "malformed", "sandbox_class is unknown", rid)
    if record_type == "task.execution":
        profile = body.get("runner_profile")
        if body.get("sandbox_class") == "bwrap" and "runner_profile" not in body:
            _fatal(result, "malformed", "bwrap execution requires runner_profile", rid)
        if "runner_profile" in body:
            if (not isinstance(profile, dict)
                    or set(profile) != {"profile_id", "executable_digest", "invocation_digest"}
                    or not isinstance(profile.get("profile_id"), str)
                    or not profile["profile_id"]
                    or not isinstance(profile.get("executable_digest"), str)
                    or not _SHA256_RE.fullmatch(profile["executable_digest"])
                    or not isinstance(profile.get("invocation_digest"), str)
                    or not _SHA256_RE.fullmatch(profile["invocation_digest"])):
                _fatal(result, "malformed", "runner_profile must contain a nonempty profile_id and sha256 executable_digest and invocation_digest", rid)
    if record_type == "state.commitment":
        if not isinstance(body.get("state_kind"), str) or not body["state_kind"]:
            _fatal(result, "malformed", "state_kind must be nonempty text", rid)
        if not isinstance(body.get("scope"), str) or not body["scope"]:
            _fatal(result, "malformed", "scope must be nonempty text", rid)
        if isinstance(body.get("count"), bool) or not isinstance(body.get("count"), int) or not 0 <= body["count"] <= 2**53 - 1:
            _fatal(result, "malformed", "count must be an exact JSON integer from 0 through 2^53-1", rid)
        if not isinstance(body.get("head_digest"), str) or not _SHA256_RE.fullmatch(body["head_digest"]):
            _fatal(result, "malformed", "head_digest must be a sha256 digest", rid)
        root = body.get("merkle_root")
        if root is not None and (not isinstance(root, str) or not _MERKLE_RE.fullmatch(root)):
            _fatal(result, "malformed", "merkle_root must be a merkle-sha256 digest", rid)


def _check_06_body(result: VerifyResult, record_type: str, body: dict, rid) -> None:
    """Validate the 0.6 authority vocabulary (shape only; no identity claims)."""
    if record_type != "authority.grant":
        return
    if not isinstance(body.get("grant_id"), str) or not body["grant_id"]:
        _fatal(result, "malformed", "grant_id must be nonempty text", rid)
    principal = body.get("principal")
    if (
        not isinstance(principal, dict)
        or not isinstance(principal.get("id"), str)
        or not principal["id"]
        or principal.get("assurance") not in ("self_asserted", "issuer_verified")
    ):
        _fatal(result, "malformed", "principal must name an id and an assurance of self_asserted or issuer_verified", rid)
    if not isinstance(body.get("agent"), str) or not body["agent"]:
        _fatal(result, "malformed", "agent must be a nonempty identifier", rid)
    scope = body.get("scope")
    if (
        not isinstance(scope, list)
        or not scope
        or any(not isinstance(item, str) or not item for item in scope)
    ):
        _fatal(result, "malformed", "scope must be a nonempty list of nonempty strings", rid)
    granted = body.get("granted_at")
    if not records.validate_timestamp(granted):
        _fatal(result, "malformed", "granted_at must be an RFC 3339 UTC timestamp", rid)
    expires = body.get("expires_at")
    if expires is not None:
        if not records.validate_timestamp(expires):
            _fatal(result, "malformed", "expires_at must be an RFC 3339 UTC timestamp", rid)
        elif records.validate_timestamp(granted) and records.parse_timestamp(expires) <= records.parse_timestamp(granted):
            _fatal(result, "malformed", "expires_at must follow granted_at", rid)
    if body.get("review_policy") is not None and body["review_policy"] not in ("none", "flagged", "full"):
        _fatal(result, "malformed", "review_policy must be none, flagged, or full", rid)
    if body.get("constraints") is not None and not isinstance(body["constraints"], dict):
        _fatal(result, "malformed", "constraints must be an object", rid)
    policy_ref = body.get("policy_ref")
    if policy_ref is not None and (not isinstance(policy_ref, str) or not _SHA256_RE.fullmatch(policy_ref)):
        _fatal(result, "malformed", "policy_ref must be a sha256 digest", rid)
    gate_ref = body.get("gate_ref")
    if gate_ref is not None and (not isinstance(gate_ref, str) or not gate_ref):
        _fatal(result, "malformed", "gate_ref must be nonempty text", rid)


def _check_cross_record(result: VerifyResult, receipts: list) -> None:
    pass_receipt = None
    decisions = []
    settlements = []
    first_delivery = None
    has_termination = False
    for index, receipt in enumerate(receipts):
        rtype = receipt.get("type")
        if rtype == "session.pass.created":
            if pass_receipt is None:
                pass_receipt = receipt
        elif rtype == "task.decision":
            decisions.append(receipt)
        elif rtype == "settlement":
            settlements.append((index, receipt))
        elif rtype == "delivery.attestation":
            if first_delivery is None:
                first_delivery = index
        elif rtype == "task.termination":
            has_termination = True

    if pass_receipt is None:
        _fatal(result, "malformed", "chain has no session.pass.created receipt")
        return
    pass_body = pass_receipt.get("body")
    if not isinstance(pass_body, dict):
        return
    policy_version = pass_body.get("policy_version")

    for receipt in decisions:
        body = receipt.get("body")
        if not isinstance(body, dict):
            continue
        if body.get("policy_version") != policy_version:
            _fatal(
                result,
                "policy_mismatch",
                f"decision policy {body.get('policy_version')!r} "
                f"!= pass policy {policy_version!r}",
                receipt.get("receipt_id"),
            )

    spend_cap = pass_body.get("spend_cap")
    if spend_cap is not None and not isinstance(spend_cap, dict):
        _fatal(
            result,
            "malformed",
            "pass spend_cap is not an object",
            pass_receipt.get("receipt_id"),
        )
        spend_cap = None

    for index, settlement in settlements:
        body = settlement.get("body")
        if not isinstance(body, dict):
            continue
        amount = body.get("amount") if "amount" in body else {}
        if not isinstance(amount, dict):
            _fatal(
                result,
                "malformed",
                "settlement amount is not an object",
                settlement.get("receipt_id"),
            )
            continue
        if spend_cap is not None:
            try:
                exceeds = amount.get("currency") != spend_cap.get("currency") or int(
                    amount.get("minor", 0)
                ) > int(spend_cap.get("minor", 0))
            except (TypeError, ValueError):
                _fatal(
                    result,
                    "malformed",
                    "settlement amount is not numeric",
                    settlement.get("receipt_id"),
                )
                exceeds = False
            if exceeds:
                _fatal(
                    result,
                    "cap_exceeded",
                    f"settlement {amount} exceeds cap {spend_cap}",
                    settlement.get("receipt_id"),
                )
        if body.get("gated_on_delivery") and (first_delivery is None or first_delivery > index):
            _fatal(
                result,
                "delivery_before_settlement",
                "gated settlement recorded before any delivery attestation",
                settlement.get("receipt_id"),
            )

    if not has_termination:
        _fatal(result, "missing_termination", "task has no termination receipt")


def _check_agreements(
    result: VerifyResult, receipts: list, digest_cache: dict[int, str | None] | None = None
) -> None:
    """Offer → accept binding: 0.3 resolves the offer; 0.4 carries the binding.

    0.3 (unchanged): `offer_ref` resolves to an offer in the bundle; `offer_id`
    and `terms_hash` must match (`offer_mismatch`); an accept after the offer's
    `valid_until` is expired (`offer_expired`). A missing offer is
    INSUFFICIENT_EVIDENCE (`missing_offer`), never silently trusted.

    0.4 additions:
    - The accept names the offeree (`offeree` is required) and must be signed
      by it; it must equal the offer's offeree — otherwise `offeree_mismatch`.
    - The accept must follow the offer in time (`accept_before_offer`).
    - A 0.4 bound record (`BOUND_TYPES`) carrying `agreement_ref` must resolve
      to an accept in the bundle (absent → `missing_agreement`), must follow it
      (`agreement_before_accept`), and its issuer must be the accept's offeree
      (`agreement_issuer_mismatch`). Non-0.4 records ignore `agreement_ref` as
      an additional member.
    - The offeree's post-accept bound records must carry `agreement_ref`
      (`missing_agreement_ref`), and an accept nothing references is
      `agreement_unreferenced` — both PROVISIONAL: the linkage evidence is
      missing, not false.
    """
    offers: dict = {}
    accepts: dict = {}
    accept_list: list = []
    bound_with_ref: list = []
    for r in receipts:
        record_type = r.get("type")
        if record_type == "agreement.offer" or record_type == "agreement.accept":
            if record_type == "agreement.accept":
                accept_list.append(r)
            digest = digest_cache[id(r)] if digest_cache is not None and id(r) in digest_cache else _try_digest(r)
            if digest is None:
                continue
            (offers if record_type == "agreement.offer" else accepts)[digest] = r
        elif (
            record_type in agreements.BOUND_TYPES
            and r.get("spec") in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6")
        ):
            body = r.get("body")
            if isinstance(body, dict) and body.get("agreement_ref") is not None:
                bound_with_ref.append((r, body["agreement_ref"]))

    if not accept_list and not bound_with_ref and not accepts:
        return

    for receipt in accept_list:
        _check_accept(result, receipt, offers)

    referenced: set = set()
    for receipt, ref in bound_with_ref:
        accept = accepts.get(ref) if isinstance(ref, str) else None
        if accept is None:
            result.insufficient_reasons.append(
                f"missing_agreement:{receipt.get('receipt_id')}"
            )
            continue
        referenced.add(ref)
        accept_body = accept.get("body")
        if not isinstance(accept_body, dict):
            continue
        accept_issued = accept.get("issued_at")
        bound_issued = receipt.get("issued_at")
        if (
            records.validate_timestamp(accept_issued)
            and records.validate_timestamp(bound_issued)
            and records.parse_timestamp(bound_issued) < records.parse_timestamp(accept_issued)
        ):
            _fatal(
                result,
                "agreement_before_accept",
                f"bound receipt issued before its accept {accept.get('receipt_id')}",
                receipt.get("receipt_id"),
            )
        issuer = receipt.get("issuer")
        issuer_id = issuer.get("id") if isinstance(issuer, dict) else None
        offeree = accept_body.get("offeree")
        if isinstance(offeree, str) and issuer_id != offeree:
            _fatal(
                result,
                "agreement_issuer_mismatch",
                f"bound receipt issuer {issuer_id!r} is not the offeree",
                receipt.get("receipt_id"),
            )

    if accepts:
        _check_agreement_completeness(result, receipts, accepts, referenced)


def _check_authority(
    result: VerifyResult, receipts: list, digest_cache: dict[int, str | None] | None = None
) -> None:
    """0.6 authority binding (shape only — identity is never resolved):

    - A `authority.grant` receipt defines a scoped authority. Its `principal`
      is an opaque identifier with a self-declared assurance; the verifier
      checks shape and signatures, not who the principal is.
    - A 0.6 bound record (`BOUND_TYPES`) carrying `authority_ref` must resolve
      to a grant in the bundle (absent → `missing_authority`), must not
      predate it (`authority_before_grant`), must be signed by the grant's
      `agent` (`authority_agent_mismatch`), and must fall inside the grant
      window (`authority_expired`).
    - A grant nothing references is `authority_unreferenced` — PROVISIONAL.
    - `scope` and `constraints` are labels, not enforcement: consumers compare
      them out-of-band (same posture as the state.commitment `scope` label).
    """
    grants: dict = {}
    bound_with_ref: list = []
    for r in receipts:
        rtype = r.get("type")
        if rtype == "authority.grant":
            digest = digest_cache[id(r)] if digest_cache is not None and id(r) in digest_cache else _try_digest(r)
            if digest is not None:
                grants[digest] = r
        elif rtype in agreements.BOUND_TYPES and r.get("spec") == "continuity-receipt/0.6":
            body = r.get("body")
            if isinstance(body, dict) and body.get("authority_ref") is not None:
                bound_with_ref.append((r, body["authority_ref"]))

    if not grants and not bound_with_ref:
        return

    referenced: set = set()
    for receipt, ref in bound_with_ref:
        grant = grants.get(ref) if isinstance(ref, str) else None
        if grant is None:
            result.insufficient_reasons.append(
                f"missing_authority:{receipt.get('receipt_id')}"
            )
            continue
        referenced.add(ref)
        grant_body = grant.get("body")
        if not isinstance(grant_body, dict):
            continue
        grant_issued = grant.get("issued_at")
        bound_issued = receipt.get("issued_at")
        # authority is effective from the later of when it was granted and
        # when the grant receipt was signed
        effective = grant_issued
        granted_at = grant_body.get("granted_at")
        if records.validate_timestamp(granted_at) and (
            not records.validate_timestamp(effective)
            or records.parse_timestamp(granted_at) > records.parse_timestamp(effective)
        ):
            effective = granted_at
        if (
            records.validate_timestamp(effective)
            and records.validate_timestamp(bound_issued)
            and records.parse_timestamp(bound_issued) < records.parse_timestamp(effective)
        ):
            _fatal(
                result,
                "authority_before_grant",
                f"bound receipt issued before its authority grant {grant.get('receipt_id')}",
                receipt.get("receipt_id"),
            )
        issuer = receipt.get("issuer")
        issuer_id = issuer.get("id") if isinstance(issuer, dict) else None
        agent = grant_body.get("agent")
        if isinstance(agent, str) and issuer_id != agent:
            _fatal(
                result,
                "authority_agent_mismatch",
                f"bound receipt issuer {issuer_id!r} is not the grant's agent",
                receipt.get("receipt_id"),
            )
        expires = grant_body.get("expires_at")
        if (
            records.validate_timestamp(expires)
            and records.validate_timestamp(bound_issued)
            and records.parse_timestamp(bound_issued) > records.parse_timestamp(expires)
        ):
            _fatal(
                result,
                "authority_expired",
                f"bound receipt issued after the authority window {expires}",
                receipt.get("receipt_id"),
            )

    for digest, grant in grants.items():
        if digest not in referenced:
            result.provisional_reasons.append(
                f"authority_unreferenced:{grant.get('receipt_id')}"
            )


def _extract_actor_keys(actor: dict, label: str, result: VerifyResult, rid) -> set[str]:
    keys_found: set[str] = set()
    for field in ("key_id", "public_key"):
        if field in actor and actor[field] is not None:
            val = actor[field]
            if not isinstance(val, str) or not val:
                _fatal(result, "malformed", f"{label}.{field} must be a non-empty string", rid)
            else:
                keys_found.add(val)
    if not keys_found:
        _fatal(result, "malformed", f"{label} requires key_id or public_key", rid)
    return keys_found


def _validate_workload_actor(actor, label: str, result: VerifyResult, rid) -> set[str]:
    if not isinstance(actor, dict):
        _fatal(result, "malformed", f"{label} must be an object", rid)
        return set()
    keys_found = _extract_actor_keys(actor, label, result, rid)
    digest = actor.get("binary_digest")
    if not records.validate_binary_digest(digest):
        _fatal(
            result,
            "malformed",
            f"{label}.binary_digest missing or invalid hash digest",
            rid,
        )
    return keys_found


def _validate_human_authority(actor, label: str, result: VerifyResult, rid) -> set[str]:
    if not isinstance(actor, dict):
        _fatal(result, "malformed", f"{label} must be an object", rid)
        return set()
    return _extract_actor_keys(actor, label, result, rid)


def _validate_authority_binding_obj(
    binding, label: str, result: VerifyResult, rid, known_workload_keys: set[str]
) -> None:
    if not isinstance(binding, dict):
        _fatal(result, "malformed", f"{label} must be an object", rid)
        return
    if "workload_actor" not in binding:
        _fatal(result, "malformed", f"{label} missing workload_actor", rid)
        w_keys: set[str] = set()
    else:
        w_keys = _validate_workload_actor(
            binding["workload_actor"], f"{label}.workload_actor", result, rid
        )
        known_workload_keys.update(w_keys)
    if "human_authority" not in binding:
        _fatal(result, "malformed", f"{label} missing human_authority", rid)
        h_keys: set[str] = set()
    else:
        h_keys = _validate_human_authority(
            binding["human_authority"], f"{label}.human_authority", result, rid
        )
    meaning = binding.get("signature_meaning")
    if not records.validate_signature_meaning(meaning):
        _fatal(
            result,
            "malformed",
            f"{label}.signature_meaning invalid: {meaning!r}",
            rid,
        )
    if w_keys and h_keys and (w_keys & h_keys):
        _fatal(
            result,
            "authority_agent_mismatch",
            f"{label}.human_authority cannot reuse workload_actor key",
            rid,
        )


def _validate_review_gates_list(
    gates, label: str, result: VerifyResult, rid, known_workload_keys: set[str]
) -> None:
    if not isinstance(gates, list) or not gates:
        _fatal(result, "malformed", f"{label} must be a non-empty array", rid)
        return
    for idx, gate in enumerate(gates):
        g_label = f"{label}[{idx}]"
        if not isinstance(gate, dict):
            _fatal(result, "malformed", f"{g_label} must be an object", rid)
            continue
        if "gate_id" in gate and gate["gate_id"] is not None:
            if not isinstance(gate["gate_id"], str) or not gate["gate_id"]:
                _fatal(result, "malformed", f"{g_label}.gate_id must be a non-empty string", rid)
        if "reviewed_at" in gate and gate["reviewed_at"] is not None:
            if not records.validate_timestamp(gate["reviewed_at"]):
                _fatal(
                    result,
                    "malformed",
                    f"{g_label}.reviewed_at not RFC 3339 UTC: {gate['reviewed_at']!r}",
                    rid,
                )
        local_w_keys: set[str] = set()
        if "workload_actor" in gate and gate["workload_actor"] is not None:
            local_w_keys = _validate_workload_actor(
                gate["workload_actor"], f"{g_label}.workload_actor", result, rid
            )
            known_workload_keys.update(local_w_keys)
        if "human_authority" not in gate:
            _fatal(result, "malformed", f"{g_label} missing human_authority", rid)
            h_keys: set[str] = set()
        else:
            h_keys = _validate_human_authority(
                gate["human_authority"], f"{g_label}.human_authority", result, rid
            )
        meaning = gate.get("signature_meaning")
        if not records.validate_signature_meaning(meaning):
            _fatal(
                result,
                "malformed",
                f"{g_label}.signature_meaning invalid: {meaning!r}",
                rid,
            )
        if h_keys and (h_keys & (local_w_keys | known_workload_keys)):
            _fatal(
                result,
                "authority_agent_mismatch",
                f"{g_label}.human_authority cannot reuse workload_actor key",
                rid,
            )


def _check_assurance_authority_binding(
    result: VerifyResult, bundle: dict, receipts: list
) -> None:
    """Opt-in CPR-Assurance/1.0 dual-actor attribution & signature_meaning."""
    profile = bundle.get("assurance_profile")
    if profile is not None and profile != records.ASSURANCE_PROFILE_1_0:
        _fatal(
            result,
            "version_unsupported",
            f"assurance_profile={profile!r}",
            None,
        )

    has_bundle_binding = "authority_binding" in bundle and bundle["authority_binding"] is not None
    has_bundle_gates = "review_gates" in bundle and bundle["review_gates"] is not None
    receipt_entries = [
        r
        for r in receipts
        if ("authority_binding" in r and r["authority_binding"] is not None)
        or ("review_gates" in r and r["review_gates"] is not None)
    ]

    if profile is None and not has_bundle_binding and not has_bundle_gates and not receipt_entries:
        return

    if profile == records.ASSURANCE_PROFILE_1_0 and not has_bundle_binding and not has_bundle_gates and not receipt_entries:
        _fatal(
            result,
            "malformed",
            "CPR-Assurance/1.0 requires authority_binding or review_gates",
            None,
        )
        return

    bundle_workload_keys: set[str] = set()
    if has_bundle_binding:
        _validate_authority_binding_obj(
            bundle["authority_binding"],
            "authority_binding",
            result,
            None,
            bundle_workload_keys,
        )
    if has_bundle_gates:
        _validate_review_gates_list(
            bundle["review_gates"],
            "review_gates",
            result,
            None,
            bundle_workload_keys,
        )
    for r in receipt_entries:
        rid = r.get("receipt_id")
        receipt_workload_keys: set[str] = set(bundle_workload_keys)
        if "authority_binding" in r and r["authority_binding"] is not None:
            _validate_authority_binding_obj(
                r["authority_binding"],
                "authority_binding",
                result,
                rid,
                receipt_workload_keys,
            )
        if "review_gates" in r and r["review_gates"] is not None:
            _validate_review_gates_list(
                r["review_gates"],
                "review_gates",
                result,
                rid,
                receipt_workload_keys,
            )


def _check_accept(result: VerifyResult, receipt: dict, offers: dict) -> None:
    body = receipt.get("body")
    if not isinstance(body, dict):
        return
    offer_ref = body.get("offer_ref")
    offer = offers.get(offer_ref) if isinstance(offer_ref, str) else None
    if offer is None:
        result.insufficient_reasons.append(f"missing_offer:{receipt.get('receipt_id')}")
        return
    offer_body = offer.get("body")
    if not isinstance(offer_body, dict):
        return
    valid_until = offer_body.get("valid_until")
    if not records.validate_timestamp(valid_until):
        _fatal(
            result,
            "malformed",
            f"offer valid_until not RFC 3339 UTC: {valid_until!r}",
            offer.get("receipt_id"),
        )
        return
    if (
        body.get("offer_id") != offer_body.get("offer_id")
        or body.get("terms_hash") != offer_body.get("terms_hash")
    ):
        _fatal(
            result,
            "offer_mismatch",
            "accept does not match the referenced offer",
            receipt.get("receipt_id"),
        )
        return
    accept_issued = receipt.get("issued_at")
    if records.validate_timestamp(accept_issued) and records.parse_timestamp(
        accept_issued
    ) > records.parse_timestamp(valid_until):
        _fatal(
            result,
            "offer_expired",
            f"accept issued after offer valid_until {valid_until}",
            receipt.get("receipt_id"),
        )
    if receipt.get("spec") not in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6"):
        return
    offeree = body.get("offeree")
    issuer = receipt.get("issuer")
    issuer_id = issuer.get("id") if isinstance(issuer, dict) else None
    if not isinstance(offeree, str) or not offeree:
        _fatal(
            result,
            "malformed",
            f"accept offeree is not a string: {offeree!r}",
            receipt.get("receipt_id"),
        )
    elif issuer_id != offeree or offeree != offer_body.get("offeree"):
        _fatal(
            result,
            "offeree_mismatch",
            f"accept offeree {offeree!r} does not match the signer {issuer_id!r} / offer",
            receipt.get("receipt_id"),
        )
    offer_issued = offer.get("issued_at")
    if (
        records.validate_timestamp(accept_issued)
        and records.validate_timestamp(offer_issued)
        and records.parse_timestamp(accept_issued) < records.parse_timestamp(offer_issued)
    ):
        _fatal(
            result,
            "accept_before_offer",
            f"accept issued before offer {offer.get('receipt_id')}",
            receipt.get("receipt_id"),
        )


def _check_agreement_completeness(
    result: VerifyResult, receipts: list, accepts: dict, referenced: set
) -> None:
    """0.4: an accept nothing references, and offeree receipts that skip the ref."""
    for digest, accept in accepts.items():
        if accept.get("spec") in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6") and digest not in referenced:
            result.provisional_reasons.append(
                f"agreement_unreferenced:{accept.get('receipt_id')}"
            )
    for receipt in receipts:
        if receipt.get("spec") not in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6"):
            continue
        if receipt.get("type") not in agreements.BOUND_TYPES:
            continue
        body = receipt.get("body")
        if not isinstance(body, dict) or body.get("agreement_ref") is not None:
            continue
        issuer = receipt.get("issuer")
        issuer_id = issuer.get("id") if isinstance(issuer, dict) else None
        bound_issued = receipt.get("issued_at")
        if not isinstance(issuer_id, str) or not records.validate_timestamp(bound_issued):
            continue
        bound_at = records.parse_timestamp(bound_issued)
        for accept in accepts.values():
            if accept.get("spec") not in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6"):
                continue
            accept_body = accept.get("body")
            if not isinstance(accept_body, dict) or accept_body.get("offeree") != issuer_id:
                continue
            accept_issued = accept.get("issued_at")
            if not records.validate_timestamp(accept_issued):
                continue
            if records.parse_timestamp(accept_issued) <= bound_at:
                result.provisional_reasons.append(
                    f"missing_agreement_ref:{receipt.get('receipt_id')}"
                )
                break


def _validate_ns3s_tombstone_obj(
    result: VerifyResult, obj: dict, context: str, tombstone_ledger_digest_fn
) -> tuple[set[str], set[str]]:
    """Validate an NS3S v3 tombstone object; return (erased_commits, erased_paths)."""
    erased_commits: set[str] = set()
    erased_paths: set[str] = set()
    fmt = obj.get("format")
    if fmt is not None and fmt != "ns3s/v3":
        _fatal(result, "malformed", f"{context}.format must be 'ns3s/v3'")
        return erased_commits, erased_paths

    revoked_ids = obj.get("revoked_vault_ids")
    erasure_count = obj.get("erasure_count")
    ledger_digest = obj.get("ledger_digest")

    if erasure_count is not None and (isinstance(erasure_count, bool) or not isinstance(erasure_count, int) or erasure_count < 0):
        _fatal(result, "tombstone_mismatch", f"{context}.erasure_count must be a non-negative integer")
        return erased_commits, erased_paths

    if ledger_digest is not None and (not isinstance(ledger_digest, str) or not _SHA256_RE.match(ledger_digest)):
        _fatal(result, "tombstone_mismatch", f"{context}.ledger_digest must be a sha256 digest")
        return erased_commits, erased_paths

    if revoked_ids is not None:
        try:
            computed = tombstone_ledger_digest_fn(revoked_ids)
        except ValueError as exc:
            _fatal(result, "tombstone_mismatch", f"{context}.revoked_vault_ids invalid: {exc}")
            return erased_commits, erased_paths
        if erasure_count is not None and erasure_count != len(revoked_ids):
            _fatal(result, "tombstone_mismatch", f"{context}.erasure_count does not match revoked_vault_ids length")
            return erased_commits, erased_paths
        if ledger_digest is not None and ledger_digest != computed:
            _fatal(result, "tombstone_mismatch", f"{context}.ledger_digest does not match revoked_vault_ids")
            return erased_commits, erased_paths

    raw_commits = obj.get("erased_commits")
    if raw_commits is not None:
        if not isinstance(raw_commits, list) or any(not isinstance(c, str) or not _SHA256_RE.match(c) for c in raw_commits):
            _fatal(result, "malformed", f"{context}.erased_commits must be a list of sha256 digests")
            return erased_commits, erased_paths
        erased_commits.update(raw_commits)

    raw_paths = obj.get("erased_paths")
    if raw_paths is not None:
        if not isinstance(raw_paths, list) or any(not isinstance(p, str) or not p for p in raw_paths):
            _fatal(result, "malformed", f"{context}.erased_paths must be a list of non-empty strings")
            return erased_commits, erased_paths
        erased_paths.update(raw_paths)

    return erased_commits, erased_paths


def _resolve_receipt_path(receipts: list, path: str):
    """Resolve `receipts[i].body....` path if present; return (found, value)."""
    parts = path.split(".")
    if not parts or not parts[0].startswith("receipts[") or not parts[0].endswith("]"):
        return False, None
    try:
        idx = int(parts[0][len("receipts["):-1])
    except ValueError:
        return False, None
    if idx < 0 or idx >= len(receipts):
        return False, None
    node = receipts[idx]
    for token in parts[1:]:
        if "[" in token and token.endswith("]"):
            key, _, rest = token[:-1].partition("[")
            if not isinstance(node, dict) or key not in node:
                return False, None
            arr = node[key]
            try:
                arr_idx = int(rest)
            except ValueError:
                return False, None
            if not isinstance(arr, list) or arr_idx < 0 or arr_idx >= len(arr):
                return False, None
            node = arr[arr_idx]
        else:
            if not isinstance(node, dict) or token not in node:
                return False, None
            node = node[token]
    return True, node


def _check_redactions(
    result: VerifyResult, receipts: list, disclosure_map: dict, bundle: dict | None = None
) -> None:
    ns3s_tombstones = bundle.get("ns3s_tombstones") if isinstance(bundle, dict) else None
    if not getattr(result, "_has_redactions", True) and ns3s_tombstones is None:
        return

    from .disclose import tombstone_ledger_digest, verify_salted_merkle_proof

    tombstoned_commits: set[str] = set()
    tombstoned_paths: set[str] = set()
    if ns3s_tombstones is not None:
        if not isinstance(ns3s_tombstones, dict):
            _fatal(result, "malformed", "ns3s_tombstones is not an object")
        else:
            commits, paths = _validate_ns3s_tombstone_obj(
                result, ns3s_tombstones, "ns3s_tombstones", tombstone_ledger_digest
            )
            tombstoned_commits.update(commits)
            tombstoned_paths.update(paths)

    redactions: list[tuple[str, dict]] = []
    _iter_redactions(receipts, "receipts", redactions)

    tombstoned_summary: list[str] = []
    retained_summary: list[str] = []

    for path, field in redactions:
        if _required_field_for_path(path, receipts):
            _fatal(result, "redacted_required", f"required field redacted at {path}")
            continue

        disposition = field.get("erasure_disposition")
        if disposition is not None and disposition not in ("erased", "retained_under_obligation"):
            _fatal(result, "malformed", f"invalid erasure_disposition at {path}")
            continue
        if disposition == "retained_under_obligation" and field.get("erased"):
            _fatal(result, "claim_contradiction", f"erased field cannot be retained_under_obligation at {path}")
            continue

        if "tombstone" in field:
            t_obj = field.get("tombstone")
            if not isinstance(t_obj, dict):
                _fatal(result, "malformed", f"tombstone at {path} is not an object")
                continue
            c_set, p_set = _validate_ns3s_tombstone_obj(
                result, t_obj, f"{path}.tombstone", tombstone_ledger_digest
            )
            tombstoned_commits.update(c_set)
            tombstoned_paths.update(p_set)

        if any(k in field for k in ("merkle_root", "merkle_path", "leaf_index", "tree_size")):
            commit_val = field.get("commit")
            merkle_root = field.get("merkle_root")
            leaf_index = field.get("leaf_index")
            tree_size = field.get("tree_size")
            merkle_path = field.get("merkle_path")
            if not verify_salted_merkle_proof(
                path, commit_val, merkle_root, leaf_index, tree_size, merkle_path
            ):
                _fatal(result, "merkle_commit_mismatch", f"salted merkle proof failed at {path}")
                continue

        is_erased = (
            bool(field.get("erased"))
            or disposition == "erased"
            or ("tombstone" in field)
            or (path in tombstoned_paths)
        )
        if is_erased and isinstance(field.get("commit"), str):
            tombstoned_commits.add(field["commit"])
            tombstoned_paths.add(path)

        entry = disclosure_map.get(path)
        if is_erased:
            if entry is not None:
                _fatal(result, "erasure_resurrection", f"erased payload re-presented at {path}")
                continue
            result.insufficient_reasons.append(f"erased_content:{path}")
            if path not in tombstoned_summary:
                tombstoned_summary.append(path)
            continue

        if isinstance(entry, dict) and "salt" in entry and "value" in entry:
            try:
                commit = commit_field(entry["salt"], entry["value"])
            except (TypeError, ValueError):
                _fatal(result, "commit_mismatch", f"disclosure entry malformed at {path}")
                continue
            if commit != field.get("commit"):
                _fatal(result, "commit_mismatch", f"commit mismatch at {path}")
                continue
            if commit in tombstoned_commits:
                _fatal(result, "erasure_resurrection", f"tombstoned commit replayed at {path}")
                continue
            if disposition == "retained_under_obligation" and path not in retained_summary:
                retained_summary.append(path)
            continue

        if isinstance(field.get("commit"), str) and field["commit"] in tombstoned_commits:
            _fatal(result, "erasure_resurrection", f"tombstoned commit replayed without erasure at {path}")
            continue

        if disposition == "retained_under_obligation":
            result.provisional_reasons.append(f"retained_under_obligation:{path}")
            if path not in retained_summary:
                retained_summary.append(path)
        else:
            result.provisional_reasons.append(f"redacted_without_disclosure:{path}")

    # Replay checks against disclosure_map and plaintext receipt paths
    for d_path, entry in disclosure_map.items():
        if isinstance(entry, dict) and "salt" in entry and "value" in entry:
            try:
                commit = commit_field(entry["salt"], entry["value"])
            except (TypeError, ValueError):
                continue
            if commit in tombstoned_commits:
                _fatal(result, "erasure_resurrection", f"tombstoned commit replayed in disclosure_map at {d_path}")

    for t_path in sorted(tombstoned_paths):
        found, val = _resolve_receipt_path(receipts, t_path)
        if found and not (isinstance(val, dict) and val.get("redacted") is True):
            _fatal(result, "erasure_resurrection", f"erased path re-presented in plaintext at {t_path}")

    if tombstoned_summary:
        result.summary["erasure_status"] = "TOMBSTONED"
        result.summary["tombstoned_paths"] = tombstoned_summary
    if retained_summary:
        result.summary["retained_under_obligation"] = retained_summary


def _check_attestations(result: VerifyResult, receipts: list) -> None:
    """0.2: counterparty attestations are verified per-signature and reported.

    Absence of an attestation is visible in the summary but does not change the
    verdict (documented in the threat model; counterparty id alone is the
    minimum required evidence).
    """
    seen = []
    for receipt in receipts:
        if receipt.get("type") != "delivery.attestation":
            continue
        body = receipt.get("body", {})
        counterparty = body.get("counterparty", {}) if isinstance(body, dict) else {}
        attestation = counterparty.get("attestation") if isinstance(counterparty, dict) else None
        if not attestation:
            seen.append(
                {
                    "receipt_id": receipt.get("receipt_id"),
                    "counterparty": counterparty.get("id") if isinstance(counterparty, dict) else None,
                    "attestation": "absent",
                }
            )
            continue
        view = None
        if (
            isinstance(attestation, dict)
            and attestation.get("alg") == "ed25519"
            and isinstance(attestation.get("key"), str)
            and isinstance(attestation.get("value"), str)
        ):
            try:
                view = canonical_bytes(records.attestation_view(body))
            except (TypeError, ValueError):
                view = None
        valid = view is not None and keys.verify(
            attestation["key"], view, attestation["value"]
        )
        seen.append(
            {
                "receipt_id": receipt.get("receipt_id"),
                "counterparty": counterparty.get("id") if isinstance(counterparty, dict) else None,
                "attestation": "valid" if valid else "invalid",
                "key": attestation.get("key") if isinstance(attestation, dict) else None,
            }
        )
        if not valid:
            _fatal(
                result,
                "bad_attestation",
                "counterparty attestation does not verify",
                receipt.get("receipt_id"),
            )
    if seen:
        result.summary["attestations"] = seen


def _check_provenance(result: VerifyResult, receipts: list) -> None:
    """0.2: observed_sources_hash is a flat sha256 or a merkle-sha256 root."""
    for receipt in receipts:
        if receipt.get("type") != "task.decision":
            continue
        body = receipt.get("body")
        if not isinstance(body, dict):
            continue
        provenance = body.get("input_provenance")
        if not isinstance(provenance, dict):
            continue
        observed = provenance.get("observed_sources_hash")
        if observed is None:
            continue
        if not isinstance(observed, str) or not observed.startswith(PROVENANCE_PREFIXES):
            _fatal(
                result,
                "provenance_invalid",
                f"observed_sources_hash has unsupported form: {observed!r}",
                receipt.get("receipt_id"),
            )


def _check_revocations(
    result: VerifyResult,
    bundle: dict,
    receipts: list,
    external_revocations: list | None = None,
    eval_dt=None,
) -> None:
    """0.2: revocation statements (self-signed by the revoked key).

    Statements may arrive inside the bundle and/or from external revocation
    lists (0.3 tooling, REVOCATION_DISTRIBUTION.md); the two are merged and
    deduplicated. A receipt is UNTRUSTED (`key_revoked`) when its issuer key
    was revoked at or before the receipt's issued_at. Receipts issued before
    revocation remain valid; invalid statements are themselves an error
    (fail-closed). When `eval_dt` is supplied, all statement signatures are
    still verified fail-closed, and only statements with `revoked_at <= eval_dt`
    are applied to receipts.
    """
    bundle_revocations = bundle.get("revocations")
    if not bundle_revocations and external_revocations is None:
        return
    if bundle_revocations is None:
        bundle_revocations = []
    elif not isinstance(bundle_revocations, list):
        return
    if not all(isinstance(statement, dict) for statement in bundle_revocations):
        return
    try:
        revocations = merge_statements(bundle_revocations, external_revocations)
        revoked, statement_errors = verify_statements(revocations)
    except (TypeError, ValueError) as exc:
        _fatal(result, "bad_revocation", f"revocations unusable: {exc}")
        return
    for code, detail in statement_errors:
        _fatal(result, code, detail)
    checked = len(revoked)
    if eval_dt is not None:
        applied_revoked = [(key_id, dt) for key_id, dt in revoked if dt <= eval_dt]
        eval_summary = result.summary.setdefault("evaluation", {})
        eval_summary["revocations_applied"] = len(applied_revoked)
        eval_summary["revocations_total"] = len(revocations)
    else:
        applied_revoked = revoked

    for receipt in receipts:
        issuer = receipt.get("issuer")
        key_id = issuer.get("id") if isinstance(issuer, dict) else None
        issued = receipt.get("issued_at")
        if not isinstance(key_id, str) or not records.validate_timestamp(issued):
            continue
        issued_at = records.parse_timestamp(issued)
        for revoked_key, revoked_at in applied_revoked:
            if revoked_key == key_id and issued_at >= revoked_at:
                _fatal(
                    result,
                    "key_revoked",
                    f"issuer key {key_id} was revoked at {revoked_at.isoformat()}",
                    receipt.get("receipt_id"),
                )
    if revocations:
        result.summary["revocations_checked"] = checked
    if external_revocations is not None:
        result.summary["revocations_external"] = len(external_revocations)


def _required_field_for_path(path: str, receipts: list) -> str | None:
    parts = path.split(".")
    if len(parts) >= 3 and parts[0].startswith("receipts[") and parts[1] == "body":
        index_text = parts[0][len("receipts[") :].rstrip("]")
        try:
            receipt = receipts[int(index_text)]
        except (ValueError, IndexError):
            return None
        record_type = receipt.get("type")
        if (
            isinstance(record_type, str)
            and record_type in records.REQUIRED_FIELDS
            and parts[2] in records.REQUIRED_FIELDS[record_type]
        ):
            return parts[2]
    return None


def _check_anchors(
    result: VerifyResult,
    bundle: dict,
    receipts: list,
    require_anchor: bool,
    digest_cache: dict[int, str | None] | None = None,
) -> None:
    anchors = bundle.get("anchors")
    if not anchors:
        if require_anchor:
            result.provisional_reasons.append("anchor_missing")
        return
    if not isinstance(anchors, list):
        return
    by_id = {}
    for r in receipts:
        rid = r.get("receipt_id")
        if isinstance(rid, str):
            by_id[rid] = r
    kinds = []
    for anchor in anchors:
        if not isinstance(anchor, dict):
            continue
        target_key = anchor.get("target")
        target = by_id.get(target_key) if isinstance(target_key, str) else None
        digest = (
            (digest_cache[id(target)] if digest_cache is not None and id(target) in digest_cache else _try_digest(target))
            if target is not None
            else None
        )
        if target is None or digest is None or anchor.get("hash") != digest:
            _fatal(result, "anchor_invalid", f"anchor invalid for {anchor.get('target')}")
            continue
        meta = anchor.get("anchor")
        if meta is not None:
            if not isinstance(meta, dict) or meta.get("type") not in ANCHOR_TYPES:
                _fatal(
                    result,
                    "anchor_invalid",
                    f"unknown anchor type: {meta.get('type') if isinstance(meta, dict) else meta!r}",
                )
                continue
            kinds.append(meta.get("type"))
    if anchors:
        result.summary["anchors"] = kinds or ["hash-only"]


def _check_chain_head(
    result: VerifyResult,
    bundle: dict,
    receipts: list,
    require_anchor: bool,
    digest_cache: dict[int, str | None] | None = None,
) -> None:
    """Optional bundle-level commitment to the final receipt.

    Absence is not an error: the bundle simply makes no truncation
    commitment. When present, the head must match the final receipt (seq,
    receipt_id, and the canonical digest). An optional ``anchored`` entry
    reuses the anchor type vocabulary; an unanchored head is unsigned
    metadata — it discloses intent, and only an anchor (or a transparency
    registration) turns it into evidence.
    """
    head = bundle.get("chain_head")
    if head is None or not isinstance(head, dict):
        return  # absence is fine; a wrong shape was recorded as malformed
    last = receipts[-1] if receipts else None
    if not isinstance(last, dict):
        return  # empty/ill-formed chains already carry their own error
    digest = digest_cache[id(last)] if digest_cache is not None and id(last) in digest_cache else _try_digest(last)
    if digest is None:
        return  # not canonically encodable; already recorded
    if (
        head.get("seq") != last.get("seq")
        or head.get("receipt_id") != last.get("receipt_id")
        or head.get("digest") != digest
    ):
        _fatal(result, "head_mismatch", "chain_head does not match the final receipt")
        return
    anchored = head.get("anchored")
    if anchored is None:
        if require_anchor:
            result.provisional_reasons.append("head_anchor_missing")
        return
    if (
        not isinstance(anchored, dict)
        or anchored.get("type") not in ANCHOR_TYPES
        or not isinstance(anchored.get("proof_ref"), str)
        or not anchored.get("proof_ref")
    ):
        _fatal(result, "head_anchor_invalid", "chain_head anchored entry is invalid")
        return
    result.summary["chain_head"] = {"seq": last.get("seq"), "anchored": anchored.get("type")}


def _collect_backed_refs(
    bundle: dict,
    receipts: list,
    digest_cache: dict[int, str | None],
    sig_verified: dict[int, bool],
) -> tuple[set[str], set[str]]:
    """Return (sig_verified_digests, anchored_hashes_with_metadata) structurally."""
    sig_refs: set[str] = set()
    anchor_refs: set[str] = set()
    by_id: dict[str, dict] = {}
    for r in receipts:
        if not isinstance(r, dict):
            continue
        rid = r.get("receipt_id")
        if isinstance(rid, str):
            by_id[rid] = r
        digest = digest_cache.get(id(r))
        if digest is not None and sig_verified.get(id(r)):
            sig_refs.add(digest)
    anchors = bundle.get("anchors")
    if isinstance(anchors, list):
        for anchor in anchors:
            if not isinstance(anchor, dict):
                continue
            target_key = anchor.get("target")
            target = by_id.get(target_key) if isinstance(target_key, str) else None
            if target is None:
                continue
            digest = digest_cache.get(id(target))
            meta = anchor.get("anchor")
            if (
                digest is not None
                and anchor.get("hash") == digest
                and isinstance(meta, dict)
                and len(meta) > 0
                and meta.get("type") in ANCHOR_TYPES
            ):
                anchor_refs.add(anchor["hash"])
    return sig_refs, anchor_refs


def _is_backed_ref(
    proof_ref: str | None,
    self_digest: str | None,
    sig_refs: set[str],
    anchor_refs: set[str],
) -> bool:
    if not isinstance(proof_ref, str) or not proof_ref:
        return False
    if proof_ref in anchor_refs:
        return True
    if self_digest is not None and proof_ref == self_digest:
        return False
    return proof_ref in sig_refs


def _check_negative_scope(
    result: VerifyResult,
    receipts: list,
    digest_cache: dict[int, str | None],
    sig_refs: set[str],
    anchor_refs: set[str],
) -> None:
    """0.6/0.7 negative_scope: typed unchecked items, contradiction refusal, and non-self-backed proof_ref."""
    all_unchecked_items: set[str] = set()
    for receipt in receipts:
        if receipt.get("spec") not in _OBS_SPECS:
            continue
        body = receipt.get("body")
        if not isinstance(body, dict):
            continue
        neg = body.get("negative_scope")
        if neg is None:
            continue
        rid = receipt.get("receipt_id")
        if not isinstance(neg, dict):
            _fatal(result, "malformed", "negative_scope must be an object", rid)
            continue
        unchecked = neg.get("unchecked")
        if unchecked is not None:
            if not isinstance(unchecked, list):
                _fatal(result, "malformed", "negative_scope.unchecked must be a list", rid)
            else:
                for entry in unchecked:
                    if not isinstance(entry, dict):
                        _fatal(result, "malformed", "negative_scope.unchecked entry must be an object", rid)
                        continue
                    item = entry.get("item")
                    if not isinstance(item, str) or not item:
                        _fatal(result, "malformed", "negative_scope.unchecked item must be nonempty text", rid)
                        continue
                    status = entry.get("status")
                    if status in ("verified", "proof_attached", "confirmed"):
                        _fatal(
                            result,
                            "claim_contradiction",
                            f"unchecked item {item!r} cannot have status {status!r}",
                            rid,
                        )
                        continue
                    if status not in ("unchecked", "unobservable", "disclosed_erased"):
                        _fatal(
                            result,
                            "malformed",
                            f"negative_scope.unchecked status is invalid for {item!r}",
                            rid,
                        )
                        continue
                    reason = entry.get("reason")
                    if reason is not None and not isinstance(reason, str):
                        _fatal(
                            result,
                            "malformed",
                            f"negative_scope.unchecked reason must be a string for {item!r}",
                            rid,
                        )
                        continue
                    all_unchecked_items.add(item)

    for receipt in receipts:
        if receipt.get("spec") not in _OBS_SPECS:
            continue
        body = receipt.get("body")
        if not isinstance(body, dict):
            continue
        neg = body.get("negative_scope")
        if not isinstance(neg, dict):
            continue
        rid = receipt.get("receipt_id")
        claims = neg.get("claims")
        if claims is None:
            continue
        if not isinstance(claims, list):
            _fatal(result, "malformed", "negative_scope.claims must be a list", rid)
            continue
        for entry in claims:
            if not isinstance(entry, dict):
                _fatal(result, "malformed", "negative_scope.claims entry must be an object", rid)
                continue
            item = entry.get("item")
            if not isinstance(item, str) or not item:
                _fatal(result, "malformed", "negative_scope.claims item must be nonempty text", rid)
                continue
            status = entry.get("status")
            if status not in ("verified", "unverified"):
                _fatal(
                    result,
                    "malformed",
                    f"negative_scope.claims status is invalid for {item!r}",
                    rid,
                )
                continue
            proof_ref = entry.get("proof_ref")
            if proof_ref is not None and not isinstance(proof_ref, str):
                _fatal(
                    result,
                    "malformed",
                    f"negative_scope.claims proof_ref must be a string for {item!r}",
                    rid,
                )
                continue
            if status == "verified":
                if item in all_unchecked_items:
                    _fatal(
                        result,
                        "claim_contradiction",
                        f"claim {item!r} marked verified contradicts negative_scope.unchecked",
                        rid,
                    )
                elif not _is_backed_ref(proof_ref, digest_cache.get(id(receipt)), sig_refs, anchor_refs):
                    _fatal(
                        result,
                        "unbacked_verification_claim",
                        f"verified claim {item!r} lacks a resolving proof_ref",
                        rid,
                    )

    if all_unchecked_items:
        result.summary["unobservable_claims"] = sorted(all_unchecked_items)


def _check_cross_layer_anchors(
    result: VerifyResult,
    bundle: dict,
    receipts: list,
    require_anchor: bool,
    digest_cache: dict[int, str | None],
    sig_refs: set[str],
    anchor_refs: set[str],
) -> None:
    """0.6/0.7 cross_layer_anchors: typed cross-layer anchor disclosures and non-self-backed proof_ref resolution."""
    unobservable_anchors: list[str] = []

    def check_entries(entries, rid, self_digest: str | None) -> None:
        if not isinstance(entries, list):
            _fatal(result, "anchor_invalid", "cross_layer_anchors must be a list", rid)
            return
        for entry in entries:
            if not isinstance(entry, dict):
                _fatal(result, "anchor_invalid", "cross_layer_anchors entry must be an object", rid)
                continue
            layer = entry.get("layer")
            if not isinstance(layer, str) or not layer:
                _fatal(result, "anchor_invalid", "cross_layer_anchors layer must be nonempty text", rid)
                continue
            anchor_type = entry.get("anchor_type")
            if not isinstance(anchor_type, str) or not anchor_type:
                _fatal(result, "anchor_invalid", "cross_layer_anchors anchor_type must be nonempty text", rid)
                continue
            reference = entry.get("reference")
            if not isinstance(reference, str) or not _SHA256_RE.fullmatch(reference):
                _fatal(result, "anchor_invalid", "cross_layer_anchors reference must be a sha256 digest", rid)
                continue
            binding_mode = entry.get("binding_mode")
            if binding_mode not in ("declared_only", "proof_attached", "verifier_receipt_bound"):
                _fatal(result, "anchor_invalid", "cross_layer_anchors binding_mode is invalid", rid)
                continue
            proof_ref = entry.get("proof_ref")
            if proof_ref is not None and not isinstance(proof_ref, str):
                _fatal(result, "anchor_invalid", "cross_layer_anchors proof_ref must be a string", rid)
                continue
            if binding_mode == "declared_only":
                tag = f"{layer}:{reference}"
                if tag not in unobservable_anchors:
                    unobservable_anchors.append(tag)
                if require_anchor:
                    result.provisional_reasons.append(f"cross_layer_anchor_unverified:{layer}:{reference}")
            else:
                if not _is_backed_ref(proof_ref, self_digest, sig_refs, anchor_refs):
                    _fatal(
                        result,
                        "unbacked_verification_claim",
                        f"cross_layer_anchors {layer}:{reference} with {binding_mode} lacks a resolving proof_ref",
                        rid,
                    )

    if bundle.get("spec") in _OBS_SPECS and bundle.get("cross_layer_anchors") is not None:
        check_entries(bundle.get("cross_layer_anchors"), None, None)

    for receipt in receipts:
        if receipt.get("spec") not in _OBS_SPECS:
            continue
        body = receipt.get("body")
        if not isinstance(body, dict):
            continue
        if body.get("cross_layer_anchors") is not None:
            check_entries(body.get("cross_layer_anchors"), receipt.get("receipt_id"), digest_cache.get(id(receipt)))

    if unobservable_anchors:
        result.summary["unobservable_anchors"] = unobservable_anchors


def _check_causal_relations(
    result: VerifyResult,
    receipts: list,
    digest_cache: dict[int, str | None],
) -> None:
    """0.6/0.7 causal_relations: validate shape and flag unknown/unresolved relations as INSUFFICIENT_EVIDENCE."""
    prior_digests: set[str] = set()
    for receipt in receipts:
        if not isinstance(receipt, dict):
            continue
        rid = receipt.get("receipt_id")
        body = receipt.get("body")
        if receipt.get("spec") in _OBS_SPECS and isinstance(body, dict):
            relations = body.get("causal_relations")
            if relations is not None:
                if not isinstance(relations, list):
                    _fatal(result, "malformed", "causal_relations must be a list", rid)
                else:
                    for entry in relations:
                        if not isinstance(entry, dict):
                            _fatal(result, "malformed", "causal_relations entry must be an object", rid)
                            continue
                        ref = entry.get("ref")
                        if not isinstance(ref, str) or not _SHA256_RE.fullmatch(ref):
                            _fatal(result, "malformed", "causal_relations ref must be a sha256 digest", rid)
                            continue
                        relation = entry.get("relation")
                        if relation not in ("parent", "supersedes", "unknown"):
                            _fatal(result, "malformed", "causal_relations relation is invalid", rid)
                            continue
                        if relation == "unknown" or ref not in prior_digests:
                            result.insufficient_reasons.append(f"relation_unknown:{ref}")
        digest = digest_cache.get(id(receipt)) if digest_cache is not None else _try_digest(receipt)
        if digest is not None:
            prior_digests.add(digest)


def _finish(result: VerifyResult) -> VerifyResult:
    if result.errors:
        result.verdict = "UNTRUSTED"
    elif result.insufficient_reasons:
        result.verdict = "INSUFFICIENT_EVIDENCE"
    elif result.provisional_reasons:
        result.verdict = "PROVISIONAL"
    else:
        result.verdict = "TRUSTED"
    return result


def _compute_bundle_head_digest(bundle) -> str | None:
    if not isinstance(bundle, dict):
        return None
    chain_head = bundle.get("chain_head")
    if isinstance(chain_head, dict):
        digest = chain_head.get("digest")
        if isinstance(digest, str):
            return digest
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list) or not receipts:
        return None
    last = receipts[-1]
    if not isinstance(last, dict):
        return None
    unsigned = {key: value for key, value in last.items() if key != "sig"}
    try:
        return sha256_prefixed(canonical_bytes(unsigned))
    except (TypeError, ValueError):
        return None


def main(argv=None) -> int:
    import argparse

    from . import revocations

    parser = argparse.ArgumentParser(prog="continuity-receipt-verify")
    parser.add_argument("bundle", help="path to a bundle JSON file")
    parser.add_argument("--require-anchor", action="store_true")
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="stop on the first fatal verification error",
    )
    parser.add_argument(
        "--eval-time",
        default=None,
        metavar="RFC3339-UTC",
        help="evaluate bundle and revocation snapshot at this RFC 3339 UTC timestamp",
    )
    parser.add_argument(
        "--revocations",
        action="append",
        default=None,
        metavar="PATH|URL",
        help="external revocation list (repeatable; REVOCATION_DISTRIBUTION.md)",
    )
    parser.add_argument(
        "--expected-head",
        default=None,
        metavar="DIGEST",
        help="fail closed unless the bundle head matches this sha256 digest (bare hex or sha256:...)",
    )
    parser.add_argument(
        "--require-freshness",
        action="store_true",
        help="SCITT-02 freshness mode: return PROVISIONAL (exit 1) unless --expected-head matches",
    )
    args = parser.parse_args(argv)

    external = None
    if args.revocations:
        try:
            external = revocations.merge_statements(
                *[revocations.load_statements(source) for source in args.revocations]
            )
        except revocations.RevocationError as exc:
            print(
                json.dumps(
                    {
                        "verdict": "INSUFFICIENT_EVIDENCE",
                        "errors": [{"code": exc.code, "detail": exc.detail}],
                    },
                    indent=2,
                )
            )
            return 1

    try:
        size = os.path.getsize(args.bundle)
    except OSError as exc:
        print(f"error: cannot read bundle: {exc}", file=sys.stderr)
        return 2
    if size > MAX_BUNDLE_BYTES:
        print(
            json.dumps(
                {
                    "verdict": "UNTRUSTED",
                    "errors": [
                        {
                            "code": "bundle_too_large",
                            "detail": f"{size} bytes exceeds limit {MAX_BUNDLE_BYTES}",
                        }
                    ],
                },
                indent=2,
            )
        )
        return 1
    try:
        with open(args.bundle, "r", encoding="utf-8") as handle:
            bundle = strict_json.load(handle)
    except RecursionError:
        print(
            json.dumps(
                {
                    "verdict": "UNTRUSTED",
                    "errors": [
                        {
                            "code": "nesting_too_deep",
                            "detail": "JSON nesting exceeds the parser limit",
                        }
                    ],
                },
                indent=2,
            )
        )
        return 1
    except ValueError as exc:
        print(
            json.dumps(
                {
                    "verdict": "UNTRUSTED",
                    "errors": [
                        {"code": "malformed", "detail": f"bundle is not valid JSON: {exc}"}
                    ],
                },
                indent=2,
            )
        )
        return 1
    result = verify_bundle(
        bundle,
        require_anchor=args.require_anchor,
        external_revocations=external,
        fail_fast=args.fail_fast,
        eval_time=args.eval_time,
    )
    output = result.as_dict()
    head_ok = True
    freshness = "unpinned"
    if args.expected_head is not None:
        expected_raw = args.expected_head
        norm_expected = (
            expected_raw if expected_raw.startswith("sha256:") else f"sha256:{expected_raw}"
        )
        is_valid_hex = len(norm_expected) == 71 and all(
            ch in "0123456789abcdefABCDEF" for ch in norm_expected[7:]
        )
        actual = _compute_bundle_head_digest(bundle)
        if not is_valid_hex or actual != norm_expected.lower():
            head_ok = False
            freshness = "head_mismatch"
            output["verdict"] = "UNTRUSTED_HEAD_MISMATCH"
            output["closed_verdict"] = "UNTRUSTED"
            output["reason_code"] = "UNTRUSTED_HEAD_MISMATCH"
            output.setdefault("errors", []).append(
                {
                    "code": "expected_head_mismatch",
                    "detail": (
                        f"expected head {norm_expected}, got "
                        f"{actual if actual is not None else '<none>'}"
                    ),
                }
            )
        else:
            freshness = "pinned"
        summary = output.get("summary")
        if isinstance(summary, dict):
            summary["expected_head_match"] = head_ok
            if actual is not None:
                summary["actual_head_digest"] = actual
    else:
        summary = output.get("summary")
        if (
            isinstance(summary, dict)
            and isinstance(summary.get("chain_head"), dict)
            and summary["chain_head"].get("anchored")
        ):
            freshness = "declared_anchor_unverified"
    output["freshness"] = freshness
    if (
        args.require_freshness
        and head_ok
        and output.get("verdict") == "TRUSTED"
        and freshness != "pinned"
    ):
        reason = (
            "head_anchor_unverified"
            if freshness == "declared_anchor_unverified"
            else "unpinned_rollback"
        )
        output["verdict"] = "PROVISIONAL"
        output.setdefault("provisional_reasons", []).append(reason)
    print(json.dumps(output, indent=2))
    return 0 if (head_ok and output.get("verdict") == "TRUSTED") else 1


if __name__ == "__main__":
    sys.exit(main())
