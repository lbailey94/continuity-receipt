"""IETF 127 SCITT Cryptographic Supersession (supersedes / revokes / amends).

Extends ``continuity_receipt``'s RFC 9943 / RFC 9964 (``ML-DSA-87`` ``alg=-50``,
``kty=AKP``) ``COSE_Sign1`` statements and offline verifier with typed bitemporal
supersession and revocation chain verification.

Fail-closed invariants enforced by :func:`verify_supersession_chain` and
:func:`verify_active_claim`:
1. Every statement envelope must pass ``COSE_Sign1`` signature & ``AKP`` ``kid``
   binding verification (no unauthenticated or malformed statements).
2. Typed relation must be one of ``{"supersedes", "revokes", "amends"}``.
3. Self-supersession and circular links (cycles of any length) are rejected.
4. Cross-domain supersessions are rejected unless explicitly authorized.
5. Untrusted issuers or cross-authority supersessions (without explicit
   delegation) are rejected.
6. Bitemporal monotonicity: a superseding/amending/revoking statement cannot
   regress in ``tx_time`` or ``valid_from`` relative to its target.
7. Revocation finality: once a target or chain is revoked, any subsequent
   ``supersedes``/``amends`` on it is rejected, and querying it as active fails
   closed.
8. Stale claim rejection: querying a superseded statement as active fails closed
   with ``stale_claim_superseded``.
9. Fork detection: two distinct statements both claiming ``supersedes`` on the
   same target statement are rejected with ``conflicting_supersession_fork``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import Any, Collection, Mapping, Sequence

from . import canon, keys, mldsa87, scitt_cose, strict_json

SUPERSESSION_PROFILE = "scitt.supersession.v1"
SUPERSESSION_RELATIONS: frozenset[str] = frozenset({"supersedes", "revokes", "amends"})

# CBOR / JSON payload keys for typed bitemporal supersession statements
CLAIM_PROFILE = "profile"
CLAIM_STATEMENT_ID = "statement_id"
CLAIM_DOMAIN = "domain"
CLAIM_CLAIM_BODY = "claim"
CLAIM_VALID_FROM = "valid_from"
CLAIM_VALID_UNTIL = "valid_until"
CLAIM_TX_TIME = "tx_time"
CLAIM_RELATION = "relation"
CLAIM_TARGET_ID = "target_id"
CLAIM_TARGET_DIGEST = "target_digest"
CLAIM_REASON = "reason"


def _sha384_prefixed(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def parse_bitemporal_ts(value: Any) -> int:
    """Parse an integer Unix timestamp or ISO-8601/RFC-3339 UTC string to epoch seconds."""
    if isinstance(value, bool):
        raise ValueError("timestamp cannot be boolean")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("timestamp cannot be negative")
        return value
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            raise ValueError("ISO-8601 timestamp must include timezone")
        return int(dt.astimezone(timezone.utc).timestamp())
    raise ValueError(f"invalid bitemporal timestamp: {value!r}")


@dataclass(frozen=True)
class SupersessionStatement:
    """Decoded & cryptographically verified SCITT supersession statement."""

    statement_id: str
    domain: str
    issuer_kid: str
    cose_alg: int
    valid_from: int
    valid_until: int | None
    tx_time: int
    statement_digest: str
    claim: dict[str, Any]
    relation: str | None = None
    target_id: str | None = None
    target_digest: str | None = None
    reason: str | None = None


@dataclass
class SupersessionVerifyResult:
    """Structured result from offline bitemporal supersession chain verification."""

    valid: bool
    status: str  # ACTIVE | SUPERSEDED | REVOKED | INVALID
    head_statement_id: str | None = None
    active_statement_id: str | None = None
    chain_order: list[str] = field(default_factory=list)
    revoked_ids: list[str] = field(default_factory=list)
    superseded_ids: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "head_statement_id": self.head_statement_id,
            "active_statement_id": self.active_statement_id,
            "chain_order": list(self.chain_order),
            "revoked_ids": list(self.revoked_ids),
            "superseded_ids": list(self.superseded_ids),
            "errors": list(self.errors),
        }


def build_supersession_payload(
    *,
    statement_id: str,
    domain: str,
    claim: Mapping[str, Any],
    valid_from: int | str,
    tx_time: int | str,
    valid_until: int | str | None = None,
    relation: str | None = None,
    target_id: str | None = None,
    target_digest: str | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """Construct a deterministic bitemporal SCITT supersession payload."""
    if not isinstance(statement_id, str) or not statement_id.strip():
        raise ValueError("statement_id must be a non-empty string")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain must be a non-empty string")
    if not isinstance(claim, Mapping):
        raise ValueError("claim must be a mapping")

    vf = parse_bitemporal_ts(valid_from)
    tt = parse_bitemporal_ts(tx_time)
    vu = parse_bitemporal_ts(valid_until) if valid_until is not None else None
    if vu is not None and vu < vf:
        raise ValueError("valid_until cannot precede valid_from")

    if relation is not None:
        if relation not in SUPERSESSION_RELATIONS:
            raise ValueError(f"unsupported supersession relation: {relation!r}")
        if not isinstance(target_id, str) or not target_id.strip():
            raise ValueError("target_id is required when relation is set")
        if target_id == statement_id:
            raise ValueError("self_supersession is forbidden")

    payload: dict[str, Any] = {
        CLAIM_PROFILE: SUPERSESSION_PROFILE,
        CLAIM_STATEMENT_ID: statement_id,
        CLAIM_DOMAIN: domain,
        CLAIM_CLAIM_BODY: dict(claim),
        CLAIM_VALID_FROM: vf,
        CLAIM_TX_TIME: tt,
    }
    if vu is not None:
        payload[CLAIM_VALID_UNTIL] = vu
    if relation is not None:
        payload[CLAIM_RELATION] = relation
        payload[CLAIM_TARGET_ID] = target_id
        if target_digest is not None:
            payload[CLAIM_TARGET_DIGEST] = target_digest
        if reason is not None:
            payload[CLAIM_REASON] = reason
    return payload


def emit_supersession_statement(
    payload: Mapping[str, Any],
    signer: Any,
    *,
    alg: int = mldsa87.ML_DSA_87_COSE_ALG,
    mldsa87_public_key: bytes | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
) -> bytes:
    """Sign a bitemporal supersession payload as a COSE_Sign1 (#6.18) statement."""
    sid = str(payload.get(CLAIM_STATEMENT_ID, ""))
    iat = int(payload.get(CLAIM_TX_TIME, 0))
    if alg == mldsa87.ML_DSA_87_COSE_ALG:
        if mldsa87_public_key is None:
            raise ValueError("mldsa87_public_key is required for ML-DSA-87 (alg=-50)")
        payload_bytes = canon.canonical_bytes(dict(payload))
        return scitt_cose.emit_cose_sign1_statement_mldsa87(
            payload_bytes,
            signer,
            mldsa87_public_key,
            provider=mldsa87_provider,
            sub=sid,
            iat=iat,
        )
    if alg in (-8, -19):
        return scitt_cose.emit_cose_sign1_statement(dict(payload), signer, alg="ed25519")
    raise ValueError(f"unsupported COSE alg for supersession statement: {alg}")


def _decode_and_verify_statement(
    cose_bytes: bytes,
    *,
    public_keys_by_kid: Mapping[str, bytes] | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
) -> tuple[SupersessionStatement | None, str | None]:
    """Verify COSE_Sign1 envelope & decode bitemporal supersession payload."""
    try:
        protected_bstr, _unprotected, payload_bstr, _sig_bytes, protected = (
            scitt_cose._unwrap_cose_sign1(cose_bytes)
        )
    except scitt_cose.CborError as exc:
        return None, f"cbor_decode_error:{exc}"

    cose_alg = protected.get(scitt_cose.HDR_ALG)
    raw_kid = protected.get(scitt_cose.HDR_KID)
    kid: str | None = None
    if isinstance(raw_kid, (bytes, bytearray)):
        try:
            kid = bytes(raw_kid).decode("utf-8")
        except UnicodeDecodeError:
            return None, "invalid_kid_utf8"
    elif isinstance(raw_kid, str):
        kid = raw_kid

    pk_bytes: bytes | None = None
    if cose_alg == mldsa87.ML_DSA_87_COSE_ALG:
        if not kid or not public_keys_by_kid or kid not in public_keys_by_kid:
            return None, f"missing_mldsa87_public_key:{kid}"
        pk_bytes = public_keys_by_kid[kid]

    res = scitt_cose.verify_cose_sign1_statement(
        cose_bytes,
        expected_issuer_did=kid,
        mldsa87_provider=mldsa87_provider,
        mldsa87_public_key=pk_bytes,
    )
    if not res.valid:
        return None, f"cose_verify_failed:{','.join(res.errors)}"

    try:
        payload = strict_json.loads(payload_bstr.decode("utf-8"))
    except Exception as exc:
        return None, f"invalid_json_payload:{exc}"
    if not isinstance(payload, dict):
        return None, "payload_not_object"
    if payload.get(CLAIM_PROFILE) != SUPERSESSION_PROFILE:
        return None, f"unexpected_profile:{payload.get(CLAIM_PROFILE)!r}"

    sid = payload.get(CLAIM_STATEMENT_ID)
    domain = payload.get(CLAIM_DOMAIN)
    claim_body = payload.get(CLAIM_CLAIM_BODY)
    if not isinstance(sid, str) or not sid:
        return None, "missing_statement_id"
    if not isinstance(domain, str) or not domain:
        return None, "missing_domain"
    if not isinstance(claim_body, dict):
        return None, "missing_claim_object"

    try:
        vf = parse_bitemporal_ts(payload.get(CLAIM_VALID_FROM))
        tt = parse_bitemporal_ts(payload.get(CLAIM_TX_TIME))
        vu_raw = payload.get(CLAIM_VALID_UNTIL)
        vu = parse_bitemporal_ts(vu_raw) if vu_raw is not None else None
    except ValueError as exc:
        return None, f"invalid_bitemporal_timestamp:{exc}"

    if vu is not None and vu < vf:
        return None, "invalid_valid_window"

    relation = payload.get(CLAIM_RELATION)
    target_id = payload.get(CLAIM_TARGET_ID)
    target_digest = payload.get(CLAIM_TARGET_DIGEST)
    reason = payload.get(CLAIM_REASON)

    if relation is not None:
        if relation not in SUPERSESSION_RELATIONS:
            return None, f"invalid_relation:{relation!r}"
        if not isinstance(target_id, str) or not target_id:
            return None, "missing_target_id"
        if target_id == sid:
            return None, "self_supersession"
    elif target_id is not None:
        return None, "target_id_without_relation"

    stmt = SupersessionStatement(
        statement_id=sid,
        domain=domain,
        issuer_kid=kid or "",
        cose_alg=int(cose_alg),
        valid_from=vf,
        valid_until=vu,
        tx_time=tt,
        statement_digest=_sha384_prefixed(cose_bytes),
        claim=claim_body,
        relation=relation,
        target_id=target_id,
        target_digest=target_digest,
        reason=reason if isinstance(reason, str) else None,
    )
    return stmt, None


def verify_supersession_chain(
    statements_cose: Sequence[bytes],
    *,
    public_keys_by_kid: Mapping[str, bytes] | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    trusted_issuers: Collection[str] | None = None,
    delegated_authorities: Mapping[str, Collection[str]] | None = None,
    as_of: int | str | None = None,
) -> SupersessionVerifyResult:
    """Verify a set/chain of SCITT COSE_Sign1 statements for bitemporal supersession.

    Fails closed on any signature failure, unknown key, untrusted issuer,
    cross-domain supersession, cycle, fork, bitemporal regression, or
    post-revocation supersession.
    """
    if not statements_cose:
        return SupersessionVerifyResult(
            valid=False, status="INVALID", errors=["empty_statement_chain"]
        )

    decoded: dict[str, SupersessionStatement] = {}
    errors: list[str] = []

    for idx, raw in enumerate(statements_cose):
        stmt, err = _decode_and_verify_statement(
            raw,
            public_keys_by_kid=public_keys_by_kid,
            mldsa87_provider=mldsa87_provider,
        )
        if err is not None or stmt is None:
            errors.append(f"stmt[{idx}]:{err}")
            continue
        if trusted_issuers is not None and stmt.issuer_kid not in trusted_issuers:
            errors.append(f"untrusted_issuer:{stmt.statement_id}:{stmt.issuer_kid}")
            continue
        if stmt.statement_id in decoded:
            errors.append(f"duplicate_statement_id:{stmt.statement_id}")
            continue
        decoded[stmt.statement_id] = stmt

    if errors:
        return SupersessionVerifyResult(valid=False, status="INVALID", errors=errors)

    # Build forward edges: target_id -> list of statements targeting it
    children: dict[str, list[SupersessionStatement]] = {sid: [] for sid in decoded}
    for stmt in decoded.values():
        if stmt.relation is None:
            continue
        assert stmt.target_id is not None
        if stmt.target_id not in decoded:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"missing_target:{stmt.statement_id}->{stmt.target_id}"],
            )
        target = decoded[stmt.target_id]

        # Target digest binding check if provided
        if stmt.target_digest is not None and stmt.target_digest != target.statement_digest:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"target_digest_mismatch:{stmt.statement_id}->{target.statement_id}"],
            )

        # Domain isolation check
        if stmt.domain != target.domain:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[
                    f"cross_domain_supersession:{stmt.statement_id}({stmt.domain})"
                    f"->{target.statement_id}({target.domain})"
                ],
            )

        # Authority check: same issuer or explicit delegation
        if stmt.issuer_kid != target.issuer_kid:
            allowed_delegates = (delegated_authorities or {}).get(target.issuer_kid, ())
            if stmt.issuer_kid not in allowed_delegates:
                return SupersessionVerifyResult(
                    valid=False,
                    status="INVALID",
                    errors=[
                        f"untrusted_supersession_authority:{stmt.statement_id}"
                        f"({stmt.issuer_kid})->{target.statement_id}({target.issuer_kid})"
                    ],
                )

        # Bitemporal monotonicity
        if stmt.tx_time < target.tx_time or stmt.valid_from < target.valid_from:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"bitemporal_regression:{stmt.statement_id}->{target.statement_id}"],
            )

        children[target.statement_id].append(stmt)

    # Detect cycles across the graph (DFS 3-color)
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done

    def _has_cycle(sid: str) -> bool:
        st = state.get(sid, 0)
        if st == 1:
            return True
        if st == 2:
            return False
        state[sid] = 1
        stmt = decoded[sid]
        if stmt.target_id is not None and _has_cycle(stmt.target_id):
            return True
        state[sid] = 2
        return False

    for sid in decoded:
        if _has_cycle(sid):
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"supersession_cycle_detected:{sid}"],
            )

    # Detect forks & post-revocation supersessions
    for target_id, kids in children.items():
        if len(kids) > 1:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[
                    f"conflicting_supersession_fork:{target_id}:"
                    + ",".join(sorted(k.statement_id for k in kids))
                ],
            )

    # Walk from roots in chronological order
    roots = [s for s in decoded.values() if s.relation is None]
    if len(roots) != 1:
        return SupersessionVerifyResult(
            valid=False,
            status="INVALID",
            errors=[f"expected_single_root_found:{len(roots)}"],
        )

    as_of_ts = parse_bitemporal_ts(as_of) if as_of is not None else None

    chain_order: list[str] = []
    revoked_ids: list[str] = []
    superseded_ids: list[str] = []
    curr: SupersessionStatement | None = roots[0]
    seen_walk: set[str] = set()

    while curr is not None:
        if curr.statement_id in seen_walk:
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"supersession_cycle_detected:{curr.statement_id}"],
            )
        seen_walk.add(curr.statement_id)
        if as_of_ts is not None and (curr.valid_from > as_of_ts or curr.tx_time > as_of_ts):
            break
        chain_order.append(curr.statement_id)
        next_list = [
            c
            for c in children[curr.statement_id]
            if as_of_ts is None or (c.valid_from <= as_of_ts and c.tx_time <= as_of_ts)
        ]
        if not next_list:
            break
        nxt = next_list[0]
        if curr.relation == "revokes":
            return SupersessionVerifyResult(
                valid=False,
                status="INVALID",
                errors=[f"revoked_claim_cannot_be_superseded:{curr.statement_id}->{nxt.statement_id}"],
            )
        if nxt.relation == "revokes":
            revoked_ids.append(curr.statement_id)
        else:
            superseded_ids.append(curr.statement_id)
        curr = nxt

    if not chain_order:
        return SupersessionVerifyResult(
            valid=False,
            status="INVALID",
            errors=["no_effective_statement_at_as_of"],
        )

    head_id = chain_order[-1]
    head_stmt = decoded[head_id]
    if head_stmt.relation == "revokes":
        return SupersessionVerifyResult(
            valid=True,
            status="REVOKED",
            head_statement_id=head_id,
            active_statement_id=None,
            chain_order=chain_order,
            revoked_ids=revoked_ids,
            superseded_ids=superseded_ids,
        )

    if as_of_ts is not None and head_stmt.valid_until is not None and as_of_ts > head_stmt.valid_until:
        return SupersessionVerifyResult(
            valid=False,
            status="INVALID",
            head_statement_id=head_id,
            chain_order=chain_order,
            revoked_ids=revoked_ids,
            superseded_ids=superseded_ids,
            errors=[f"claim_expired:{head_id}"],
        )

    return SupersessionVerifyResult(
        valid=True,
        status="ACTIVE",
        head_statement_id=head_id,
        active_statement_id=head_id,
        chain_order=chain_order,
        revoked_ids=revoked_ids,
        superseded_ids=superseded_ids,
    )


def verify_active_claim(
    statements_cose: Sequence[bytes],
    claim_statement_id: str,
    *,
    public_keys_by_kid: Mapping[str, bytes] | None = None,
    mldsa87_provider: mldsa87.MlDsa87Provider | None = None,
    trusted_issuers: Collection[str] | None = None,
    delegated_authorities: Mapping[str, Collection[str]] | None = None,
    as_of: int | str | None = None,
) -> SupersessionVerifyResult:
    """Verify that ``claim_statement_id`` is currently ACTIVE (not stale, not revoked)."""
    res = verify_supersession_chain(
        statements_cose,
        public_keys_by_kid=public_keys_by_kid,
        mldsa87_provider=mldsa87_provider,
        trusted_issuers=trusted_issuers,
        delegated_authorities=delegated_authorities,
        as_of=as_of,
    )
    if not res.valid:
        return res
    if res.status == "REVOKED":
        return SupersessionVerifyResult(
            valid=False,
            status="REVOKED",
            head_statement_id=res.head_statement_id,
            active_statement_id=None,
            chain_order=res.chain_order,
            revoked_ids=res.revoked_ids,
            superseded_ids=res.superseded_ids,
            errors=[f"revoked_claim_rejected:{claim_statement_id}"],
        )
    if res.active_statement_id != claim_statement_id:
        return SupersessionVerifyResult(
            valid=False,
            status="SUPERSEDED",
            head_statement_id=res.head_statement_id,
            active_statement_id=res.active_statement_id,
            chain_order=res.chain_order,
            revoked_ids=res.revoked_ids,
            superseded_ids=res.superseded_ids,
            errors=[f"stale_claim_superseded:{claim_statement_id}->{res.active_statement_id}"],
        )
    return res
