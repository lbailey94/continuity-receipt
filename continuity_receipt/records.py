"""Receipt envelopes and body validation (0.1 + 0.2 + 0.3 + 0.4)."""
import os
import re
import time
import uuid
from datetime import datetime, timezone

from . import keys

SPEC_ID = "continuity-receipt/0.5"
SUPPORTED_SPECS = (
    "continuity-receipt/0.1",
    "continuity-receipt/0.2",
    "continuity-receipt/0.3",
    "continuity-receipt/0.4",
    "continuity-receipt/0.5",
    "continuity-receipt/0.6",
)

ASSURANCE_PROFILE_1_0 = "CPR-Assurance/1.0"
SIGNATURE_MEANINGS = ("authored", "reviewed", "approved", "amended", "redacted")
_BINARY_DIGEST_RE = re.compile(
    r"^(sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$"
)


def validate_signature_meaning(value) -> bool:
    return isinstance(value, str) and value in SIGNATURE_MEANINGS


def validate_binary_digest(value) -> bool:
    return isinstance(value, str) and bool(_BINARY_DIGEST_RE.fullmatch(value))

RECORD_TYPES = (
    "session.pass.created",
    "task.decision",
    "task.execution",
    "delivery.attestation",
    "task.termination",
    "settlement",
    "authority.succession",
    "agreement.offer",
    "agreement.accept",
    "state.commitment",
    "authority.grant",
)

REQUIRED_FIELDS = {
    "session.pass.created": (
        "gate_id",
        "mandala_class",
        "quotas",
        "expires_at",
        "policy_version",
        "mandate_ref",
        "agent_id",
    ),
    "task.decision": (
        "action",
        "action_args_hash",
        "model",
        "input_provenance",
        "decision",
        "policy_version",
    ),
    "task.execution": ("tool_calls", "egress", "resources", "sandbox_class"),
    "delivery.attestation": ("request_hash", "response_hash", "counterparty"),
    "task.termination": ("reason", "limits_at_stop", "remaining"),
    "settlement": ("rail", "rail_ref", "amount", "gated_on_delivery", "settled_at"),
    "authority.succession": ("from_authority", "to_authority", "effective_at", "reason"),
    "agreement.offer": ("offer_id", "offeree", "terms_hash", "valid_until", "nonce"),
    "agreement.accept": ("offer_ref", "offer_id", "terms_hash"),
    "state.commitment": ("state_kind", "scope", "count", "head_digest"),
    "authority.grant": ("grant_id", "principal", "agent", "scope", "granted_at"),
}

# 0.4: the accept must name (and be signed by) the offeree — the binding is
# carried by the accept record itself.
REQUIRED_FIELDS_04 = {
    "agreement.accept": ("offer_ref", "offer_id", "terms_hash", "offeree"),
}


def required_fields(record_type: str, spec: str | None = None) -> tuple:
    """Required body fields for a record type under a given envelope spec."""
    if spec in ("continuity-receipt/0.4", "continuity-receipt/0.5", "continuity-receipt/0.6") and record_type in REQUIRED_FIELDS_04:
        return REQUIRED_FIELDS_04[record_type]
    if record_type == "state.commitment" and spec not in ("continuity-receipt/0.5", "continuity-receipt/0.6"):
        return ()
    if record_type == "authority.grant" and spec != "continuity-receipt/0.6":
        return ()
    return REQUIRED_FIELDS.get(record_type, ())

# RFC 3339 UTC; fractional seconds optional (0.2 allows millisecond precision).
_TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z")


def uuid7() -> uuid.UUID:
    """Time-ordered UUIDv7 (48-bit ms + random), stdlib-only."""
    ms = int(time.time() * 1000)
    rand = os.urandom(10)
    raw = bytearray(16)
    raw[0:6] = ms.to_bytes(6, "big")
    raw[6] = 0x70 | (rand[0] & 0x0F)
    raw[7] = rand[1]
    raw[8] = 0x80 | (rand[2] & 0x3F)
    raw[9:16] = rand[3:10]
    return uuid.UUID(bytes=bytes(raw))


def utc_now_rfc3339(ms: bool = False) -> str:
    now = datetime.now(timezone.utc)
    if ms:
        return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


import functools
from datetime import datetime, timezone

@functools.lru_cache(maxsize=2048)
def _parse_timestamp_cached(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@functools.lru_cache(maxsize=2048)
def _validate_timestamp_str(value: str) -> bool:
    if not _TIMESTAMP_RE.fullmatch(value):
        return False
    try:
        _parse_timestamp_cached(value)
    except ValueError:
        return False
    return True


def validate_timestamp(value) -> bool:
    """Check both the complete wire spelling and the calendar/time ranges.

    The reference profile uses years 0001–9999 and seconds 00–59. Leap-second
    notation is unsupported; it must fail validation before date arithmetic.
    """
    if not isinstance(value, str):
        return False
    return _validate_timestamp_str(value)


def parse_timestamp(value: str) -> datetime:
    """Parse a validated timestamp; second and millisecond precision compare correctly."""
    if not isinstance(value, str):
        raise TypeError("timestamp must be str")
    return _parse_timestamp_cached(value)


def validate_body(record_type: str, body: dict, spec: str | None = None) -> None:
    if record_type not in REQUIRED_FIELDS:
        raise ValueError(f"unknown_type: {record_type}")
    if record_type == "state.commitment" and spec not in ("continuity-receipt/0.5", "continuity-receipt/0.6"):
        raise ValueError(f"unknown_type: {record_type} in {spec}")
    if record_type == "authority.grant" and spec != "continuity-receipt/0.6":
        raise ValueError(f"unknown_type: {record_type} in {spec}")
    if not isinstance(body, dict):
        raise ValueError(f"malformed body for {record_type}: not an object")
    missing = [name for name in required_fields(record_type, spec) if name not in body]
    if missing:
        raise ValueError(f"malformed body for {record_type}: missing {missing}")


def new_envelope(
    task_id: str,
    issuer_kind: str,
    issuer_did: str,
    record_type: str,
    seq: int,
    prev: str | None,
    body: dict,
    spec: str | None = None,
    issued_at: str | None = None,
) -> dict:
    validate_body(record_type, body, spec or SPEC_ID)
    return {
        "spec": spec or SPEC_ID,
        "receipt_id": "urn:uuid:" + str(uuid7()),
        "task_id": task_id,
        "issued_at": issued_at or utc_now_rfc3339(),
        "issuer": {"kind": issuer_kind, "id": issuer_did},
        "type": record_type,
        "seq": seq,
        "prev": prev,
        "body": body,
    }


def unsigned_view(receipt: dict) -> dict:
    if "sig" not in receipt:
        return dict(receipt)
    view = dict(receipt)
    del view["sig"]
    return view


def attestation_view(body: dict) -> dict:
    """The view a counterparty attestation signs: body without counterparty.attestation."""
    view = {key: value for key, value in body.items()}
    counterparty = view.get("counterparty")
    if isinstance(counterparty, dict):
        view["counterparty"] = {
            key: value for key, value in counterparty.items() if key != "attestation"
        }
    return view


def sign_receipt(receipt: dict, private_key, key_did: str) -> dict:
    from .canon import canonical_bytes

    signed = dict(receipt)
    signed["sig"] = {
        "alg": "ed25519",
        "key": key_did,
        "value": keys.sign(private_key, canonical_bytes(unsigned_view(receipt))),
    }
    return signed


def sign_body_attestation(body: dict, private_key, key_did: str) -> dict:
    """Counterparty attestation over the body minus the attestation member itself."""
    from .canon import canonical_bytes

    return {
        "alg": "ed25519",
        "key": key_did,
        "value": keys.sign(private_key, canonical_bytes(attestation_view(body))),
    }
