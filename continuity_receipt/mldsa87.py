"""Pluggable ML-DSA-87 (COSE alg -50 / FIPS 204 / RFC 9964) signer/verifier adapter.

Zero new mandatory runtime dependencies. By default no ML-DSA-87 backend is
registered, so offline zero-dep installs remain minimal and report
``AlgorithmNotEnabledError`` until a caller supplies or registers an explicit
``MlDsa87Provider`` (for example, wrapping liboqs, pqcrypto, or a FIPS 204 engine).

Also provides strict FIPS 204 byte-length validation, RFC 9964 Algorithm Key
Pair (AKP) key-binding maps & SHA-384 ``kid`` thumbprints, and hybrid/co-sign
metadata validation matching ``schema/continuity-receipt-0.7.schema.json``.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from . import keys

ML_DSA_87_ALG_NAME = "ml-dsa-87"
ML_DSA_87_COSE_ALG = -50
ML_DSA_87_PUBLIC_KEY_LEN = 2592
ML_DSA_87_SIGNATURE_LEN = 4627
ML_DSA_87_SEED_LEN = 32

# RFC 9964 COSE Algorithm Key Pair (AKP) labels
COSE_KTY_AKP = 7
COSE_KEY_KTY = 1
COSE_KEY_KID = 2
COSE_KEY_ALG = 3
COSE_AKP_PUB = -1
COSE_AKP_PRIV = -2

ML_DSA_87_KID_PREFIX = "urn:cpr:akp:ml-dsa-87:sha384:"
CLASSICAL_SIG_ALGS: frozenset[str] = frozenset({"ed25519"})
PQ_SIG_ALGS: frozenset[str] = frozenset({"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"})


class MlDsa87ValidationError(ValueError):
    """Raised when an ML-DSA-87 key, seed, signature, or co-sign entry is malformed."""


@runtime_checkable
class MlDsa87Provider(Protocol):
    """Pluggable signer/verifier contract for ML-DSA-87 (FIPS 204)."""

    name: str

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify an ML-DSA-87 signature (pk=2592B, sig=4627B) over message."""
        ...

    def sign(self, seed: bytes, message: bytes) -> bytes:
        """Sign message using a 32-byte ML-DSA-87 seed; returns a 4627B signature."""
        ...


_REGISTERED_PROVIDER: MlDsa87Provider | None = None


def register_mldsa87_provider(provider: MlDsa87Provider | None) -> None:
    """Register (or clear with None) a process-wide ML-DSA-87 provider."""
    global _REGISTERED_PROVIDER
    _REGISTERED_PROVIDER = provider


def get_mldsa87_provider() -> MlDsa87Provider | None:
    """Return the currently registered process-wide ML-DSA-87 provider, if any."""
    return _REGISTERED_PROVIDER


def clear_mldsa87_provider() -> None:
    """Clear any registered process-wide ML-DSA-87 provider."""
    register_mldsa87_provider(None)


def validate_mldsa87_public_key(public_key: bytes) -> bytes:
    """Validate that ``public_key`` is bytes of exact FIPS 204 ML-DSA-87 length (2592B)."""
    if not isinstance(public_key, (bytes, bytearray, memoryview)):
        raise MlDsa87ValidationError("ml-dsa-87 public key must be bytes")
    pk = bytes(public_key)
    if len(pk) != ML_DSA_87_PUBLIC_KEY_LEN:
        raise MlDsa87ValidationError(
            f"invalid_public_key_length:{len(pk)}"
        )
    return pk


def validate_mldsa87_signature(signature: bytes) -> bytes:
    """Validate that ``signature`` is bytes of exact FIPS 204 ML-DSA-87 length (4627B)."""
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        raise MlDsa87ValidationError("ml-dsa-87 signature must be bytes")
    sig = bytes(signature)
    if len(sig) != ML_DSA_87_SIGNATURE_LEN:
        raise MlDsa87ValidationError(
            f"invalid_signature_length:{len(sig)}"
        )
    return sig


def validate_mldsa87_seed(seed: bytes) -> bytes:
    """Validate that ``seed`` is bytes of exact FIPS 204 ML-DSA-87 seed length (32B)."""
    if not isinstance(seed, (bytes, bytearray, memoryview)):
        raise MlDsa87ValidationError("ml-dsa-87 seed must be bytes")
    raw = bytes(seed)
    if len(raw) != ML_DSA_87_SEED_LEN:
        raise MlDsa87ValidationError(
            f"invalid_seed_length:{len(raw)}"
        )
    return raw


def mldsa87_kid_from_pubkey(public_key: bytes) -> str:
    """Compute canonical SHA-384 AKP key-binding identifier for an ML-DSA-87 public key."""
    pk = validate_mldsa87_public_key(public_key)
    return ML_DSA_87_KID_PREFIX + hashlib.sha384(pk).hexdigest()


@dataclass(frozen=True)
class MlDsa87KeyBinding:
    """Validated ML-DSA-87 public key bound to its canonical SHA-384 AKP kid."""

    public_key: bytes
    kid: str
    alg: str = ML_DSA_87_ALG_NAME
    cose_alg: int = ML_DSA_87_COSE_ALG

    @classmethod
    def from_public_key(cls, public_key: bytes) -> "MlDsa87KeyBinding":
        pk = validate_mldsa87_public_key(public_key)
        return cls(public_key=pk, kid=mldsa87_kid_from_pubkey(pk))

    def to_cose_akp_map(self, *, seed: bytes | None = None) -> dict[int, Any]:
        """Serialize as an RFC 9964 COSE Algorithm Key Pair (AKP) map."""
        out: dict[int, Any] = {
            COSE_KEY_KTY: COSE_KTY_AKP,
            COSE_KEY_KID: self.kid.encode("utf-8"),
            COSE_KEY_ALG: self.cose_alg,
            COSE_AKP_PUB: self.public_key,
        }
        if seed is not None:
            out[COSE_AKP_PRIV] = validate_mldsa87_seed(seed)
        return out


def _resolve_provider(provider: MlDsa87Provider | None) -> MlDsa87Provider:
    active = provider if provider is not None else _REGISTERED_PROVIDER
    if active is None:
        raise keys.AlgorithmNotEnabledError(
            f"signature algorithm {ML_DSA_87_ALG_NAME!r} (COSE alg {ML_DSA_87_COSE_ALG}) "
            "is registered but no ML-DSA-87 provider is configured"
        )
    return active


def mldsa87_sign(
    seed: bytes,
    message: bytes,
    *,
    provider: MlDsa87Provider | None = None,
) -> bytes:
    """Sign ``message`` with an ML-DSA-87 seed via the supplied/registered provider."""
    raw_seed = validate_mldsa87_seed(seed)
    active = _resolve_provider(provider)
    sig = active.sign(raw_seed, bytes(message))
    return validate_mldsa87_signature(sig)


def mldsa87_verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    provider: MlDsa87Provider | None = None,
) -> bool:
    """Verify an ML-DSA-87 signature via the supplied/registered provider.

    Raises ``AlgorithmNotEnabledError`` when no provider is configured.
    Fails closed (returns ``False``) on malformed key or signature lengths.
    """
    active = _resolve_provider(provider)
    try:
        pk = validate_mldsa87_public_key(public_key)
        sig = validate_mldsa87_signature(signature)
    except MlDsa87ValidationError:
        return False
    return bool(active.verify(pk, bytes(message), sig))


def mldsa87_verify_bound(
    expected_kid: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    provider: MlDsa87Provider | None = None,
) -> tuple[bool, str | None]:
    """Verify ML-DSA-87 signature with strict length and AKP ``kid`` binding checks.

    Returns ``(True, None)`` on success or ``(False, error_code)`` on failure.
    """
    active = _resolve_provider(provider)
    try:
        pk = validate_mldsa87_public_key(public_key)
    except MlDsa87ValidationError as exc:
        return False, str(exc)
    try:
        sig = validate_mldsa87_signature(signature)
    except MlDsa87ValidationError as exc:
        return False, str(exc)
    derived_kid = ML_DSA_87_KID_PREFIX + hashlib.sha384(pk).hexdigest()
    if expected_kid != derived_kid:
        return False, "akp_kid_mismatch"
    if not active.verify(pk, bytes(message), sig):
        return False, "bad_signature"
    return True, None


@dataclass(frozen=True)
class CoSignSummary:
    """Validation summary for hybrid/co-sign ``sigs[]`` metadata (0.7 schema)."""

    valid: bool
    algs: tuple[str, ...]
    is_hybrid: bool
    has_pq: bool
    errors: tuple[str, ...]


def validate_cosign_entries(sigs: Sequence[Mapping[str, Any]]) -> CoSignSummary:
    """Validate optional 0.7 ``sigs[]`` co-signature metadata entries."""
    if not isinstance(sigs, (list, tuple)) or len(sigs) == 0:
        return CoSignSummary(
            valid=False, algs=(), is_hybrid=False, has_pq=False, errors=("empty_sigs",)
        )
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    algs: list[str] = []
    for idx, entry in enumerate(sigs):
        if not isinstance(entry, Mapping):
            errors.append(f"invalid_entry:{idx}")
            continue
        alg = entry.get("alg")
        key = entry.get("key")
        value = entry.get("value")
        if not isinstance(alg, str) or alg not in keys.SUPPORTED_SIG_ALGS:
            errors.append(f"unknown_algorithm:{idx}:{alg}")
            continue
        if not isinstance(key, str) or not key:
            errors.append(f"missing_key:{idx}")
            continue
        if not isinstance(value, str) or not value:
            errors.append(f"missing_value:{idx}")
            continue
        try:
            raw_sig = keys.b64u_decode(value)
        except Exception:
            errors.append(f"invalid_signature_encoding:{idx}")
            continue
        if alg == ML_DSA_87_ALG_NAME and len(raw_sig) != ML_DSA_87_SIGNATURE_LEN:
            errors.append(f"invalid_signature_length:{idx}:{len(raw_sig)}")
            continue
        if alg == "ed25519" and len(raw_sig) != 64:
            errors.append(f"invalid_signature_length:{idx}:{len(raw_sig)}")
            continue
        pair = (alg, key)
        if pair in seen:
            errors.append(f"duplicate_cosig:{idx}:{alg}")
            continue
        seen.add(pair)
        algs.append(alg)

    alg_set = set(algs)
    has_classical = bool(alg_set & CLASSICAL_SIG_ALGS)
    has_pq = bool(alg_set & PQ_SIG_ALGS)
    return CoSignSummary(
        valid=len(errors) == 0,
        algs=tuple(algs),
        is_hybrid=has_classical and has_pq,
        has_pq=has_pq,
        errors=tuple(errors),
    )


def _expand_sha384(domain: bytes, material: bytes, length: int, tail: bytes = b"") -> bytes:
    """Deterministic SHA-384 expansion helper for test-only mock vectors."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        h = hashlib.sha384()
        h.update(domain)
        h.update(material)
        h.update(counter.to_bytes(4, "big"))
        if tail:
            h.update(tail)
        out.extend(h.digest())
        counter += 1
    return bytes(out[:length])


class DeterministicMockMlDsa87Provider:
    """Test-only deterministic ML-DSA-87 mock provider for cross-runtime parity.

    NOT cryptographically secure and NOT a FIPS 204 implementation.
    """

    name = "deterministic-mock-mldsa87-test-only"

    def derive_public_key(self, seed: bytes) -> bytes:
        raw_seed = validate_mldsa87_seed(seed)
        return _expand_sha384(b"cpr-mldsa87-mock-pk-v1:", raw_seed, ML_DSA_87_PUBLIC_KEY_LEN)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        pk = self.derive_public_key(seed)
        return _expand_sha384(b"cpr-mldsa87-mock-sig-v1:", pk, ML_DSA_87_SIGNATURE_LEN, bytes(message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            pk = validate_mldsa87_public_key(public_key)
            sig = validate_mldsa87_signature(signature)
        except MlDsa87ValidationError:
            return False
        expected = _expand_sha384(b"cpr-mldsa87-mock-sig-v1:", pk, ML_DSA_87_SIGNATURE_LEN, bytes(message))
        return hmac.compare_digest(expected, sig)
