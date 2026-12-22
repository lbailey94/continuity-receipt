"""Deterministic CBOR (RFC 8949 §4.2) and SCITT COSE_Sign1 (RFC 9052/9597/9942/9943) sidecar.

Zero external runtime dependencies beyond the package's existing ``cryptography``
dependency. Provides:

- Core deterministic CBOR encoder and strict decoder (major types 0-6).
- ``COSE_Sign1`` (tag ``#6.18``) signed statement emission & verification for
  CPR JSON receipts with protected headers ``alg`` (1), ``cty`` (3), ``kid`` (4),
  and CWT claims (15: ``iss``, ``sub``, ``iat``).
- RFC 9942 / RFC 9162 Merkle inclusion proof (``vdp`` unprotected header 396)
  emission & verification for Transparency Service receipts.
- RFC 9964 algorithm registry integration (``ed25519`` / ``-8`` / ``-19``
  enabled; ``ml-dsa-44/65/87`` / ``-48/-49/-50`` cleanly reported as
  ``algorithm_not_enabled``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import Any

from . import canon, keys

# IANA Media Types (RFC 9943 / 9942)
MEDIA_TYPE_SIGNED_STATEMENT = "application/scitt-statement+cose"
MEDIA_TYPE_SCITT_RECEIPT = "application/scitt-receipt+cose"
MEDIA_TYPE_JSON = "application/json"

# COSE Tag & Header Labels (RFC 9052, RFC 9597, RFC 9942)
COSE_SIGN1_TAG = 18
HDR_ALG = 1
HDR_CONTENT_TYPE = 3
HDR_KID = 4
HDR_CWT_CLAIMS = 15
HDR_VDP = 396

# CWT Claim Keys (RFC 8392 / RFC 9597)
CWT_ISS = 1
CWT_SUB = 2
CWT_IAT = 6

# RFC 9942 Verifiable Data Proof (vdp) map keys
VDP_TREE_SIZE = -1
VDP_LEAF_INDEX = -2
VDP_INCLUSION_PATH = -3


class CborError(ValueError):
    """Raised when CBOR encoding or strict deterministic decoding fails."""


@dataclass(frozen=True)
class CborTag:
    """Represents a CBOR tagged item (major type 6)."""
    tag: int
    value: Any


@dataclass
class CoseVerifyResult:
    """Structured result for COSE_Sign1 statement or SCITT receipt verification."""
    valid: bool
    alg: str | None = None
    cose_alg: int | None = None
    kid: str | None = None
    content_type: str | None = None
    cwt_claims: dict[int, Any] = field(default_factory=dict)
    payload_digest: str | None = None
    merkle_root: str | None = None
    tree_size: int | None = None
    leaf_index: int | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "alg": self.alg,
            "cose_alg": self.cose_alg,
            "kid": self.kid,
            "content_type": self.content_type,
            "cwt_claims": {str(k): v for k, v in self.cwt_claims.items()},
            "payload_digest": self.payload_digest,
            "merkle_root": self.merkle_root,
            "tree_size": self.tree_size,
            "leaf_index": self.leaf_index,
            "errors": list(self.errors),
        }


# ---------------------------------------------------------------------------
# Deterministic CBOR (RFC 8949 §4.2) Encoder & Strict Decoder
# ---------------------------------------------------------------------------

def _encode_head(major: int, arg: int) -> bytes:
    if arg < 0:
        raise CborError(f"negative CBOR argument: {arg}")
    prefix = major << 5
    if arg < 24:
        return bytes([prefix | arg])
    if arg <= 0xFF:
        return bytes([prefix | 24, arg])
    if arg <= 0xFFFF:
        return bytes([prefix | 25]) + arg.to_bytes(2, "big")
    if arg <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + arg.to_bytes(4, "big")
    if arg <= 0xFFFFFFFFFFFFFFFF:
        return bytes([prefix | 27]) + arg.to_bytes(8, "big")
    raise CborError(f"CBOR integer out of 64-bit range: {arg}")


def cbor_encode(value: Any) -> bytes:
    """Encode a Python value into RFC 8949 §4.2 core deterministic CBOR."""
    if isinstance(value, CborTag):
        if not isinstance(value.tag, int) or isinstance(value.tag, bool) or value.tag < 0:
            raise CborError(f"invalid CBOR tag: {value.tag!r}")
        return _encode_head(6, value.tag) + cbor_encode(value.value)
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _encode_head(0, value)
        return _encode_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return _encode_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        out = bytearray(_encode_head(4, len(value)))
        for item in value:
            out.extend(cbor_encode(item))
        return bytes(out)
    if isinstance(value, dict):
        encoded_items: list[tuple[bytes, bytes]] = []
        for k, v in value.items():
            encoded_items.append((cbor_encode(k), cbor_encode(v)))
        # RFC 8949 §4.2.1: bytewise lexicographic order of encoded keys
        encoded_items.sort(key=lambda pair: pair[0])
        # Reject duplicate encoded keys
        for i in range(1, len(encoded_items)):
            if encoded_items[i][0] == encoded_items[i - 1][0]:
                raise CborError("duplicate CBOR map key")
        out = bytearray(_encode_head(5, len(encoded_items)))
        for ek, ev in encoded_items:
            out.extend(ek)
            out.extend(ev)
        return bytes(out)
    raise CborError(f"unsupported CBOR type: {type(value).__name__}")


def _read_arg(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise CborError("truncated CBOR 1-byte argument")
        val = data[pos]
        if val < 24:
            raise CborError("non-minimal CBOR 1-byte integer")
        return val, pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise CborError("truncated CBOR 2-byte argument")
        val = int.from_bytes(data[pos : pos + 2], "big")
        if val <= 0xFF:
            raise CborError("non-minimal CBOR 2-byte integer")
        return val, pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise CborError("truncated CBOR 4-byte argument")
        val = int.from_bytes(data[pos : pos + 4], "big")
        if val <= 0xFFFF:
            raise CborError("non-minimal CBOR 4-byte integer")
        return val, pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise CborError("truncated CBOR 8-byte argument")
        val = int.from_bytes(data[pos : pos + 8], "big")
        if val <= 0xFFFFFFFF:
            raise CborError("non-minimal CBOR 8-byte integer")
        return val, pos + 8
    raise CborError(f"unsupported CBOR additional info: {ai}")


def _decode_item(data: bytes, pos: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 64:
        raise CborError("CBOR nesting depth exceeded")
    if pos >= len(data):
        raise CborError("unexpected end of CBOR input")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise CborError(f"unsupported CBOR simple/float value: ai={ai}")

    arg, pos = _read_arg(data, pos, ai)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        if pos + arg > len(data):
            raise CborError("truncated CBOR byte string")
        return data[pos : pos + arg], pos + arg
    if major == 3:
        if pos + arg > len(data):
            raise CborError("truncated CBOR text string")
        try:
            text = data[pos : pos + arg].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CborError("invalid UTF-8 in CBOR text string") from exc
        return text, pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _decode_item(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        result: dict[Any, Any] = {}
        prev_key_bytes: bytes | None = None
        for _ in range(arg):
            k_start = pos
            key, pos = _decode_item(data, pos, depth + 1)
            key_bytes = data[k_start:pos]
            if prev_key_bytes is not None:
                if key_bytes == prev_key_bytes:
                    raise CborError("duplicate CBOR map key")
                if key_bytes < prev_key_bytes:
                    raise CborError("non-canonical CBOR map key order")
            prev_key_bytes = key_bytes
            if not isinstance(key, (int, str, bytes, bool)) and key is not None:
                raise CborError(f"unsupported CBOR map key type: {type(key).__name__}")
            val, pos = _decode_item(data, pos, depth + 1)
            result[key] = val
        return result, pos
    if major == 6:
        val, pos = _decode_item(data, pos, depth + 1)
        return CborTag(tag=arg, value=val), pos
    raise CborError(f"unknown CBOR major type: {major}")


def cbor_decode(data: bytes) -> Any:
    """Strictly decode RFC 8949 §4.2 deterministic CBOR with no trailing bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise CborError("CBOR input must be bytes-like")
    raw = bytes(data)
    value, end = _decode_item(raw, 0, 0)
    if end != len(raw):
        raise CborError(f"trailing CBOR bytes: {len(raw) - end}")
    return value


# ---------------------------------------------------------------------------
# RFC 9162 / RFC 9942 Domain-Separated Merkle Tree Hashing
# ---------------------------------------------------------------------------

def merkle_leaf_hash(data: bytes) -> bytes:
    """Compute RFC 9162 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute RFC 9162 internal node hash: SHA-256(0x01 || left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle node inputs must be 32 bytes each")
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_merkle_root_from_proof(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    inclusion_path: list[bytes] | tuple[bytes, ...],
) -> bytes:
    """Reconstruct root hash from an RFC 9162 §2.1.3.2 inclusion proof."""
    if len(leaf_hash) != 32:
        raise ValueError("leaf_hash must be 32 bytes")
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 1:
        raise ValueError("tree_size must be an integer >= 1")
    if (
        not isinstance(leaf_index, int)
        or isinstance(leaf_index, bool)
        or leaf_index < 0
        or leaf_index >= tree_size
    ):
        raise ValueError("leaf_index must satisfy 0 <= leaf_index < tree_size")

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for p in inclusion_path:
        if not isinstance(p, (bytes, bytearray)) or len(p) != 32:
            raise ValueError("each inclusion_path element must be 32 bytes")
        if sn == 0:
            raise ValueError("inclusion_path has extra elements")
        p_bytes = bytes(p)
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p_bytes, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p_bytes)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("inclusion_path is incomplete for tree_size")
    return r


def build_merkle_inclusion_proof(leaves: list[bytes], leaf_index: int) -> tuple[bytes, list[bytes]]:
    """Build (merkle_root, inclusion_path) for RFC 9162 §2.1.3.2 from leaf data."""
    if not leaves:
        raise ValueError("leaves must be non-empty")
    if leaf_index < 0 or leaf_index >= len(leaves):
        raise ValueError("leaf_index out of range")
    hashes = [merkle_leaf_hash(item) for item in leaves]

    def _mth(entries: list[bytes]) -> bytes:
        n = len(entries)
        if n == 1:
            return entries[0]
        k = 1 << ((n - 1).bit_length() - 1)
        return merkle_node_hash(_mth(entries[:k]), _mth(entries[k:]))

    def _path(m: int, entries: list[bytes]) -> list[bytes]:
        n = len(entries)
        if n == 1:
            return []
        k = 1 << ((n - 1).bit_length() - 1)
        if m < k:
            return _path(m, entries[:k]) + [_mth(entries[k:])]
        return _path(m - k, entries[k:]) + [_mth(entries[:k])]

    return _mth(hashes), _path(leaf_index, hashes)


# ---------------------------------------------------------------------------
# COSE_Sign1 (RFC 9052 / RFC 9597 / RFC 9942 / RFC 9943)
# ---------------------------------------------------------------------------

def _sig_structure(protected_bstr: bytes, payload_bstr: bytes, external_aad: bytes = b"") -> bytes:
    """Build deterministic CBOR Sig_structure (RFC 9052 §4.4)."""
    return cbor_encode(["Signature1", protected_bstr, external_aad, payload_bstr])


def _parse_iat(issued_at: Any) -> int | None:
    if not isinstance(issued_at, str) or not issued_at:
        return None
    text = issued_at[:-1] + "+00:00" if issued_at.endswith("Z") else issued_at
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def emit_cose_sign1_statement(
    receipt: dict[str, Any],
    private_key: Any,
    *,
    alg: str = "ed25519",
    content_type: str = MEDIA_TYPE_JSON,
    external_aad: bytes = b"",
) -> bytes:
    """Wrap a CPR receipt as a deterministic COSE_Sign1 Signed Statement (#6.18)."""
    if alg not in keys.ENABLED_SIG_ALGS:
        if alg in keys.SUPPORTED_SIG_ALGS:
            raise keys.AlgorithmNotEnabledError(
                f"signature algorithm {alg!r} (COSE alg {keys.SUPPORTED_SIG_ALGS[alg]}) is not enabled"
            )
        raise keys.UnknownAlgorithmError(f"unknown signature algorithm: {alg!r}")

    cose_alg = keys.SUPPORTED_SIG_ALGS[alg]
    kid_did = keys.pubkey_to_did_key(private_key.public_key())
    payload_bstr = canon.canonical_bytes(receipt)

    cwt: dict[int, Any] = {CWT_ISS: kid_did}
    sub = receipt.get("receipt_id") or receipt.get("task_id")
    if isinstance(sub, str) and sub:
        cwt[CWT_SUB] = sub
    iat = _parse_iat(receipt.get("issued_at"))
    if iat is not None:
        cwt[CWT_IAT] = iat

    protected_map: dict[int, Any] = {
        HDR_ALG: cose_alg,
        HDR_CONTENT_TYPE: content_type,
        HDR_KID: kid_did.encode("utf-8"),
        HDR_CWT_CLAIMS: cwt,
    }
    protected_bstr = cbor_encode(protected_map)
    to_sign = _sig_structure(protected_bstr, payload_bstr, external_aad)
    sig_bytes = private_key.sign(to_sign)
    return cbor_encode(CborTag(COSE_SIGN1_TAG, [protected_bstr, {}, payload_bstr, sig_bytes]))


def _unwrap_cose_sign1(cose_bytes: bytes) -> tuple[bytes, dict[Any, Any], bytes, bytes, dict[Any, Any]]:
    obj = cbor_decode(cose_bytes)
    if not isinstance(obj, CborTag) or obj.tag != COSE_SIGN1_TAG:
        raise CborError("expected CBOR tag 18 (COSE_Sign1)")
    arr = obj.value
    if not isinstance(arr, list) or len(arr) != 4:
        raise CborError("COSE_Sign1 must be a 4-element array")
    protected_bstr, unprotected, payload_bstr, sig_bytes = arr
    if not isinstance(protected_bstr, bytes):
        raise CborError("COSE_Sign1 protected header must be bstr")
    if not isinstance(unprotected, dict):
        raise CborError("COSE_Sign1 unprotected header must be map")
    if not isinstance(payload_bstr, bytes):
        raise CborError("COSE_Sign1 payload must be bstr")
    if not isinstance(sig_bytes, bytes):
        raise CborError("COSE_Sign1 signature must be bstr")
    protected_map = cbor_decode(protected_bstr) if protected_bstr else {}
    if not isinstance(protected_map, dict):
        raise CborError("COSE_Sign1 decoded protected header must be map")
    return protected_bstr, unprotected, payload_bstr, sig_bytes, protected_map


def _verify_cose_envelope(
    cose_bytes: bytes,
    *,
    expected_issuer_did: str | None = None,
    external_aad: bytes = b"",
    mldsa87_provider: Any | None = None,
    mldsa87_public_key: bytes | None = None,
) -> tuple[CoseVerifyResult, dict[Any, Any], bytes]:
    from . import mldsa87

    res = CoseVerifyResult(valid=False)
    try:
        protected_bstr, unprotected, payload_bstr, sig_bytes, protected_map = _unwrap_cose_sign1(cose_bytes)
    except CborError as exc:
        res.errors.append(f"cbor_invalid:{exc}")
        return res, {}, b""

    res.payload_digest = canon.sha256_prefixed(payload_bstr)

    cose_alg = protected_map.get(HDR_ALG)
    if not isinstance(cose_alg, int) or isinstance(cose_alg, bool):
        res.errors.append("missing_or_invalid_alg")
        return res, unprotected, payload_bstr
    res.cose_alg = cose_alg

    alg_name = keys.COSE_ALG_TO_NAME.get(cose_alg)
    if alg_name is None:
        res.errors.append(f"unknown_algorithm:{cose_alg}")
        return res, unprotected, payload_bstr
    res.alg = alg_name
    active_mldsa87 = mldsa87_provider if mldsa87_provider is not None else mldsa87.get_mldsa87_provider()
    use_mldsa87 = alg_name == mldsa87.ML_DSA_87_ALG_NAME and active_mldsa87 is not None
    if alg_name not in keys.ENABLED_SIG_ALGS and not use_mldsa87:
        res.errors.append(f"algorithm_not_enabled:{alg_name}")
        return res, unprotected, payload_bstr

    cty = protected_map.get(HDR_CONTENT_TYPE)
    if cty is not None:
        if not isinstance(cty, str):
            res.errors.append("invalid_content_type")
            return res, unprotected, payload_bstr
        res.content_type = cty

    kid_raw = protected_map.get(HDR_KID)
    if not isinstance(kid_raw, bytes):
        res.errors.append("missing_or_invalid_kid")
        return res, unprotected, payload_bstr
    try:
        kid_did = kid_raw.decode("utf-8")
    except UnicodeDecodeError:
        res.errors.append("invalid_kid_utf8")
        return res, unprotected, payload_bstr
    res.kid = kid_did

    cwt = protected_map.get(HDR_CWT_CLAIMS)
    if cwt is not None:
        if not isinstance(cwt, dict):
            res.errors.append("invalid_cwt_claims")
            return res, unprotected, payload_bstr
        res.cwt_claims = dict(cwt)
        iss = cwt.get(CWT_ISS)
        if iss is not None and iss != kid_did:
            res.errors.append("cwt_iss_kid_mismatch")
            return res, unprotected, payload_bstr

    if expected_issuer_did is not None and kid_did != expected_issuer_did:
        res.errors.append("kid_mismatch")
        return res, unprotected, payload_bstr

    to_sign = _sig_structure(protected_bstr, payload_bstr, external_aad)
    if use_mldsa87:
        if mldsa87_public_key is None:
            res.errors.append("missing_mldsa87_public_key")
            return res, unprotected, payload_bstr
        ok, err_code = mldsa87.mldsa87_verify_bound(
            kid_did,
            mldsa87_public_key,
            to_sign,
            sig_bytes,
            provider=active_mldsa87,
        )
        if not ok:
            res.errors.append(err_code or "bad_signature")
            return res, unprotected, payload_bstr
        res.valid = True
        return res, unprotected, payload_bstr

    sig_b64u = keys.b64u(sig_bytes)
    if not keys.verify_with_alg(alg_name, kid_did, to_sign, sig_b64u):
        res.errors.append("bad_signature")
        return res, unprotected, payload_bstr

    res.valid = True
    return res, unprotected, payload_bstr


def emit_cose_sign1_statement_mldsa87(
    payload_bytes: bytes,
    seed: bytes,
    public_key: bytes,
    *,
    provider: Any | None = None,
    content_type: str = MEDIA_TYPE_JSON,
    sub: str | None = None,
    iat: int = 0,
    external_aad: bytes = b"",
) -> bytes:
    """Emit a COSE_Sign1 Signed Statement (#6.18) using a pluggable ML-DSA-87 provider."""
    from . import mldsa87

    kid_did = mldsa87.mldsa87_kid_from_pubkey(public_key)
    cwt: dict[int, Any] = {CWT_ISS: kid_did}
    if sub is not None:
        cwt[CWT_SUB] = sub
    if iat:
        cwt[CWT_IAT] = iat
    protected_map: dict[int, Any] = {
        HDR_ALG: mldsa87.ML_DSA_87_COSE_ALG,
        HDR_CONTENT_TYPE: content_type,
        HDR_KID: kid_did.encode("utf-8"),
        HDR_CWT_CLAIMS: cwt,
    }
    protected_bstr = cbor_encode(protected_map)
    to_sign = _sig_structure(protected_bstr, bytes(payload_bytes), external_aad)
    sig_bytes = mldsa87.mldsa87_sign(seed, to_sign, provider=provider)
    return cbor_encode(CborTag(COSE_SIGN1_TAG, [protected_bstr, {}, bytes(payload_bytes), sig_bytes]))


def verify_cose_sign1_statement(
    cose_bytes: bytes,
    *,
    expected_issuer_did: str | None = None,
    external_aad: bytes = b"",
    mldsa87_provider: Any | None = None,
    mldsa87_public_key: bytes | None = None,
) -> CoseVerifyResult:
    """Verify a COSE_Sign1 Signed Statement (#6.18)."""
    res, _unprotected, _payload = _verify_cose_envelope(
        cose_bytes,
        expected_issuer_did=expected_issuer_did,
        external_aad=external_aad,
        mldsa87_provider=mldsa87_provider,
        mldsa87_public_key=mldsa87_public_key,
    )
    return res


def emit_scitt_receipt(
    statement_cose_bytes: bytes,
    ts_private_key: Any,
    *,
    leaf_index: int = 0,
    tree_size: int = 1,
    inclusion_path: list[bytes] | tuple[bytes, ...] = (),
    iat: int = 0,
    external_aad: bytes = b"",
) -> bytes:
    """Emit an RFC 9942 Transparency Service COSE Receipt with unprotected vdp proof."""
    leaf_hash = merkle_leaf_hash(statement_cose_bytes)
    root = compute_merkle_root_from_proof(leaf_hash, leaf_index, tree_size, inclusion_path)

    ts_did = keys.pubkey_to_did_key(ts_private_key.public_key())
    cwt: dict[int, Any] = {CWT_ISS: ts_did}
    if iat:
        cwt[CWT_IAT] = iat

    protected_map: dict[int, Any] = {
        HDR_ALG: keys.SUPPORTED_SIG_ALGS["ed25519"],
        HDR_KID: ts_did.encode("utf-8"),
        HDR_CWT_CLAIMS: cwt,
    }
    protected_bstr = cbor_encode(protected_map)
    unprotected_map: dict[int, Any] = {
        HDR_VDP: {
            VDP_TREE_SIZE: tree_size,
            VDP_LEAF_INDEX: leaf_index,
            VDP_INCLUSION_PATH: [bytes(p) for p in inclusion_path],
        }
    }
    to_sign = _sig_structure(protected_bstr, root, external_aad)
    sig_bytes = ts_private_key.sign(to_sign)
    return cbor_encode(CborTag(COSE_SIGN1_TAG, [protected_bstr, unprotected_map, root, sig_bytes]))


def verify_scitt_receipt(
    receipt_cose_bytes: bytes,
    statement_cose_bytes: bytes,
    ts_pubkey_did: str,
    *,
    external_aad: bytes = b"",
    mldsa87_provider: Any | None = None,
    mldsa87_public_key: bytes | None = None,
) -> CoseVerifyResult:
    """Verify an RFC 9942 SCITT COSE Receipt and its vdp Merkle inclusion proof."""
    res, unprotected, payload_bstr = _verify_cose_envelope(
        receipt_cose_bytes,
        expected_issuer_did=ts_pubkey_did,
        external_aad=external_aad,
        mldsa87_provider=mldsa87_provider,
        mldsa87_public_key=mldsa87_public_key,
    )
    if not res.valid:
        return res

    res.valid = False
    if len(payload_bstr) != 32:
        res.errors.append("invalid_merkle_root_length")
        return res

    vdp = unprotected.get(HDR_VDP)
    if not isinstance(vdp, dict):
        res.errors.append("missing_vdp")
        return res

    tree_size = vdp.get(VDP_TREE_SIZE)
    leaf_index = vdp.get(VDP_LEAF_INDEX)
    inclusion_path = vdp.get(VDP_INCLUSION_PATH)
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 1:
        res.errors.append("invalid_vdp_tree_size")
        return res
    if (
        not isinstance(leaf_index, int)
        or isinstance(leaf_index, bool)
        or leaf_index < 0
        or leaf_index >= tree_size
    ):
        res.errors.append("invalid_vdp_leaf_index")
        return res
    if not isinstance(inclusion_path, list):
        res.errors.append("invalid_vdp_inclusion_path")
        return res

    res.tree_size = tree_size
    res.leaf_index = leaf_index
    leaf_hash = merkle_leaf_hash(statement_cose_bytes)
    try:
        computed_root = compute_merkle_root_from_proof(leaf_hash, leaf_index, tree_size, inclusion_path)
    except ValueError as exc:
        res.errors.append(f"invalid_inclusion_proof:{exc}")
        return res

    if computed_root != payload_bstr:
        res.errors.append("merkle_root_mismatch")
        return res

    res.merkle_root = "sha256:" + computed_root.hex()
    res.valid = True
    return res
