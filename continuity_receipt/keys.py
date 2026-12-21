"""Ed25519 keys, signing, and did:key encoding for Continuity Receipts."""
import base64
import functools
import hashlib
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    from nacl import bindings as _nacl_bindings
    from nacl.exceptions import CryptoError as _NaclCryptoError
    _crypto_sign_open = _nacl_bindings.crypto_sign_open
except ImportError:
    _crypto_sign_open = None
    _NaclCryptoError = ValueError

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_MULTICODEC_ED25519 = b"\xed\x01"

# Signature algorithm registry mapped to IETF COSE `alg` integers (RFC 9964 / FIPS 204).
# `ed25519` carries legacy EdDSA (-8) as primary ID and accepts fully-specified (-19) on reverse lookup.
SUPPORTED_SIG_ALGS: dict[str, int] = {
    "ed25519": -8,
    "ml-dsa-44": -48,
    "ml-dsa-65": -49,
    "ml-dsa-87": -50,
}
COSE_ALG_TO_NAME: dict[int, str] = {
    -8: "ed25519",
    -19: "ed25519",
    -48: "ml-dsa-44",
    -49: "ml-dsa-65",
    -50: "ml-dsa-87",
}
ENABLED_SIG_ALGS: frozenset[str] = frozenset({"ed25519"})


class AlgorithmNotEnabledError(ValueError):
    """Raised when a signature algorithm is registered (e.g. ML-DSA) but not enabled in this build."""


class UnknownAlgorithmError(ValueError):
    """Raised when a signature algorithm identifier is unknown or malformed."""


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _B58_ALPHABET[remainder] + encoded
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + encoded


def b58decode(text: str) -> bytes:
    number = 0
    bmap = _B58_MAP
    try:
        for char in text:
            number = number * 58 + bmap[char]
    except KeyError as exc:
        raise ValueError("invalid base58 character") from exc
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    pad = 0
    for char in text:
        if char == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + raw


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def raw_pubkey_bytes(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def private_raw(private: Ed25519PrivateKey) -> bytes:
    return private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def private_from_raw(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def pubkey_to_did_key(pub) -> str:
    raw = raw_pubkey_bytes(pub) if isinstance(pub, Ed25519PublicKey) else pub
    return "did:key:z" + b58encode(_MULTICODEC_ED25519 + raw)


@functools.lru_cache(maxsize=2048)
def _did_key_to_raw_cached(did: str) -> bytes:
    if not did.startswith("did:key:z"):
        raise ValueError(f"unsupported did:key form: {did[:24]}")
    raw = b58decode(did[len("did:key:z") :])
    if not raw.startswith(_MULTICODEC_ED25519) or len(raw) != 34:
        raise ValueError("did:key is not an Ed25519 key")
    pub = raw[2:]
    Ed25519PublicKey.from_public_bytes(pub)
    return pub


@functools.lru_cache(maxsize=2048)
def _did_key_to_pubkey_cached(did: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_did_key_to_raw_cached(did))


def did_key_to_pubkey(did: str) -> Ed25519PublicKey:
    if not isinstance(did, str):
        raise ValueError(f"unsupported did:key form: {did!r}")
    return _did_key_to_pubkey_cached(did)


def generate(seed: bytes | None = None) -> tuple[str, Ed25519PrivateKey]:
    """Returns (did:key, private_key). Deterministic when seed is given."""
    private = (
        Ed25519PrivateKey.from_private_bytes(seed)
        if seed is not None
        else Ed25519PrivateKey.generate()
    )
    return pubkey_to_did_key(private.public_key()), private


def sign(private: Ed25519PrivateKey, message: bytes) -> str:
    return b64u(private.sign(message))


def verify(pubkey_did: str, message: bytes, signature_b64u: str) -> bool:
    try:
        if _crypto_sign_open is not None and isinstance(pubkey_did, str) and isinstance(signature_b64u, str):
            raw_pub = _did_key_to_raw_cached(pubkey_did)
            sig = b64u_decode(signature_b64u)
            if len(sig) != 64:
                return False
            _crypto_sign_open(sig + message, raw_pub)
            return True
        did_key_to_pubkey(pubkey_did).verify(b64u_decode(signature_b64u), message)
        return True
    except (InvalidSignature, _NaclCryptoError, ValueError, TypeError):
        return False


def verify_with_alg(alg: str, pubkey_did: str, message: bytes, signature_b64u: str) -> bool:
    """Dispatch signature verification by algorithm identifier.

    Distinguishes registered-but-unenabled PQ algorithms (raises
    ``AlgorithmNotEnabledError``) from unknown/malformed identifiers (raises
    ``UnknownAlgorithmError``). Never swallows dispatch errors.
    """
    if not isinstance(alg, str) or alg not in SUPPORTED_SIG_ALGS:
        raise UnknownAlgorithmError(f"unknown signature algorithm: {alg!r}")
    if alg not in ENABLED_SIG_ALGS:
        cose_id = SUPPORTED_SIG_ALGS[alg]
        raise AlgorithmNotEnabledError(
            f"signature algorithm {alg!r} (COSE alg {cose_id}) is registered but not enabled in this build"
        )
    return verify(pubkey_did, message, signature_b64u)


def deterministic_seed(label: str) -> bytes:
    """Deterministic 32-byte seed for tests/vectors (never for production)."""
    return hashlib.sha256(("continuity-receipt/" + label).encode()).digest()


def random_salt_hex() -> str:
    return secrets.token_hex(16)
