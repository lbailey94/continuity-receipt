//! `did:key` decoding (base58btc multicodec 0xed01) and Ed25519 verification.
//!
//! Mirrors `continuity_receipt/keys.py`: `did_key_to_pubkey` requires the
//! `did:key:z` prefix, 34 decoded bytes, and the `0xed 0x01` Ed25519
//! multicodec prefix. Verification returns `false` for any malformed input
//! rather than raising, exactly like `keys.verify`.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

const MULTICODEC_ED25519: [u8; 2] = [0xed, 0x01];

/// Supported signature algorithm identifiers mapped to RFC 9964 COSE `alg` IDs.
/// `ed25519` uses `-8` (EdDSA) as primary ID and accepts `-19` in [`cose_id_to_sig_alg`].
pub const SUPPORTED_SIG_ALGS: &[(&str, i64)] = &[
    ("ed25519", -8),
    ("ml-dsa-44", -48),
    ("ml-dsa-65", -49),
    ("ml-dsa-87", -50),
];

/// Algorithms enabled in this default offline build.
pub const ENABLED_SIG_ALGS: &[&str] = &["ed25519"];

/// Distinct dispatch error separating registered-but-unenabled PQ algorithms
/// from unknown or malformed algorithm identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgDispatchError {
    NotEnabled { alg: String, cose_id: i64 },
    Unknown { alg: String },
}

impl fmt::Display for AlgDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnabled { alg, cose_id } => write!(
                f,
                "signature algorithm {alg:?} (COSE alg {cose_id}) is registered but not enabled in this build"
            ),
            Self::Unknown { alg } => write!(f, "unknown signature algorithm: {alg:?}"),
        }
    }
}

impl std::error::Error for AlgDispatchError {}

/// Look up the primary RFC 9964 COSE `alg` integer for a signature algorithm name.
pub fn sig_alg_cose_id(alg: &str) -> Option<i64> {
    SUPPORTED_SIG_ALGS
        .iter()
        .find(|(name, _)| *name == alg)
        .map(|(_, id)| *id)
}

/// Map an RFC 9964 / RFC 9864 COSE `alg` integer back to a CPR algorithm name.
pub fn cose_id_to_sig_alg(cose_id: i64) -> Option<&'static str> {
    match cose_id {
        -8 | -19 => Some("ed25519"),
        -48 => Some("ml-dsa-44"),
        -49 => Some("ml-dsa-65"),
        -50 => Some("ml-dsa-87"),
        _ => None,
    }
}

/// Decode a `did:key` Ed25519 public key to its raw 32 bytes.
pub fn decode_public_key(did: &str) -> Option<[u8; 32]> {
    let encoded = did.strip_prefix("did:key:z")?;
    let raw = bs58::decode(encoded).into_vec().ok()?;
    if raw.len() != 34 || raw[..2] != MULTICODEC_ED25519 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[2..]);
    Some(key)
}

/// Decode unpadded (or padded) URL-safe base64 as the Python reference does.
pub fn b64u_decode(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed).ok()
}

/// Verify an Ed25519 signature made by `pubkey_did` over `message`.
pub fn verify(pubkey_did: &str, message: &[u8], signature_b64u: &str) -> bool {
    let Some(key_bytes) = decode_public_key(pubkey_did) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Some(signature_bytes) = b64u_decode(signature_b64u) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}

/// Dispatch signature verification by algorithm identifier.
///
/// Returns `Err(AlgDispatchError::NotEnabled { .. })` for registered PQ algorithms
/// (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`) and `Err(AlgDispatchError::Unknown { .. })`
/// for unrecognized or malformed identifiers.
pub fn verify_with_alg(
    alg: &str,
    pubkey_did: &str,
    message: &[u8],
    signature_b64u: &str,
) -> Result<bool, AlgDispatchError> {
    let Some(cose_id) = sig_alg_cose_id(alg) else {
        return Err(AlgDispatchError::Unknown {
            alg: alg.to_string(),
        });
    };
    if !ENABLED_SIG_ALGS.contains(&alg) {
        return Err(AlgDispatchError::NotEnabled {
            alg: alg.to_string(),
            cose_id,
        });
    }
    Ok(verify(pubkey_did, message, signature_b64u))
}
