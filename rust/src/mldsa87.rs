//! Pluggable ML-DSA-87 (COSE alg -50 / FIPS 204 / RFC 9964) signer/verifier adapter.
//!
//! Zero new mandatory crate dependencies. Default offline builds do not register
//! an ML-DSA-87 engine; callers explicitly pass an [`MlDsa87Provider`] when
//! verifying or signing COSE alg `-50` artifacts.

use std::collections::BTreeSet;
use std::fmt;

use sha2::{Digest, Sha384};

use crate::didkey;

pub const ML_DSA_87_ALG_NAME: &str = "ml-dsa-87";
pub const ML_DSA_87_COSE_ALG: i64 = -50;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const ML_DSA_87_SEED_LEN: usize = 32;

/// RFC 9964 COSE Algorithm Key Pair (AKP) labels.
pub const COSE_KTY_AKP: i64 = 7;
pub const COSE_KEY_KTY: i64 = 1;
pub const COSE_KEY_KID: i64 = 2;
pub const COSE_KEY_ALG: i64 = 3;
pub const COSE_AKP_PUB: i64 = -1;
pub const COSE_AKP_PRIV: i64 = -2;

pub const ML_DSA_87_KID_PREFIX: &str = "urn:cpr:akp:ml-dsa-87:sha384:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlDsa87Error {
    ProviderNotConfigured,
    InvalidPublicKeyLength(usize),
    InvalidSignatureLength(usize),
    InvalidSeedLength(usize),
    AkpKidMismatch,
    SignError(String),
}

impl fmt::Display for MlDsa87Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProviderNotConfigured => write!(
                f,
                "signature algorithm {ML_DSA_87_ALG_NAME:?} (COSE alg {ML_DSA_87_COSE_ALG}) is registered but no ML-DSA-87 provider is configured"
            ),
            Self::InvalidPublicKeyLength(len) => write!(f, "invalid_public_key_length:{len}"),
            Self::InvalidSignatureLength(len) => write!(f, "invalid_signature_length:{len}"),
            Self::InvalidSeedLength(len) => write!(f, "invalid_seed_length:{len}"),
            Self::AkpKidMismatch => write!(f, "akp_kid_mismatch"),
            Self::SignError(msg) => write!(f, "sign_error:{msg}"),
        }
    }
}

impl std::error::Error for MlDsa87Error {}

/// Pluggable signer/verifier trait for ML-DSA-87 (FIPS 204).
pub trait MlDsa87Provider {
    fn name(&self) -> &str;
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
    fn sign(&self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsa87Error>;
}

pub fn validate_mldsa87_public_key(public_key: &[u8]) -> Result<&[u8], MlDsa87Error> {
    if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(MlDsa87Error::InvalidPublicKeyLength(public_key.len()));
    }
    Ok(public_key)
}

pub fn validate_mldsa87_signature(signature: &[u8]) -> Result<&[u8], MlDsa87Error> {
    if signature.len() != ML_DSA_87_SIGNATURE_LEN {
        return Err(MlDsa87Error::InvalidSignatureLength(signature.len()));
    }
    Ok(signature)
}

pub fn validate_mldsa87_seed(seed: &[u8]) -> Result<&[u8], MlDsa87Error> {
    if seed.len() != ML_DSA_87_SEED_LEN {
        return Err(MlDsa87Error::InvalidSeedLength(seed.len()));
    }
    Ok(seed)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute canonical SHA-384 AKP key-binding identifier for an ML-DSA-87 public key.
pub fn mldsa87_kid_from_pubkey(public_key: &[u8]) -> Result<String, MlDsa87Error> {
    let pk = validate_mldsa87_public_key(public_key)?;
    let digest = Sha384::digest(pk);
    Ok(format!("{ML_DSA_87_KID_PREFIX}{}", hex_lower(&digest)))
}

pub fn sign_mldsa87(
    provider: Option<&dyn MlDsa87Provider>,
    seed: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, MlDsa87Error> {
    let raw_seed = validate_mldsa87_seed(seed)?;
    let active = provider.ok_or(MlDsa87Error::ProviderNotConfigured)?;
    let sig = active.sign(raw_seed, message)?;
    validate_mldsa87_signature(&sig)?;
    Ok(sig)
}

pub fn verify_mldsa87(
    provider: Option<&dyn MlDsa87Provider>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, MlDsa87Error> {
    let active = provider.ok_or(MlDsa87Error::ProviderNotConfigured)?;
    if validate_mldsa87_public_key(public_key).is_err()
        || validate_mldsa87_signature(signature).is_err()
    {
        return Ok(false);
    }
    Ok(active.verify(public_key, message, signature))
}

pub fn verify_mldsa87_bound(
    provider: Option<&dyn MlDsa87Provider>,
    expected_kid: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, MlDsa87Error> {
    let active = provider.ok_or(MlDsa87Error::ProviderNotConfigured)?;
    let pk = validate_mldsa87_public_key(public_key)?;
    let sig = validate_mldsa87_signature(signature)?;
    let derived_kid = mldsa87_kid_from_pubkey(pk)?;
    if expected_kid != derived_kid {
        return Err(MlDsa87Error::AkpKidMismatch);
    }
    Ok(active.verify(pk, message, sig))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoSigEntry {
    pub alg: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoSignSummary {
    pub valid: bool,
    pub algs: Vec<String>,
    pub is_hybrid: bool,
    pub has_pq: bool,
    pub errors: Vec<String>,
}

pub fn validate_cosign_entries(entries: &[CoSigEntry]) -> CoSignSummary {
    if entries.is_empty() {
        return CoSignSummary {
            valid: false,
            algs: Vec::new(),
            is_hybrid: false,
            has_pq: false,
            errors: vec!["empty_sigs".to_string()],
        };
    }
    let mut errors = Vec::new();
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut algs = Vec::new();
    let mut has_classical = false;
    let mut has_pq = false;

    for (idx, entry) in entries.iter().enumerate() {
        if didkey::sig_alg_cose_id(&entry.alg).is_none() {
            errors.push(format!("unknown_algorithm:{idx}:{}", entry.alg));
            continue;
        }
        if entry.key.is_empty() {
            errors.push(format!("missing_key:{idx}"));
            continue;
        }
        if entry.value.is_empty() {
            errors.push(format!("missing_value:{idx}"));
            continue;
        }
        let Some(raw_sig) = didkey::b64u_decode(&entry.value) else {
            errors.push(format!("invalid_signature_encoding:{idx}"));
            continue;
        };
        if entry.alg == ML_DSA_87_ALG_NAME && raw_sig.len() != ML_DSA_87_SIGNATURE_LEN {
            errors.push(format!("invalid_signature_length:{idx}:{}", raw_sig.len()));
            continue;
        }
        if entry.alg == "ed25519" && raw_sig.len() != 64 {
            errors.push(format!("invalid_signature_length:{idx}:{}", raw_sig.len()));
            continue;
        }
        if !seen.insert((entry.alg.as_str(), entry.key.as_str())) {
            errors.push(format!("duplicate_cosig:{idx}:{}", entry.alg));
            continue;
        }
        if entry.alg == "ed25519" {
            has_classical = true;
        }
        if matches!(entry.alg.as_str(), "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87") {
            has_pq = true;
        }
        algs.push(entry.alg.clone());
    }

    CoSignSummary {
        valid: errors.is_empty(),
        algs,
        is_hybrid: has_classical && has_pq,
        has_pq,
        errors,
    }
}

fn expand_sha384(domain: &[u8], material: &[u8], length: usize, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 48);
    let mut counter: u32 = 0;
    while out.len() < length {
        let mut hasher = Sha384::new();
        hasher.update(domain);
        hasher.update(material);
        hasher.update(counter.to_be_bytes());
        if !tail.is_empty() {
            hasher.update(tail);
        }
        out.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    out.truncate(length);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Test-only deterministic ML-DSA-87 mock provider for cross-runtime parity.
/// NOT cryptographically secure and NOT a FIPS 204 implementation.
pub struct DeterministicMockMlDsa87Provider;

impl DeterministicMockMlDsa87Provider {
    pub fn derive_public_key(&self, seed: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        let raw_seed = validate_mldsa87_seed(seed)?;
        Ok(expand_sha384(
            b"cpr-mldsa87-mock-pk-v1:",
            raw_seed,
            ML_DSA_87_PUBLIC_KEY_LEN,
            &[],
        ))
    }
}

impl MlDsa87Provider for DeterministicMockMlDsa87Provider {
    fn name(&self) -> &str {
        "deterministic-mock-mldsa87-test-only"
    }

    fn sign(&self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        let pk = self.derive_public_key(seed)?;
        Ok(expand_sha384(
            b"cpr-mldsa87-mock-sig-v1:",
            &pk,
            ML_DSA_87_SIGNATURE_LEN,
            message,
        ))
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if validate_mldsa87_public_key(public_key).is_err()
            || validate_mldsa87_signature(signature).is_err()
        {
            return false;
        }
        let expected = expand_sha384(
            b"cpr-mldsa87-mock-sig-v1:",
            public_key,
            ML_DSA_87_SIGNATURE_LEN,
            message,
        );
        ct_eq(&expected, signature)
    }
}
