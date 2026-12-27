//! ML-DSA-87 (COSE alg -50 / NIST FIPS 204 / RFC 9964) signer/verifier adapter.
//!
//! Pure-Rust offline NIST FIPS 204 `ML-DSA-87` keygen/sign/verify via `fips204`
//! (`Fips204MlDsa87Provider` / `Fips204MlDsa87Signer`) as the default offline
//! provider, while preserving the pluggable [`MlDsa87Provider`] trait and
//! [`DeterministicMockMlDsa87Provider`] for test-only cross-runtime parity.

use std::collections::BTreeSet;
use std::fmt;

use fips204::ml_dsa_87;
use fips204::traits::{
    KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer,
    Verifier as Fips204Verifier,
};
use sha2::{Digest, Sha384};

use crate::didkey;

pub const ML_DSA_87_ALG_NAME: &str = "ml-dsa-87";
pub const ML_DSA_87_COSE_ALG: i64 = -50;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = ml_dsa_87::PK_LEN;
pub const ML_DSA_87_SECRET_KEY_LEN: usize = ml_dsa_87::SK_LEN;
pub const ML_DSA_87_SIGNATURE_LEN: usize = ml_dsa_87::SIG_LEN;
pub const ML_DSA_87_SEED_LEN: usize = 32;

const _: () = assert!(ML_DSA_87_PUBLIC_KEY_LEN == 2592);
const _: () = assert!(ML_DSA_87_SECRET_KEY_LEN == 4896);
const _: () = assert!(ML_DSA_87_SIGNATURE_LEN == 4627);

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
    InvalidSecretKeyLength(usize),
    InvalidSignatureLength(usize),
    InvalidSeedLength(usize),
    InvalidPublicKey(String),
    InvalidSecretKey(String),
    KeygenError(String),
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
            Self::InvalidSecretKeyLength(len) => write!(f, "invalid_secret_key_length:{len}"),
            Self::InvalidSignatureLength(len) => write!(f, "invalid_signature_length:{len}"),
            Self::InvalidSeedLength(len) => write!(f, "invalid_seed_length:{len}"),
            Self::InvalidPublicKey(msg) => write!(f, "invalid_public_key:{msg}"),
            Self::InvalidSecretKey(msg) => write!(f, "invalid_secret_key:{msg}"),
            Self::KeygenError(msg) => write!(f, "keygen_error:{msg}"),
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

pub fn validate_mldsa87_secret_key(secret_key: &[u8]) -> Result<&[u8], MlDsa87Error> {
    if secret_key.len() != ML_DSA_87_SECRET_KEY_LEN {
        return Err(MlDsa87Error::InvalidSecretKeyLength(secret_key.len()));
    }
    Ok(secret_key)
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

/// Offline NIST FIPS 204 `ML-DSA-87` keypair signer backed by `fips204`.
pub struct Fips204MlDsa87Signer {
    pk: ml_dsa_87::PublicKey,
    sk: ml_dsa_87::PrivateKey,
}

impl Fips204MlDsa87Signer {
    /// Generate a fresh ML-DSA-87 keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, MlDsa87Error> {
        let (pk, sk) =
            ml_dsa_87::try_keygen().map_err(|e| MlDsa87Error::KeygenError(e.to_string()))?;
        Ok(Self { pk, sk })
    }

    /// Deterministically derive an ML-DSA-87 keypair from a 32-byte FIPS 204 `xi` seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsa87Error> {
        let raw_seed = validate_mldsa87_seed(seed)?;
        let seed_arr: [u8; ML_DSA_87_SEED_LEN] = raw_seed
            .try_into()
            .map_err(|_| MlDsa87Error::InvalidSeedLength(raw_seed.len()))?;
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed_arr);
        Ok(Self { pk, sk })
    }

    /// Deserialize a validated FIPS 204 ML-DSA-87 secret key and recover its public key.
    pub fn from_secret_key_bytes(secret_key: &[u8]) -> Result<Self, MlDsa87Error> {
        let raw_sk = validate_mldsa87_secret_key(secret_key)?;
        let sk_arr: [u8; ML_DSA_87_SECRET_KEY_LEN] = raw_sk
            .try_into()
            .map_err(|_| MlDsa87Error::InvalidSecretKeyLength(raw_sk.len()))?;
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| MlDsa87Error::InvalidSecretKey(e.to_string()))?;
        let pk = sk.get_public_key();
        Ok(Self { pk, sk })
    }

    /// Serialize the 2592-byte FIPS 204 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pk.clone().into_bytes().to_vec()
    }

    /// Serialize the 4896-byte FIPS 204 secret key.
    #[must_use]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        self.sk.clone().into_bytes().to_vec()
    }

    /// Return the canonical SHA-384 AKP key identifier (`urn:cpr:akp:ml-dsa-87:sha384:...`).
    #[must_use]
    pub fn kid(&self) -> String {
        let pk_bytes = self.pk.clone().into_bytes();
        let digest = Sha384::digest(pk_bytes);
        format!("{ML_DSA_87_KID_PREFIX}{}", hex_lower(&digest))
    }

    /// Sign `message` with empty context using hedged FIPS 204 ML-DSA-87.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        self.sign_with_context(message, &[])
    }

    /// Sign `message` with explicit context string `ctx` (<= 255 bytes).
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        let sig = self
            .sk
            .try_sign(message, ctx)
            .map_err(|e| MlDsa87Error::SignError(e.to_string()))?;
        Ok(sig.to_vec())
    }

    /// Deterministically sign `message` with a 32-byte FIPS 204 `rnd` seed and context `ctx`.
    pub fn sign_deterministic(
        &self,
        signing_rnd: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, MlDsa87Error> {
        let sig = self
            .sk
            .try_sign_with_seed(signing_rnd, message, ctx)
            .map_err(|e| MlDsa87Error::SignError(e.to_string()))?;
        Ok(sig.to_vec())
    }

    /// Verify a signature against this signer's public key with empty context.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig_arr) = <[u8; ML_DSA_87_SIGNATURE_LEN]>::try_from(signature) else {
            return false;
        };
        self.pk.verify(message, &sig_arr, &[])
    }
}

/// Built-in offline NIST FIPS 204 ML-DSA-87 provider (`fips204`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Fips204MlDsa87Provider;

impl Fips204MlDsa87Provider {
    /// Generate a fresh `(public_key, secret_key)` pair via the OS CSPRNG.
    pub fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>), MlDsa87Error> {
        let signer = Fips204MlDsa87Signer::generate()?;
        Ok((signer.public_key_bytes(), signer.secret_key_bytes()))
    }

    /// Deterministically derive `(public_key, secret_key)` from a 32-byte seed.
    pub fn keygen_from_seed(&self, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MlDsa87Error> {
        let signer = Fips204MlDsa87Signer::from_seed(seed)?;
        Ok((signer.public_key_bytes(), signer.secret_key_bytes()))
    }

    /// Deterministically derive the 2592-byte public key from a 32-byte seed.
    pub fn derive_public_key(&self, seed: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        let signer = Fips204MlDsa87Signer::from_seed(seed)?;
        Ok(signer.public_key_bytes())
    }

    /// Sign `message` directly with a serialized 4896-byte FIPS 204 secret key.
    pub fn sign_with_secret_key(
        &self,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, MlDsa87Error> {
        let signer = Fips204MlDsa87Signer::from_secret_key_bytes(secret_key)?;
        signer.sign(message)
    }
}

impl MlDsa87Provider for Fips204MlDsa87Provider {
    fn name(&self) -> &str {
        "fips204-ml-dsa-87"
    }

    fn sign(&self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
        let signer = Fips204MlDsa87Signer::from_seed(seed)?;
        signer.sign(message)
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(pk_arr) = <[u8; ML_DSA_87_PUBLIC_KEY_LEN]>::try_from(public_key) else {
            return false;
        };
        let Ok(sig_arr) = <[u8; ML_DSA_87_SIGNATURE_LEN]>::try_from(signature) else {
            return false;
        };
        let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        pk.verify(message, &sig_arr, &[])
    }
}

/// Return the default offline NIST FIPS 204 ML-DSA-87 provider.
#[must_use]
pub fn default_mldsa87_provider() -> &'static Fips204MlDsa87Provider {
    &Fips204MlDsa87Provider
}

/// Generate a fresh offline ML-DSA-87 `(public_key, secret_key)` pair via FIPS 204.
pub fn keygen_mldsa87() -> Result<(Vec<u8>, Vec<u8>), MlDsa87Error> {
    Fips204MlDsa87Provider.keygen()
}

/// Deterministically generate an offline ML-DSA-87 `(public_key, secret_key)` pair from a 32-byte seed.
pub fn keygen_mldsa87_from_seed(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MlDsa87Error> {
    Fips204MlDsa87Provider.keygen_from_seed(seed)
}

/// Deterministically derive an offline ML-DSA-87 public key from a 32-byte seed.
pub fn derive_mldsa87_public_key(seed: &[u8]) -> Result<Vec<u8>, MlDsa87Error> {
    Fips204MlDsa87Provider.derive_public_key(seed)
}

pub fn sign_mldsa87(
    provider: Option<&dyn MlDsa87Provider>,
    seed: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, MlDsa87Error> {
    let raw_seed = validate_mldsa87_seed(seed)?;
    let active: &dyn MlDsa87Provider = provider.unwrap_or(&Fips204MlDsa87Provider);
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
    let active: &dyn MlDsa87Provider = provider.unwrap_or(&Fips204MlDsa87Provider);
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
    let active: &dyn MlDsa87Provider = provider.unwrap_or(&Fips204MlDsa87Provider);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips204_default_provider_keygen_sign_verify_roundtrip() {
        let (pk, sk) = keygen_mldsa87().expect("os rng keygen");
        assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        assert_eq!(sk.len(), ML_DSA_87_SECRET_KEY_LEN);

        let signer = Fips204MlDsa87Signer::from_secret_key_bytes(&sk).expect("sk roundtrip");
        assert_eq!(signer.public_key_bytes(), pk);

        let msg = b"continuity-receipt-fips204-unit-test";
        let sig = signer.sign(msg).expect("sign");
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert!(signer.verify(msg, &sig));
        assert!(verify_mldsa87(None, &pk, msg, &sig).expect("default verify"));

        let kid = signer.kid();
        assert_eq!(kid, mldsa87_kid_from_pubkey(&pk).expect("kid"));
        assert!(verify_mldsa87_bound(None, &kid, &pk, msg, &sig).expect("bound verify"));

        // 1-bit tamper on message and signature must fail closed
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(!verify_mldsa87(None, &pk, &bad_msg, &sig).expect("tamper msg"));

        let mut bad_sig = sig.clone();
        bad_sig[100] ^= 0x01;
        assert!(!verify_mldsa87(None, &pk, msg, &bad_sig).expect("tamper sig"));
        assert!(!verify_mldsa87_bound(None, &kid, &pk, msg, &bad_sig).expect("bound tamper sig"));
    }

    #[test]
    fn fips204_seed_sign_and_error_handling() {
        let seed = [0x42u8; ML_DSA_87_SEED_LEN];
        let (pk1, sk1) = keygen_mldsa87_from_seed(&seed).expect("seed keygen 1");
        let (pk2, sk2) = keygen_mldsa87_from_seed(&seed).expect("seed keygen 2");
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);
        assert_eq!(derive_mldsa87_public_key(&seed).expect("derive pk"), pk1);

        let msg = b"seed-based-signing";
        let sig = sign_mldsa87(None, &seed, msg).expect("default sign_mldsa87");
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert!(verify_mldsa87(None, &pk1, msg, &sig).expect("verify"));

        // Wrong key fails closed
        let other_pk = derive_mldsa87_public_key(&[0x99u8; ML_DSA_87_SEED_LEN]).expect("other pk");
        assert!(!verify_mldsa87(None, &other_pk, msg, &sig).expect("wrong pk"));

        // Invalid lengths return structured errors
        assert_eq!(
            validate_mldsa87_secret_key(&[0u8; 10]).unwrap_err(),
            MlDsa87Error::InvalidSecretKeyLength(10)
        );
        assert_eq!(
            sign_mldsa87(None, &[0u8; 31], msg).unwrap_err(),
            MlDsa87Error::InvalidSeedLength(31)
        );
        assert_eq!(
            verify_mldsa87_bound(None, "urn:cpr:akp:ml-dsa-87:sha384:wrong", &pk1, msg, &sig)
                .unwrap_err(),
            MlDsa87Error::AkpKidMismatch
        );
    }

    #[test]
    fn fips204_context_and_deterministic_signing() {
        let signer = Fips204MlDsa87Signer::from_seed(&[0x17u8; 32]).expect("from_seed");
        let msg = b"cose-context-test";
        let sig1 = signer.sign_deterministic(&[0u8; 32], msg, &[]).expect("det 1");
        let sig2 = signer.sign_deterministic(&[0u8; 32], msg, &[]).expect("det 2");
        assert_eq!(sig1, sig2);
        assert!(signer.verify(msg, &sig1));

        // Context > 255 bytes must return SignError cleanly
        let long_ctx = [0u8; 256];
        assert!(matches!(
            signer.sign_with_context(msg, &long_ctx),
            Err(MlDsa87Error::SignError(_))
        ));
    }
}
