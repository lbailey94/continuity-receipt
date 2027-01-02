//! SLH-DSA-SHA2-128s (COSE alg -61 / NIST FIPS 205) archival signer/verifier adapter
//! and F1' dual-layer (`ML-DSA-87` hot + `SLH-DSA-SHA2-128s` cold archival) seal.
//!
//! Pure-Rust offline NIST FIPS 205 `SLH-DSA-SHA2-128s` keygen/sign/verify via `fips205`
//! (`Fips205SlhDsa128sProvider` / `Fips205SlhDsa128sSigner`) paired with `Fips204MlDsa87Signer`
//! for anti-downgrade, stateless hash-based archival sealing.

use std::fmt;

use fips205::slh_dsa_sha2_128s;
use fips205::traits::{
    KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer,
    Verifier as Fips205Verifier,
};
use sha2::{Digest, Sha384};

use crate::mldsa87::{
    mldsa87_kid_from_pubkey, verify_mldsa87_bound, Fips204MlDsa87Signer, MlDsa87Error,
    ML_DSA_87_ALG_NAME, ML_DSA_87_COSE_ALG,
};

pub const SLH_DSA_SHA2_128S_ALG_NAME: &str = "slh-dsa-sha2-128s";
/// Provisional IANA COSE algorithm ID per IETF `draft-ietf-cose-sphincs-plus`.
///
/// Audit note (Wave 3): early draft revisions (`<= -10/-11`) proposed `-51`, whereas later
/// `draft-ietf-cose-sphincs-plus` revisions moved `SLH-DSA-SHA2-128s` to `-61` (`-62` for
/// `SLH-DSA-SHAKE-128s`) to avoid registry collisions. Do NOT regress `-61` to `-51`.
pub const SLH_DSA_SHA2_128S_COSE_ALG: i64 = -61;
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN: usize = slh_dsa_sha2_128s::PK_LEN;
pub const SLH_DSA_SHA2_128S_SECRET_KEY_LEN: usize = slh_dsa_sha2_128s::SK_LEN;
pub const SLH_DSA_SHA2_128S_SIGNATURE_LEN: usize = slh_dsa_sha2_128s::SIG_LEN;
/// Deterministic keygen seed length: `sk_seed (16 B) || sk_prf (16 B) || pk_seed (16 B)`.
pub const SLH_DSA_SHA2_128S_SEED_LEN: usize = 48;

const _: () = assert!(SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN == 32);
const _: () = assert!(SLH_DSA_SHA2_128S_SECRET_KEY_LEN == 64);
const _: () = assert!(SLH_DSA_SHA2_128S_SIGNATURE_LEN == 7856);

pub const SLH_DSA_SHA2_128S_KID_PREFIX: &str = "urn:cpr:akp:slh-dsa-sha2-128s:sha384:";
pub const F1_PRIME_ARCHIVAL_DOMAIN: &[u8] = b"CPR-F1P-ARCHIVAL-V1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlhDsa128sError {
    InvalidPublicKeyLength(usize),
    InvalidSecretKeyLength(usize),
    InvalidSignatureLength(usize),
    InvalidSeedLength(usize),
    InvalidPublicKey(String),
    InvalidSecretKey(String),
    KeygenError(String),
    AkpKidMismatch,
    SignError(String),
    HotLayerError(String),
}

impl fmt::Display for SlhDsa128sError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKeyLength(len) => write!(f, "invalid_public_key_length:{len}"),
            Self::InvalidSecretKeyLength(len) => write!(f, "invalid_secret_key_length:{len}"),
            Self::InvalidSignatureLength(len) => write!(f, "invalid_signature_length:{len}"),
            Self::InvalidSeedLength(len) => write!(f, "invalid_seed_length:{len}"),
            Self::InvalidPublicKey(msg) => write!(f, "invalid_public_key:{msg}"),
            Self::InvalidSecretKey(msg) => write!(f, "invalid_secret_key:{msg}"),
            Self::KeygenError(msg) => write!(f, "keygen_error:{msg}"),
            Self::AkpKidMismatch => write!(f, "akp_kid_mismatch"),
            Self::SignError(msg) => write!(f, "sign_error:{msg}"),
            Self::HotLayerError(msg) => write!(f, "hot_layer_error:{msg}"),
        }
    }
}

impl std::error::Error for SlhDsa128sError {}

impl From<MlDsa87Error> for SlhDsa128sError {
    fn from(err: MlDsa87Error) -> Self {
        Self::HotLayerError(err.to_string())
    }
}

/// Pluggable signer/verifier trait for SLH-DSA-SHA2-128s (FIPS 205).
pub trait SlhDsa128sProvider {
    fn name(&self) -> &str;
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
    fn sign(&self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, SlhDsa128sError>;
}

pub fn validate_slhdsa128s_public_key(public_key: &[u8]) -> Result<&[u8], SlhDsa128sError> {
    if public_key.len() != SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN {
        return Err(SlhDsa128sError::InvalidPublicKeyLength(public_key.len()));
    }
    Ok(public_key)
}

pub fn validate_slhdsa128s_secret_key(secret_key: &[u8]) -> Result<&[u8], SlhDsa128sError> {
    if secret_key.len() != SLH_DSA_SHA2_128S_SECRET_KEY_LEN {
        return Err(SlhDsa128sError::InvalidSecretKeyLength(secret_key.len()));
    }
    Ok(secret_key)
}

pub fn validate_slhdsa128s_signature(signature: &[u8]) -> Result<&[u8], SlhDsa128sError> {
    if signature.len() != SLH_DSA_SHA2_128S_SIGNATURE_LEN {
        return Err(SlhDsa128sError::InvalidSignatureLength(signature.len()));
    }
    Ok(signature)
}

pub fn validate_slhdsa128s_seed(seed: &[u8]) -> Result<&[u8], SlhDsa128sError> {
    if seed.len() != SLH_DSA_SHA2_128S_SEED_LEN {
        return Err(SlhDsa128sError::InvalidSeedLength(seed.len()));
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

/// Compute canonical SHA-384 AKP key-binding identifier for an SLH-DSA-SHA2-128s public key.
pub fn slhdsa128s_kid_from_pubkey(public_key: &[u8]) -> Result<String, SlhDsa128sError> {
    let pk = validate_slhdsa128s_public_key(public_key)?;
    let digest = Sha384::digest(pk);
    Ok(format!("{SLH_DSA_SHA2_128S_KID_PREFIX}{}", hex_lower(&digest)))
}

/// Offline NIST FIPS 205 `SLH-DSA-SHA2-128s` keypair signer backed by `fips205`.
pub struct Fips205SlhDsa128sSigner {
    pk: slh_dsa_sha2_128s::PublicKey,
    sk: slh_dsa_sha2_128s::PrivateKey,
}

impl Fips205SlhDsa128sSigner {
    /// Generate a fresh SLH-DSA-SHA2-128s keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, SlhDsa128sError> {
        let (pk, sk) =
            slh_dsa_sha2_128s::try_keygen().map_err(|e| SlhDsa128sError::KeygenError(e.to_string()))?;
        Ok(Self { pk, sk })
    }

    /// Deterministically derive an SLH-DSA-SHA2-128s keypair from a 48-byte seed
    /// (`sk_seed[16] || sk_prf[16] || pk_seed[16]`).
    pub fn from_seed(seed: &[u8]) -> Result<Self, SlhDsa128sError> {
        let raw_seed = validate_slhdsa128s_seed(seed)?;
        let sk_seed: [u8; 16] = raw_seed[0..16]
            .try_into()
            .map_err(|_| SlhDsa128sError::InvalidSeedLength(raw_seed.len()))?;
        let sk_prf: [u8; 16] = raw_seed[16..32]
            .try_into()
            .map_err(|_| SlhDsa128sError::InvalidSeedLength(raw_seed.len()))?;
        let pk_seed: [u8; 16] = raw_seed[32..48]
            .try_into()
            .map_err(|_| SlhDsa128sError::InvalidSeedLength(raw_seed.len()))?;
        let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        Ok(Self { pk, sk })
    }

    /// Deserialize a validated FIPS 205 SLH-DSA-SHA2-128s secret key and recover its public key.
    pub fn from_secret_key_bytes(secret_key: &[u8]) -> Result<Self, SlhDsa128sError> {
        let raw_sk = validate_slhdsa128s_secret_key(secret_key)?;
        let sk_arr: [u8; SLH_DSA_SHA2_128S_SECRET_KEY_LEN] = raw_sk
            .try_into()
            .map_err(|_| SlhDsa128sError::InvalidSecretKeyLength(raw_sk.len()))?;
        let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| SlhDsa128sError::InvalidSecretKey(e.to_string()))?;
        let pk = sk.get_public_key();
        Ok(Self { pk, sk })
    }

    /// Serialize the 32-byte FIPS 205 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pk.clone().into_bytes().to_vec()
    }

    /// Serialize the 64-byte FIPS 205 secret key.
    #[must_use]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        self.sk.clone().into_bytes().to_vec()
    }

    /// Return the canonical SHA-384 AKP key identifier (`urn:cpr:akp:slh-dsa-sha2-128s:sha384:...`).
    #[must_use]
    pub fn kid(&self) -> String {
        let pk_bytes = self.pk.clone().into_bytes();
        let digest = Sha384::digest(pk_bytes);
        format!("{SLH_DSA_SHA2_128S_KID_PREFIX}{}", hex_lower(&digest))
    }

    /// Sign `message` with empty context using hedged FIPS 205 SLH-DSA-SHA2-128s.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SlhDsa128sError> {
        self.sign_with_context(message, &[], true)
    }

    /// Sign `message` with explicit context string `ctx` (<= 255 bytes).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        ctx: &[u8],
        hedged: bool,
    ) -> Result<Vec<u8>, SlhDsa128sError> {
        let sig = self
            .sk
            .try_sign(message, ctx, hedged)
            .map_err(|e| SlhDsa128sError::SignError(e.to_string()))?;
        Ok(sig.to_vec())
    }

    /// Verify a signature against this signer's public key with empty context.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig_arr) = <[u8; SLH_DSA_SHA2_128S_SIGNATURE_LEN]>::try_from(signature) else {
            return false;
        };
        self.pk.verify(message, &sig_arr, &[])
    }
}

/// Built-in offline NIST FIPS 205 SLH-DSA-SHA2-128s provider (`fips205`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Fips205SlhDsa128sProvider;

impl Fips205SlhDsa128sProvider {
    pub fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>), SlhDsa128sError> {
        let signer = Fips205SlhDsa128sSigner::generate()?;
        Ok((signer.public_key_bytes(), signer.secret_key_bytes()))
    }

    pub fn keygen_from_seed(&self, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SlhDsa128sError> {
        let signer = Fips205SlhDsa128sSigner::from_seed(seed)?;
        Ok((signer.public_key_bytes(), signer.secret_key_bytes()))
    }

    pub fn derive_public_key(&self, seed: &[u8]) -> Result<Vec<u8>, SlhDsa128sError> {
        let signer = Fips205SlhDsa128sSigner::from_seed(seed)?;
        Ok(signer.public_key_bytes())
    }

    pub fn sign_with_secret_key(
        &self,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, SlhDsa128sError> {
        let signer = Fips205SlhDsa128sSigner::from_secret_key_bytes(secret_key)?;
        signer.sign(message)
    }
}

impl SlhDsa128sProvider for Fips205SlhDsa128sProvider {
    fn name(&self) -> &str {
        "fips205-slh-dsa-sha2-128s"
    }

    fn sign(&self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, SlhDsa128sError> {
        let signer = Fips205SlhDsa128sSigner::from_seed(seed)?;
        signer.sign_with_context(message, &[], false)
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(pk_arr) = <[u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN]>::try_from(public_key) else {
            return false;
        };
        let Ok(sig_arr) = <[u8; SLH_DSA_SHA2_128S_SIGNATURE_LEN]>::try_from(signature) else {
            return false;
        };
        let Ok(pk) = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        pk.verify(message, &sig_arr, &[])
    }
}

#[must_use]
pub fn default_slhdsa128s_provider() -> &'static Fips205SlhDsa128sProvider {
    &Fips205SlhDsa128sProvider
}

pub fn keygen_slhdsa128s() -> Result<(Vec<u8>, Vec<u8>), SlhDsa128sError> {
    Fips205SlhDsa128sProvider.keygen()
}

pub fn keygen_slhdsa128s_from_seed(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SlhDsa128sError> {
    Fips205SlhDsa128sProvider.keygen_from_seed(seed)
}

pub fn derive_slhdsa128s_public_key(seed: &[u8]) -> Result<Vec<u8>, SlhDsa128sError> {
    Fips205SlhDsa128sProvider.derive_public_key(seed)
}

pub fn sign_slhdsa128s(
    provider: Option<&dyn SlhDsa128sProvider>,
    seed: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, SlhDsa128sError> {
    let raw_seed = validate_slhdsa128s_seed(seed)?;
    let active: &dyn SlhDsa128sProvider = provider.unwrap_or(&Fips205SlhDsa128sProvider);
    let sig = active.sign(raw_seed, message)?;
    validate_slhdsa128s_signature(&sig)?;
    Ok(sig)
}

pub fn verify_slhdsa128s(
    provider: Option<&dyn SlhDsa128sProvider>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SlhDsa128sError> {
    let active: &dyn SlhDsa128sProvider = provider.unwrap_or(&Fips205SlhDsa128sProvider);
    if validate_slhdsa128s_public_key(public_key).is_err()
        || validate_slhdsa128s_signature(signature).is_err()
    {
        return Ok(false);
    }
    Ok(active.verify(public_key, message, signature))
}

pub fn verify_slhdsa128s_bound(
    provider: Option<&dyn SlhDsa128sProvider>,
    expected_kid: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SlhDsa128sError> {
    let active: &dyn SlhDsa128sProvider = provider.unwrap_or(&Fips205SlhDsa128sProvider);
    let pk = validate_slhdsa128s_public_key(public_key)?;
    let sig = validate_slhdsa128s_signature(signature)?;
    let derived_kid = slhdsa128s_kid_from_pubkey(pk)?;
    if expected_kid != derived_kid {
        return Err(SlhDsa128sError::AkpKidMismatch);
    }
    Ok(active.verify(pk, message, sig))
}

/// Domain-separated transcript binding `ML-DSA-87` (hot) and `SLH-DSA-SHA2-128s` (cold archival)
/// over `SHA-384(payload)` to prevent cross-profile or downgrade substitution.
#[must_use]
pub fn build_f1_prime_archival_transcript(payload: &[u8]) -> ([u8; 48], Vec<u8>) {
    let sha384: [u8; 48] = Sha384::digest(payload).into();
    let mut transcript = Vec::with_capacity(F1_PRIME_ARCHIVAL_DOMAIN.len() + 48);
    transcript.extend_from_slice(F1_PRIME_ARCHIVAL_DOMAIN);
    transcript.extend_from_slice(&sha384);
    (sha384, transcript)
}

/// Dual-layer F1' PQC archival seal: hot `ML-DSA-87` (COSE `-50`) + cold `SLH-DSA-SHA2-128s` (COSE `-61`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F1PrimeArchivalSeal {
    pub payload_sha384: [u8; 48],
    pub hot_alg: String,
    pub hot_cose_alg: i64,
    pub hot_kid: String,
    pub hot_pubkey: Vec<u8>,
    pub hot_sig: Vec<u8>,
    pub cold_alg: String,
    pub cold_cose_alg: i64,
    pub cold_kid: String,
    pub cold_pubkey: Vec<u8>,
    pub cold_sig: Vec<u8>,
}

impl F1PrimeArchivalSeal {
    /// Sign `payload` with BOTH `ML-DSA-87` (hot) and `SLH-DSA-SHA2-128s` (cold archival).
    pub fn sign(
        payload: &[u8],
        hot_signer: &Fips204MlDsa87Signer,
        cold_signer: &Fips205SlhDsa128sSigner,
    ) -> Result<Self, SlhDsa128sError> {
        let (payload_sha384, transcript) = build_f1_prime_archival_transcript(payload);
        let hot_sig = hot_signer.sign(&transcript)?;
        let cold_sig = cold_signer.sign(&transcript)?;
        Ok(Self {
            payload_sha384,
            hot_alg: ML_DSA_87_ALG_NAME.to_string(),
            hot_cose_alg: ML_DSA_87_COSE_ALG,
            hot_kid: hot_signer.kid(),
            hot_pubkey: hot_signer.public_key_bytes(),
            hot_sig,
            cold_alg: SLH_DSA_SHA2_128S_ALG_NAME.to_string(),
            cold_cose_alg: SLH_DSA_SHA2_128S_COSE_ALG,
            cold_kid: cold_signer.kid(),
            cold_pubkey: cold_signer.public_key_bytes(),
            cold_sig,
        })
    }

    /// Fail-closed verification: BOTH `ML-DSA-87` AND `SLH-DSA-SHA2-128s` must verify over
    /// the domain-separated `SHA-384(payload)` transcript, with exact AKP `kid` and alg checks.
    pub fn verify(&self, payload: &[u8]) -> Result<bool, SlhDsa128sError> {
        if self.hot_alg != ML_DSA_87_ALG_NAME || self.hot_cose_alg != ML_DSA_87_COSE_ALG {
            return Ok(false);
        }
        if self.cold_alg != SLH_DSA_SHA2_128S_ALG_NAME
            || self.cold_cose_alg != SLH_DSA_SHA2_128S_COSE_ALG
        {
            return Ok(false);
        }
        let (computed_sha384, transcript) = build_f1_prime_archival_transcript(payload);
        if computed_sha384 != self.payload_sha384 {
            return Ok(false);
        }
        if mldsa87_kid_from_pubkey(&self.hot_pubkey)? != self.hot_kid {
            return Err(SlhDsa128sError::HotLayerError("akp_kid_mismatch".to_string()));
        }
        if slhdsa128s_kid_from_pubkey(&self.cold_pubkey)? != self.cold_kid {
            return Err(SlhDsa128sError::AkpKidMismatch);
        }
        let hot_ok = verify_mldsa87_bound(
            None,
            &self.hot_kid,
            &self.hot_pubkey,
            &transcript,
            &self.hot_sig,
        )?;
        let cold_ok = verify_slhdsa128s_bound(
            None,
            &self.cold_kid,
            &self.cold_pubkey,
            &transcript,
            &self.cold_sig,
        )?;
        Ok(hot_ok && cold_ok)
    }
}
