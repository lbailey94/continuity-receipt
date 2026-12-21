//! Tests for SCITT RFC 9943 & PQ Algorithm-ID Agility helpers (PR-2).

use continuity_receipt::canon::{
    hash_prefixed, sha256_prefixed, sha384_prefixed, sha512_prefixed, SUPPORTED_HASH_ALGS,
};
use continuity_receipt::didkey::{
    cose_id_to_sig_alg, sig_alg_cose_id, verify_with_alg, AlgDispatchError, ENABLED_SIG_ALGS,
    SUPPORTED_SIG_ALGS,
};

const MSG: &[u8] = b"continuity-receipt-pq-agility";
const EXPECTED_SHA256: &str =
    "sha256:b924fa44d666b68b162961558712411b5a8bcaa2e67e87533aaa2d1acb86360b";
const EXPECTED_SHA384: &str =
    "sha384:8bea4ba1a6347aca24890ccc4e908506e29267a0818a7127792d88796a0dfd24ff33a98ac4511c0dbfcf8a3c10509edb";
const EXPECTED_SHA512: &str =
    "sha512:9c4e31d599e847b6acef6b8d558b421f9f623d90c0e8fd16f01e6c14586304212876a3c673818395e0edf365d6a91da83448caeff3a4416ef74c5336558f8860";

#[test]
fn cose_alg_registry_matches_rfc9964() {
    assert_eq!(
        SUPPORTED_SIG_ALGS,
        &[
            ("ed25519", -8),
            ("ml-dsa-44", -48),
            ("ml-dsa-65", -49),
            ("ml-dsa-87", -50),
        ]
    );
    assert_eq!(ENABLED_SIG_ALGS, &["ed25519"]);
    assert_eq!(sig_alg_cose_id("ed25519"), Some(-8));
    assert_eq!(sig_alg_cose_id("ml-dsa-44"), Some(-48));
    assert_eq!(sig_alg_cose_id("ml-dsa-65"), Some(-49));
    assert_eq!(sig_alg_cose_id("ml-dsa-87"), Some(-50));
    assert_eq!(sig_alg_cose_id("rsa-2048"), None);

    assert_eq!(cose_id_to_sig_alg(-8), Some("ed25519"));
    assert_eq!(cose_id_to_sig_alg(-19), Some("ed25519"));
    assert_eq!(cose_id_to_sig_alg(-48), Some("ml-dsa-44"));
    assert_eq!(cose_id_to_sig_alg(-49), Some("ml-dsa-65"));
    assert_eq!(cose_id_to_sig_alg(-50), Some("ml-dsa-87"));
    assert_eq!(cose_id_to_sig_alg(-7), None);
}

#[test]
fn verify_with_alg_distinguishes_not_enabled_from_unknown() {
    for (alg, cose_id) in [("ml-dsa-44", -48), ("ml-dsa-65", -49), ("ml-dsa-87", -50)] {
        let err = verify_with_alg(alg, "did:key:invalid", MSG, "AAAA").unwrap_err();
        assert_eq!(
            err,
            AlgDispatchError::NotEnabled {
                alg: alg.to_string(),
                cose_id,
            }
        );
    }
    for bad in ["rsa-2048", "ML-DSA-87", ""] {
        let err = verify_with_alg(bad, "did:key:invalid", MSG, "AAAA").unwrap_err();
        assert_eq!(
            err,
            AlgDispatchError::Unknown {
                alg: bad.to_string(),
            }
        );
    }
    // Enabled ed25519 dispatches to the verifier and returns Ok(false) on invalid key/sig.
    assert_eq!(verify_with_alg("ed25519", "did:key:invalid", MSG, "AAAA"), Ok(false));
}

#[test]
fn hash_agility_matches_cross_runtime_vectors() {
    assert_eq!(SUPPORTED_HASH_ALGS, &["sha256", "sha384", "sha512"]);
    assert_eq!(sha256_prefixed(MSG), EXPECTED_SHA256);
    assert_eq!(sha384_prefixed(MSG), EXPECTED_SHA384);
    assert_eq!(sha512_prefixed(MSG), EXPECTED_SHA512);
    assert_eq!(hash_prefixed("sha256", MSG).unwrap(), EXPECTED_SHA256);
    assert_eq!(hash_prefixed("sha384", MSG).unwrap(), EXPECTED_SHA384);
    assert_eq!(hash_prefixed("sha512", MSG).unwrap(), EXPECTED_SHA512);
    assert!(hash_prefixed("md5", MSG).is_err());
}
