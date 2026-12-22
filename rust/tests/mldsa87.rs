use std::fs;
use std::path::Path;

use continuity_receipt::mldsa87::{
    mldsa87_kid_from_pubkey, sign_mldsa87, validate_cosign_entries, validate_mldsa87_public_key,
    validate_mldsa87_seed, validate_mldsa87_signature, verify_mldsa87, CoSigEntry,
    DeterministicMockMlDsa87Provider, MlDsa87Error, ML_DSA_87_COSE_ALG, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use continuity_receipt::scitt::{
    verify_cose_sign1_statement, verify_cose_sign1_statement_with_provider,
};
use serde_json::Value;

fn pq_dir() -> &'static Path {
    Path::new("fixtures/vectors/pq")
}

#[test]
fn fips204_constants_and_length_validation() {
    assert_eq!(ML_DSA_87_COSE_ALG, -50);
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    assert_eq!(ML_DSA_87_SEED_LEN, 32);

    assert_eq!(
        validate_mldsa87_public_key(&vec![0u8; 2591]).unwrap_err(),
        MlDsa87Error::InvalidPublicKeyLength(2591)
    );
    assert_eq!(
        validate_mldsa87_signature(&vec![0u8; 4626]).unwrap_err(),
        MlDsa87Error::InvalidSignatureLength(4626)
    );
    assert_eq!(
        validate_mldsa87_seed(&vec![0u8; 31]).unwrap_err(),
        MlDsa87Error::InvalidSeedLength(31)
    );
}

#[test]
fn default_without_provider_fails_closed() {
    let pk = vec![1u8; ML_DSA_87_PUBLIC_KEY_LEN];
    let sig = vec![2u8; ML_DSA_87_SIGNATURE_LEN];
    let seed = vec![3u8; ML_DSA_87_SEED_LEN];
    assert_eq!(
        sign_mldsa87(None, &seed, b"msg").unwrap_err(),
        MlDsa87Error::ProviderNotConfigured
    );
    assert_eq!(
        verify_mldsa87(None, &pk, b"msg", &sig).unwrap_err(),
        MlDsa87Error::ProviderNotConfigured
    );
}

#[test]
fn pq_vector_corpus_parity() {
    let manifest_text = fs::read_to_string(pq_dir().join("manifest.json")).expect("read manifest");
    let manifest: Value = serde_json::from_str(&manifest_text).expect("parse manifest");
    let pk_file = manifest["public_key_file"].as_str().unwrap();
    let pk = fs::read(pq_dir().join(pk_file)).expect("read pubkey");
    assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(
        mldsa87_kid_from_pubkey(&pk).unwrap(),
        manifest["kid"].as_str().unwrap()
    );

    let provider = DeterministicMockMlDsa87Provider;
    for entry in manifest["vectors"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        let bytes = fs::read(pq_dir().join(file)).expect("read vector");

        let res_off = verify_cose_sign1_statement(&bytes, None, &[]);
        assert_eq!(
            res_off.valid,
            entry["expected_valid_without_provider"].as_bool().unwrap(),
            "{file}"
        );
        assert_eq!(res_off.alg.as_deref(), Some("ml-dsa-87"), "{file}");
        assert_eq!(res_off.cose_alg, Some(-50), "{file}");
        assert!(
            res_off
                .errors
                .contains(&entry["expected_error_without_provider"].as_str().unwrap().to_string()),
            "{file}: {:?}",
            res_off.errors
        );

        let res_on = verify_cose_sign1_statement_with_provider(
            &bytes,
            None,
            &[],
            Some(&provider),
            Some(&pk),
        );
        assert_eq!(
            res_on.valid,
            entry["expected_valid_with_provider"].as_bool().unwrap(),
            "{file}: {:?}",
            res_on.errors
        );
        if entry["expected_error_with_provider"].is_null() {
            assert!(res_on.errors.is_empty(), "{file}: {:?}", res_on.errors);
            assert_eq!(res_on.kid.as_deref(), manifest["kid"].as_str(), "{file}");
        } else {
            let expected_err = entry["expected_error_with_provider"].as_str().unwrap();
            assert!(
                res_on.errors.contains(&expected_err.to_string()),
                "{file}: expected {expected_err}, got {:?}",
                res_on.errors
            );
        }
    }
}

#[test]
fn hybrid_cosign_metadata_readiness() {
    let text = fs::read_to_string(pq_dir().join("05_mldsa87_cosign_metadata.json"))
        .expect("read cosign fixture");
    let doc: Value = serde_json::from_str(&text).expect("parse cosign fixture");
    let entries: Vec<CoSigEntry> = doc["sigs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| CoSigEntry {
            alg: item["alg"].as_str().unwrap().to_string(),
            key: item["key"].as_str().unwrap().to_string(),
            value: item["value"].as_str().unwrap().to_string(),
        })
        .collect();

    let summary = validate_cosign_entries(&entries);
    assert!(summary.valid, "{:?}", summary.errors);
    assert!(summary.is_hybrid);
    assert!(summary.has_pq);
    assert_eq!(summary.algs, vec!["ed25519", "ml-dsa-87"]);

    let mut dup = entries.clone();
    dup.push(entries[0].clone());
    let dup_summary = validate_cosign_entries(&dup);
    assert!(!dup_summary.valid);
    assert!(dup_summary
        .errors
        .iter()
        .any(|e| e.starts_with("duplicate_cosig:")));
}
