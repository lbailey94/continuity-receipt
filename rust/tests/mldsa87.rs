use std::fs;
use std::path::Path;

use continuity_receipt::mldsa87::{
    default_mldsa87_provider, derive_mldsa87_public_key, keygen_mldsa87, keygen_mldsa87_from_seed,
    mldsa87_kid_from_pubkey, sign_mldsa87, validate_cosign_entries, validate_mldsa87_public_key,
    validate_mldsa87_secret_key, validate_mldsa87_seed, validate_mldsa87_signature, verify_mldsa87,
    verify_mldsa87_bound, CoSigEntry, DeterministicMockMlDsa87Provider, Fips204MlDsa87Signer,
    MlDsa87Error, MlDsa87Provider, ML_DSA_87_COSE_ALG, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SECRET_KEY_LEN, ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use continuity_receipt::scitt::{
    emit_cose_sign1_statement_mldsa87, verify_cose_sign1_statement,
    verify_cose_sign1_statement_with_provider, CoseStatementMetadata,
};
use serde_json::Value;

fn pq_dir() -> &'static Path {
    Path::new("fixtures/vectors/pq")
}

fn pq_fips204_dir() -> &'static Path {
    Path::new("fixtures/vectors/pq_fips204")
}

#[test]
fn fips204_constants_and_length_validation() {
    assert_eq!(ML_DSA_87_COSE_ALG, -50);
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
    assert_eq!(ML_DSA_87_SECRET_KEY_LEN, 4896);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    assert_eq!(ML_DSA_87_SEED_LEN, 32);

    assert_eq!(
        validate_mldsa87_public_key(&[0u8; 2591]).unwrap_err(),
        MlDsa87Error::InvalidPublicKeyLength(2591)
    );
    assert_eq!(
        validate_mldsa87_secret_key(&[0u8; 4895]).unwrap_err(),
        MlDsa87Error::InvalidSecretKeyLength(4895)
    );
    assert_eq!(
        validate_mldsa87_signature(&[0u8; 4626]).unwrap_err(),
        MlDsa87Error::InvalidSignatureLength(4626)
    );
    assert_eq!(
        validate_mldsa87_seed(&[0u8; 31]).unwrap_err(),
        MlDsa87Error::InvalidSeedLength(31)
    );
}

#[test]
fn default_offline_fips204_sign_verify_and_fail_closed() {
    assert_eq!(default_mldsa87_provider().name(), "fips204-ml-dsa-87");

    let (rand_pk, rand_sk) = keygen_mldsa87().expect("os rng keygen");
    assert_eq!(rand_pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(rand_sk.len(), ML_DSA_87_SECRET_KEY_LEN);
    let signer = Fips204MlDsa87Signer::from_secret_key_bytes(&rand_sk).expect("from sk");
    let rand_sig = signer.sign(b"msg").expect("sign");
    assert!(verify_mldsa87(None, &rand_pk, b"msg", &rand_sig).expect("verify"));

    let seed = [3u8; ML_DSA_87_SEED_LEN];
    let (pk, _sk) = keygen_mldsa87_from_seed(&seed).expect("seed keygen");
    assert_eq!(derive_mldsa87_public_key(&seed).unwrap(), pk);

    let sig = sign_mldsa87(None, &seed, b"msg").expect("default offline sign");
    assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
    assert!(verify_mldsa87(None, &pk, b"msg", &sig).expect("default offline verify"));

    let kid = mldsa87_kid_from_pubkey(&pk).expect("kid");
    assert!(verify_mldsa87_bound(None, &kid, &pk, b"msg", &sig).expect("bound verify"));
    assert_eq!(
        verify_mldsa87_bound(None, "urn:cpr:akp:ml-dsa-87:sha384:mismatch", &pk, b"msg", &sig)
            .unwrap_err(),
        MlDsa87Error::AkpKidMismatch
    );

    // Dummy/forged key and signature bytes fail closed
    let dummy_pk = [1u8; ML_DSA_87_PUBLIC_KEY_LEN];
    let dummy_sig = [2u8; ML_DSA_87_SIGNATURE_LEN];
    assert!(!verify_mldsa87(None, &dummy_pk, b"msg", &dummy_sig).expect("dummy fails closed"));
    assert!(!verify_mldsa87(None, &pk, b"tampered", &sig).expect("tampered msg fails closed"));
}

#[test]
fn cose_sign1_offline_fips204_roundtrip_and_tamper_rejection() {
    let seed = [0x2au8; ML_DSA_87_SEED_LEN];
    let pk = derive_mldsa87_public_key(&seed).expect("derive pk");
    let kid = mldsa87_kid_from_pubkey(&pk).expect("kid");
    let payload = br#"{"alg":"ml-dsa-87","cose_alg":-50,"offline":true}"#;
    let meta = CoseStatementMetadata {
        sub: Some("cpr-fips204-roundtrip"),
        iat: 1_766_500_000,
        ..Default::default()
    };

    let cose = emit_cose_sign1_statement_mldsa87(payload, &seed, &pk, None, &meta)
        .expect("emit cose_sign1");

    // Without pk or provider: preserved fail-closed contract
    let no_key = verify_cose_sign1_statement(&cose, None, &[]);
    assert!(!no_key.valid);
    assert!(no_key
        .errors
        .contains(&"algorithm_not_enabled:ml-dsa-87".to_string()));

    // With pk and provider=None: uses built-in offline Fips204MlDsa87Provider
    let ok = verify_cose_sign1_statement_with_provider(&cose, Some(&kid), &[], None, Some(&pk));
    assert!(ok.valid, "{:?}", ok.errors);
    assert_eq!(ok.alg.as_deref(), Some("ml-dsa-87"));
    assert_eq!(ok.cose_alg, Some(-50));
    assert_eq!(ok.kid.as_deref(), Some(kid.as_str()));
    assert!(ok.errors.is_empty());

    // Tampered signature byte inside COSE_Sign1 fails closed
    let mut tampered = cose.clone();
    let idx = tampered.len() - 100;
    tampered[idx] ^= 0x01;
    let bad_sig = verify_cose_sign1_statement_with_provider(&tampered, None, &[], None, Some(&pk));
    assert!(!bad_sig.valid);
    assert_eq!(bad_sig.errors, vec!["bad_signature".to_string()]);

    // Mismatched public key fails closed on AKP kid binding
    let other_pk = derive_mldsa87_public_key(&[0x7bu8; ML_DSA_87_SEED_LEN]).expect("other pk");
    let bad_pk =
        verify_cose_sign1_statement_with_provider(&cose, None, &[], None, Some(&other_pk));
    assert!(!bad_pk.valid);
    assert_eq!(bad_pk.errors, vec!["akp_kid_mismatch".to_string()]);
}

#[test]
fn fips204_golden_vector_corpus_parity() {
    let manifest_text =
        fs::read_to_string(pq_fips204_dir().join("manifest.json")).expect("read fips204 manifest");
    let manifest: Value = serde_json::from_str(&manifest_text).expect("parse fips204 manifest");
    let pk_file = manifest["public_key_file"].as_str().unwrap();
    let pk = fs::read(pq_fips204_dir().join(pk_file)).expect("read fips204 pubkey");
    assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(
        mldsa87_kid_from_pubkey(&pk).unwrap(),
        manifest["kid"].as_str().unwrap()
    );

    for entry in manifest["vectors"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        let bytes = fs::read(pq_fips204_dir().join(file)).expect("read fips204 vector");
        let res = verify_cose_sign1_statement_with_provider(&bytes, None, &[], None, Some(&pk));
        assert_eq!(
            res.valid,
            entry["expected_valid_fips204"].as_bool().unwrap(),
            "{file}: {:?}",
            res.errors
        );
        if entry["expected_error_fips204"].is_null() {
            assert!(res.errors.is_empty(), "{file}: {:?}", res.errors);
            assert_eq!(res.kid.as_deref(), manifest["kid"].as_str(), "{file}");
        } else {
            let expected_err = entry["expected_error_fips204"].as_str().unwrap();
            assert!(
                res.errors.contains(&expected_err.to_string()),
                "{file}: expected {expected_err}, got {:?}",
                res.errors
            );
        }
    }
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
