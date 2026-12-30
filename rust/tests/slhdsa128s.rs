use std::time::Instant;

use continuity_receipt::mldsa87::{
    keygen_mldsa87_from_seed, Fips204MlDsa87Signer, ML_DSA_87_COSE_ALG, ML_DSA_87_SEED_LEN,
};
use continuity_receipt::scitt::{
    emit_cose_sign1_statement_slhdsa128s, emit_f1_prime_scitt_bundle,
    verify_cose_sign1_statement, verify_cose_sign1_statement_slhdsa128s,
    verify_f1_prime_scitt_bundle, CoseStatementMetadata, MEDIA_TYPE_SIGNED_STATEMENT,
};
use continuity_receipt::slhdsa128s::{
    default_slhdsa128s_provider, derive_slhdsa128s_public_key, keygen_slhdsa128s,
    keygen_slhdsa128s_from_seed, sign_slhdsa128s, slhdsa128s_kid_from_pubkey,
    validate_slhdsa128s_public_key, validate_slhdsa128s_secret_key, validate_slhdsa128s_seed,
    validate_slhdsa128s_signature, verify_slhdsa128s, verify_slhdsa128s_bound,
    F1PrimeArchivalSeal, Fips205SlhDsa128sSigner, SlhDsa128sError, SlhDsa128sProvider,
    SLH_DSA_SHA2_128S_ALG_NAME, SLH_DSA_SHA2_128S_COSE_ALG, SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_128S_SECRET_KEY_LEN, SLH_DSA_SHA2_128S_SEED_LEN, SLH_DSA_SHA2_128S_SIGNATURE_LEN,
};

#[test]
fn fips205_constants_and_length_validation() {
    assert_eq!(SLH_DSA_SHA2_128S_COSE_ALG, -61);
    assert_eq!(SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN, 32);
    assert_eq!(SLH_DSA_SHA2_128S_SECRET_KEY_LEN, 64);
    assert_eq!(SLH_DSA_SHA2_128S_SIGNATURE_LEN, 7856);
    assert_eq!(SLH_DSA_SHA2_128S_SEED_LEN, 48);

    assert_eq!(
        validate_slhdsa128s_public_key(&[0u8; 31]).unwrap_err(),
        SlhDsa128sError::InvalidPublicKeyLength(31)
    );
    assert_eq!(
        validate_slhdsa128s_secret_key(&[0u8; 63]).unwrap_err(),
        SlhDsa128sError::InvalidSecretKeyLength(63)
    );
    assert_eq!(
        validate_slhdsa128s_signature(&[0u8; 7855]).unwrap_err(),
        SlhDsa128sError::InvalidSignatureLength(7855)
    );
    assert_eq!(
        validate_slhdsa128s_seed(&[0u8; 47]).unwrap_err(),
        SlhDsa128sError::InvalidSeedLength(47)
    );
}

#[test]
fn default_offline_fips205_sign_verify_and_fail_closed() {
    assert_eq!(default_slhdsa128s_provider().name(), "fips205-slh-dsa-sha2-128s");

    let (rand_pk, rand_sk) = keygen_slhdsa128s().expect("os rng keygen");
    assert_eq!(rand_pk.len(), SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN);
    assert_eq!(rand_sk.len(), SLH_DSA_SHA2_128S_SECRET_KEY_LEN);
    let signer = Fips205SlhDsa128sSigner::from_secret_key_bytes(&rand_sk).expect("from sk");
    let rand_sig = signer.sign(b"archival-msg").expect("sign");
    assert_eq!(rand_sig.len(), SLH_DSA_SHA2_128S_SIGNATURE_LEN);
    assert!(verify_slhdsa128s(None, &rand_pk, b"archival-msg", &rand_sig).expect("verify"));

    let seed = [7u8; SLH_DSA_SHA2_128S_SEED_LEN];
    let (pk, _sk) = keygen_slhdsa128s_from_seed(&seed).expect("seed keygen");
    assert_eq!(derive_slhdsa128s_public_key(&seed).unwrap(), pk);

    let sig = sign_slhdsa128s(None, &seed, b"archival-msg").expect("default offline sign");
    assert_eq!(sig.len(), SLH_DSA_SHA2_128S_SIGNATURE_LEN);
    assert!(verify_slhdsa128s(None, &pk, b"archival-msg", &sig).expect("default offline verify"));

    let kid = slhdsa128s_kid_from_pubkey(&pk).expect("kid");
    assert!(verify_slhdsa128s_bound(None, &kid, &pk, b"archival-msg", &sig).expect("bound verify"));
    assert_eq!(
        verify_slhdsa128s_bound(
            None,
            "urn:cpr:akp:slh-dsa-sha2-128s:sha384:mismatch",
            &pk,
            b"archival-msg",
            &sig
        )
        .unwrap_err(),
        SlhDsa128sError::AkpKidMismatch
    );

    // Tamper payload, signature, and public key -> fail closed
    assert!(!verify_slhdsa128s(None, &pk, b"archival-msG", &sig).expect("tamper payload"));
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(!verify_slhdsa128s(None, &pk, b"archival-msg", &bad_sig).expect("tamper sig"));
    let wrong_pk = [1u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN];
    assert!(!verify_slhdsa128s(None, &wrong_pk, b"archival-msg", &sig).expect("wrong pk"));
}

#[test]
fn f1_prime_archival_seal_roundtrip_and_tamper_rejection() {
    let hot_seed = [0x11u8; ML_DSA_87_SEED_LEN];
    let cold_seed = [0x22u8; SLH_DSA_SHA2_128S_SEED_LEN];
    let hot_signer = Fips204MlDsa87Signer::from_seed(&hot_seed).expect("hot signer");
    let cold_signer = Fips205SlhDsa128sSigner::from_seed(&cold_seed).expect("cold signer");
    let payload = br#"{"cpr":"0.6","gate":"c089-l2","seal":"f1-prime"}"#;

    let t0 = Instant::now();
    let seal = F1PrimeArchivalSeal::sign(payload, &hot_signer, &cold_signer).expect("f1p sign");
    let sign_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    assert!(seal.verify(payload).expect("f1p verify"));
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "F1PrimeArchivalSeal metrics: hot_sig={}B cold_sig={}B total_sig={}B sign_ms={:.2} verify_ms={:.2}",
        seal.hot_sig.len(),
        seal.cold_sig.len(),
        seal.hot_sig.len() + seal.cold_sig.len(),
        sign_ms,
        verify_ms
    );

    // Payload tamper rejected
    assert!(!seal.verify(b"tampered-payload").expect("payload tamper"));

    // Hot signature tamper rejected
    let mut bad_hot = seal.clone();
    bad_hot.hot_sig[10] ^= 0xff;
    assert!(!bad_hot.verify(payload).expect("hot sig tamper"));

    // Cold signature tamper rejected
    let mut bad_cold = seal.clone();
    bad_cold.cold_sig[100] ^= 0xff;
    assert!(!bad_cold.verify(payload).expect("cold sig tamper"));

    // Downgrade / alg substitution rejected
    let mut downgrade = seal.clone();
    downgrade.cold_cose_alg = ML_DSA_87_COSE_ALG;
    assert!(!downgrade.verify(payload).expect("alg downgrade"));
}

#[test]
fn scitt_slhdsa128s_and_f1_prime_bundle_roundtrip_and_tamper_rejection() {
    let hot_seed = [0x33u8; ML_DSA_87_SEED_LEN];
    let (hot_pk, _) = keygen_mldsa87_from_seed(&hot_seed).expect("hot keygen");
    let cold_seed = [0x44u8; SLH_DSA_SHA2_128S_SEED_LEN];
    let (cold_pk, _) = keygen_slhdsa128s_from_seed(&cold_seed).expect("cold keygen");
    let cold_kid = slhdsa128s_kid_from_pubkey(&cold_pk).expect("cold kid");

    let payload = br#"{"receipt_id":"cpr-f1p-001","status":"TRUSTED"}"#;
    let meta = CoseStatementMetadata {
        content_type: "application/json",
        sub: Some("urn:cpr:c089:l2"),
        iat: 1767128400,
        external_aad: b"c089-l2-aad",
    };

    // Standalone SLH-DSA-SHA2-128s COSE_Sign1 statement
    let cold_cose =
        emit_cose_sign1_statement_slhdsa128s(payload, &cold_seed, &cold_pk, None, &meta)
            .expect("emit slhdsa128s cose");

    // Without public key/provider, statement fails closed as algorithm_not_enabled
    let no_key_res = verify_cose_sign1_statement(&cold_cose, None, meta.external_aad);
    assert!(!no_key_res.valid);
    assert_eq!(
        no_key_res.errors,
        vec![format!("algorithm_not_enabled:{SLH_DSA_SHA2_128S_ALG_NAME}")]
    );

    let ok_res = verify_cose_sign1_statement_slhdsa128s(
        &cold_cose,
        Some(&cold_kid),
        meta.external_aad,
        None,
        Some(&cold_pk),
    );
    assert!(ok_res.valid, "errors={:?}", ok_res.errors);
    assert_eq!(ok_res.alg.as_deref(), Some(SLH_DSA_SHA2_128S_ALG_NAME));
    assert_eq!(ok_res.cose_alg, Some(SLH_DSA_SHA2_128S_COSE_ALG));

    // Wrong AAD fails closed
    let bad_aad_res = verify_cose_sign1_statement_slhdsa128s(
        &cold_cose,
        Some(&cold_kid),
        b"wrong-aad",
        None,
        Some(&cold_pk),
    );
    assert!(!bad_aad_res.valid);
    assert_eq!(bad_aad_res.errors, vec!["bad_signature".to_string()]);

    // Dual-layer F1' SCITT bundle (ML-DSA-87 hot statement + SLH-DSA-SHA2-128s archival seal)
    let bundle = emit_f1_prime_scitt_bundle(
        payload,
        &hot_seed,
        &hot_pk,
        &cold_seed,
        &cold_pk,
        &meta,
    )
    .expect("emit f1p scitt bundle");

    let bundle_res =
        verify_f1_prime_scitt_bundle(&bundle, &hot_pk, &cold_pk, meta.external_aad);
    assert!(bundle_res.valid, "errors={:?}", bundle_res.errors);
    assert_eq!(bundle_res.hot_result.cose_alg, Some(ML_DSA_87_COSE_ALG));
    assert_eq!(
        bundle_res.archival_result.cose_alg,
        Some(SLH_DSA_SHA2_128S_COSE_ALG)
    );
    assert_eq!(
        bundle_res.archival_result.content_type.as_deref(),
        Some(MEDIA_TYPE_SIGNED_STATEMENT)
    );

    // Tamper hot statement bytes -> both hot/digest check fail closed
    let mut tampered_bundle = bundle.clone();
    let last = tampered_bundle.statement_cose.len() - 1;
    tampered_bundle.statement_cose[last] ^= 0x01;
    let tampered_res =
        verify_f1_prime_scitt_bundle(&tampered_bundle, &hot_pk, &cold_pk, meta.external_aad);
    assert!(!tampered_res.valid);
    assert!(!tampered_res.errors.is_empty());
}
