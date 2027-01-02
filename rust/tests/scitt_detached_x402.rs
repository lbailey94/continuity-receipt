use std::time::Instant;

use continuity_receipt::mldsa87::keygen_mldsa87_from_seed;
use continuity_receipt::scitt::{
    cbor_decode_strict_cde, cbor_encode, emit_f1_prime_detached_scitt_bundle,
    validate_x402_tx_hash_hex, verify_f1_prime_detached_scitt_bundle, CborValue, NonceReplayGuard,
    X402SettlementBinding, MEDIA_TYPE_JSON, X402_SCITT_DOMAIN_SEP,
};
use continuity_receipt::slhdsa128s::{
    keygen_slhdsa128s_from_seed, SLH_DSA_SHA2_128S_COSE_ALG,
};

const ALLOWLISTED_USDC_BASE: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

fn sample_binding(nonce_byte: u8) -> X402SettlementBinding {
    let tx_hex = "0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let tx_hash = validate_x402_tx_hash_hex(tx_hex, true).expect("verified tx hash");
    X402SettlementBinding {
        domain_sep: X402_SCITT_DOMAIN_SEP.to_string(),
        x402_network: "eip155:8453".to_string(),
        x402_asset: ALLOWLISTED_USDC_BASE.to_string(),
        x402_tx_hash: tx_hash,
        tx_hash_verified: true,
        payer: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        pay_to: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        value: 25_000,
        valid_after: 1_700_000_000,
        valid_before: 1_700_003_600,
        nonce: [nonce_byte; 32],
        payment_response_present: true,
    }
}

#[test]
fn slh_dsa_cose_alg_stays_minus_61() {
    assert_eq!(SLH_DSA_SHA2_128S_COSE_ALG, -61);
}

#[test]
fn cde_strict_decoder_rejects_duplicate_keys_non_shortest_int_and_untagged() {
    // 1. Duplicate CBOR map key: {1: 2, 1: 3} -> a2 01 02 01 03
    let dup_map = [0xa2u8, 0x01, 0x02, 0x01, 0x03];
    assert!(cbor_decode_strict_cde(&dup_map).is_err());

    // 2. Non-shortest integer encoding: 1 encoded as 0x18 0x01
    let non_shortest = [0x18u8, 0x01];
    assert!(cbor_decode_strict_cde(&non_shortest).is_err());

    // 3. Indefinite-length array: 9f 01 ff
    let indef = [0x9fu8, 0x01, 0xff];
    assert!(cbor_decode_strict_cde(&indef).is_err());

    // 4. Untagged #6.18 COSE_Sign1 rejected by detached verifier
    let ml_seed = [0x11u8; 32];
    let (ml_pk, _) = keygen_mldsa87_from_seed(&ml_seed).expect("mldsa87 keygen");
    let slh_seed = [0x22u8; 48];
    let (slh_pk, _) = keygen_slhdsa128s_from_seed(&slh_seed).expect("slhdsa128s keygen");
    let payload = br#"{"receipt":"cpr-v06","ok":true}"#;
    let binding = sample_binding(0x42);
    let allowlist = [ALLOWLISTED_USDC_BASE];

    let mut bundle = emit_f1_prime_detached_scitt_bundle(
        payload,
        &ml_seed,
        &ml_pk,
        &slh_seed,
        &slh_pk,
        &binding,
        &allowlist,
        MEDIA_TYPE_JSON,
        Some("urn:cpr:test:detached"),
        1_700_000_100,
    )
    .expect("emit detached");

    // Strip tag #6.18 from statement_cose
    let decoded = cbor_decode_strict_cde(&bundle.statement_cose).expect("decode tagged");
    let inner = match decoded {
        CborValue::Tag(18, inner) => *inner,
        other => panic!("expected tag 18, got {other:?}"),
    };
    bundle.statement_cose = cbor_encode(&inner).expect("encode untagged");
    let mut guard = NonceReplayGuard::new();
    let res = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &binding,
        &allowlist,
        &mut guard,
    );
    assert!(!res.valid, "untagged COSE_Sign1 must be rejected");
}

#[test]
fn detached_f1_prime_roundtrip_and_d6_negative_vectors() {
    let ml_seed = [0x33u8; 32];
    let (ml_pk, _) = keygen_mldsa87_from_seed(&ml_seed).expect("mldsa87 keygen");
    let slh_seed = [0x44u8; 48];
    let (slh_pk, _) = keygen_slhdsa128s_from_seed(&slh_seed).expect("slhdsa128s keygen");

    let payload = br#"{"schema":"cpr/0.6","event":"x402_settled","amount":25000}"#;
    let binding = sample_binding(0x55);
    let allowlist = [ALLOWLISTED_USDC_BASE];

    let bundle = emit_f1_prime_detached_scitt_bundle(
        payload,
        &ml_seed,
        &ml_pk,
        &slh_seed,
        &slh_pk,
        &binding,
        &allowlist,
        MEDIA_TYPE_JSON,
        Some("urn:cpr:x402:d6"),
        1_700_000_200,
    )
    .expect("emit detached f1'");

    // Confirm payload slot on wire is null (detached)
    match cbor_decode_strict_cde(&bundle.statement_cose).expect("decode stmt") {
        CborValue::Tag(18, inner) => {
            let arr = inner.as_array().expect("4-array");
            assert_eq!(arr.len(), 4);
            assert!(matches!(arr[2], CborValue::Null), "payload must be null");
        }
        other => panic!("expected #6.18 tag, got {other:?}"),
    }

    // Valid roundtrip + latency measurement
    let mut guard = NonceReplayGuard::new();
    let t0 = Instant::now();
    let ok_res = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &binding,
        &allowlist,
        &mut guard,
    );
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "DETACHED_F1P_VERIFY: valid={} verify_ms={verify_ms:.3} stmt_bytes={} archival_bytes={}",
        ok_res.valid,
        bundle.statement_cose.len(),
        bundle.archival_seal_cose.len()
    );
    assert!(ok_res.valid, "expected valid detached bundle: {:?}", ok_res.errors);
    assert_eq!(ok_res.archival_result.cose_alg, Some(-61));

    // D6 negative vector (a): mutated payload_sha256 (swapped raw payload)
    let mut rejected = 0usize;
    let mut guard_a = NonceReplayGuard::new();
    let mut bad_payload = payload.to_vec();
    bad_payload[0] ^= 0x01;
    let res_a = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        &bad_payload,
        &ml_pk,
        &slh_pk,
        &binding,
        &allowlist,
        &mut guard_a,
    );
    assert!(!res_a.valid, "D6(a) mutated payload must be rejected");
    rejected += 1;

    // D6 negative vector (b): reused nonce (same guard that already accepted binding)
    let res_b = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &binding,
        &allowlist,
        &mut guard,
    );
    assert!(!res_b.valid, "D6(b) reused nonce must be rejected");
    assert!(res_b.errors.iter().any(|e| e.contains("nonce_replayed")));
    rejected += 1;

    // D6 negative vector (c): wrong/unallowlisted verifyingContract / x402_asset
    let mut guard_c = NonceReplayGuard::new();
    let mut bad_asset_binding = sample_binding(0x66);
    bad_asset_binding.x402_asset = "0x1111111111111111111111111111111111111111".to_string();
    let res_c = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &bad_asset_binding,
        &allowlist,
        &mut guard_c,
    );
    assert!(!res_c.valid, "D6(c) unallowlisted asset must be rejected");
    assert!(res_c.errors.iter().any(|e| e.contains("not_allowlisted")));
    rejected += 1;

    // D6 negative vector (d): omitted PAYMENT-RESPONSE (payment_response_present = false)
    let mut guard_d = NonceReplayGuard::new();
    let mut no_pay_resp = sample_binding(0x77);
    no_pay_resp.payment_response_present = false;
    let res_d = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &no_pay_resp,
        &allowlist,
        &mut guard_d,
    );
    assert!(!res_d.valid, "D6(d) missing PAYMENT-RESPONSE must be rejected");
    assert!(res_d.errors.iter().any(|e| e.contains("missing_payment_response")));
    rejected += 1;

    // D6 negative vector (e): unverified raw 64-hex string without settlement proof
    assert!(validate_x402_tx_hash_hex(
        "0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        false
    )
    .is_err());
    let mut guard_e = NonceReplayGuard::new();
    let mut unverified_tx = sample_binding(0x88);
    unverified_tx.tx_hash_verified = false;
    let res_e = verify_f1_prime_detached_scitt_bundle(
        &bundle,
        payload,
        &ml_pk,
        &slh_pk,
        &unverified_tx,
        &allowlist,
        &mut guard_e,
    );
    assert!(!res_e.valid, "D6(e) unverified tx hash must be rejected");
    assert!(res_e.errors.iter().any(|e| e.contains("tx_hash_unverified")));
    rejected += 1;

    eprintln!("D6_NEGATIVE_VECTORS: rejected={rejected}/5 (100%)");
    assert_eq!(rejected, 5);
}
