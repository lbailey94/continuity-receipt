//! Integration tests for Law 7 Stiefel `.ns3s` O(1) unlearning ledger,
//! bounded v1/v2 binary codecs, fail-closed header validation, and CPR
//! revocation statement bridging.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use continuity_receipt::canon::canonical_bytes;
use continuity_receipt::disclose::{deterministic_seed, did_from_signing_key};
use continuity_receipt::{
    apply_revocation_statements, StiefelError, StiefelInt8Vault, StiefelVaultLedger,
    MAX_SIDECAR_BYTES, MAX_VAULT_BYTES, NS3S_MAGIC_V1, NS3S_MAGIC_V2, NS3S_MAGIC_V3,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};

const LAYER_NAME: &str = "blk0.attn_q";

fn orthonormal_pair(dim: usize, rank: usize, seed_offset: usize) -> (Vec<Vec<f64>>, Vec<Vec<f64>>) {
    let mut u_cols = Vec::with_capacity(rank);
    let mut v_cols = Vec::with_capacity(rank);
    for r in 0..rank {
        let mut u = vec![0.0_f64; dim];
        let mut v = vec![0.0_f64; dim];
        let i0 = seed_offset.wrapping_mul(rank).wrapping_add(r) % dim;
        let i1 = (i0 + 1) % dim;
        let inv_sqrt2 = std::f64::consts::FRAC_1_SQRT_2;
        u[i0] = inv_sqrt2;
        u[i1] = if r.wrapping_add(seed_offset).is_multiple_of(2) {
            inv_sqrt2
        } else {
            -inv_sqrt2
        };
        let j0 = (i0 + 3) % dim;
        let j1 = (j0 + 5) % dim;
        v[j0] = inv_sqrt2;
        v[j1] = if r.is_multiple_of(2) { -inv_sqrt2 } else { inv_sqrt2 };
        u_cols.push(u);
        v_cols.push(v);
    }
    (u_cols, v_cols)
}

fn make_vault(vault_id: u64, dim: usize, rank: usize, gain: f64) -> StiefelInt8Vault {
    let (u_cols, v_cols) = orthonormal_pair(dim, rank, vault_id as usize);
    StiefelInt8Vault::from_orthonormal_factors(
        vault_id,
        LAYER_NAME,
        dim,
        dim,
        &u_cols,
        &v_cols,
        gain,
        rank * 4,
    )
    .expect("construct StiefelInt8Vault")
}

struct V1LayerSpec<'a> {
    n_vaults: u32,
    layer_name: &'a str,
    d_out: u32,
    d_in: u32,
    rank: u32,
    s_fp32: &'a [f32],
    u_scales: &'a [f32],
    v_scales: &'a [f32],
    u_i8: &'a [i8],
    v_i8: &'a [i8],
}

fn encode_v1_single_layer(spec: &V1LayerSpec<'_>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(NS3S_MAGIC_V1);
    buf.extend_from_slice(&spec.n_vaults.to_le_bytes());
    buf.extend_from_slice(&1_u32.to_le_bytes());
    buf.extend_from_slice(&(spec.layer_name.len() as u32).to_le_bytes());
    buf.extend_from_slice(spec.layer_name.as_bytes());
    buf.extend_from_slice(&spec.d_out.to_le_bytes());
    buf.extend_from_slice(&spec.d_in.to_le_bytes());
    buf.extend_from_slice(&spec.rank.to_le_bytes());
    for &s in spec.s_fp32 {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    for &s in spec.u_scales {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    for &s in spec.v_scales {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    for &b in spec.u_i8 {
        buf.push(b as u8);
    }
    for &b in spec.v_i8 {
        buf.push(b as u8);
    }
    buf
}

fn sign_cpr_revocation(
    key: &SigningKey,
    revoked_at: &str,
    extra_fields: &[(&str, Value)],
) -> Value {
    let did = did_from_signing_key(key);
    let mut map = Map::new();
    map.insert("key".to_string(), json!(did));
    map.insert("revoked_at".to_string(), json!(revoked_at));
    for (k, v) in extra_fields {
        map.insert((*k).to_string(), v.clone());
    }
    let message = canonical_bytes(&Value::Object(map.clone())).expect("canonical bytes");
    let sig = key.sign(&message);
    map.insert(
        "sig".to_string(),
        json!({
            "alg": "ed25519",
            "value": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        }),
    );
    Value::Object(map)
}

#[test]
fn exact_zero_residual_unlearning_across_sixteen_vaults() {
    let dim = 16;
    let rank = 2;
    let revoked_id = 7_u64;
    let x: Vec<f32> = (0..dim).map(|i| (i as f32 + 1.0) * 0.125).collect();

    let mut clean_ledger = StiefelVaultLedger::new();
    let mut dirty_ledger = StiefelVaultLedger::new();

    for id in 1..=16_u64 {
        let v_dirty = make_vault(id, dim, rank, 0.75 + 0.05 * id as f64);
        dirty_ledger.push(v_dirty).expect("push dirty");
        if id != revoked_id {
            let v_clean = make_vault(id, dim, rank, 0.75 + 0.05 * id as f64);
            clean_ledger.push(v_clean).expect("push clean");
        }
    }

    assert_eq!(dirty_ledger.active_count(), 16);
    assert!(dirty_ledger.contains(revoked_id));

    let mut out_before = vec![0.25_f32; dim];
    dirty_ledger
        .apply_delta_f32(LAYER_NAME, &x, &mut out_before)
        .expect("apply before revoke");

    // O(1) revoke and double-revoke check.
    assert!(dirty_ledger.revoke(revoked_id));
    assert!(!dirty_ledger.revoke(revoked_id));
    assert!(!dirty_ledger.contains(revoked_id));
    assert_eq!(dirty_ledger.active_count(), 15);

    let mut out_after_revoke = vec![0.25_f32; dim];
    dirty_ledger
        .apply_delta_f32(LAYER_NAME, &x, &mut out_after_revoke)
        .expect("apply after revoke");

    let mut out_clean = vec![0.25_f32; dim];
    clean_ledger
        .apply_delta_f32(LAYER_NAME, &x, &mut out_clean)
        .expect("apply clean");

    // Output changed when the vault was revoked.
    assert_ne!(out_before, out_after_revoke);

    // Exact (0, 0) zero-residual: bit-identical to clean ledger that never ingested vault 7.
    let before_bits: Vec<u32> = out_after_revoke.iter().map(|v| v.to_bits()).collect();
    let clean_bits: Vec<u32> = out_clean.iter().map(|v| v.to_bits()).collect();
    assert_eq!(before_bits, clean_bits);
}

#[test]
fn ns3s_v2_roundtrip_preserves_vault_ids_for_post_reload_revoke() {
    let dim = 12;
    let rank = 2;
    let mut ledger = StiefelVaultLedger::new();
    for id in [10_u64, 22, 35, 48] {
        ledger
            .push(make_vault(id, dim, rank, 1.0))
            .expect("push vault");
    }

    let encoded = ledger.encode_ns3s_v2().expect("encode v2");
    assert_eq!(&encoded[..8], NS3S_MAGIC_V2);

    let mut reloaded = StiefelVaultLedger::decode_ns3s(&encoded).expect("decode v2");
    assert_eq!(reloaded.active_count(), 4);
    for id in [10_u64, 22, 35, 48] {
        assert!(reloaded.contains(id));
    }

    // Revoke vault 22 after reload and verify bit-identical output to ledger without vault 22.
    assert!(reloaded.revoke(22));
    assert!(!reloaded.revoke(22));
    assert_eq!(reloaded.active_count(), 3);

    let mut reference = StiefelVaultLedger::new();
    for id in [10_u64, 35, 48] {
        reference
            .push(make_vault(id, dim, rank, 1.0))
            .expect("push ref");
    }

    let x: Vec<f32> = (0..dim).map(|i| (i as f32 - 4.0) * 0.25).collect();
    let mut out_reloaded = vec![0.0_f32; dim];
    let mut out_reference = vec![0.0_f32; dim];
    reloaded
        .apply_delta_f32(LAYER_NAME, &x, &mut out_reloaded)
        .expect("apply reloaded");
    reference
        .apply_delta_f32(LAYER_NAME, &x, &mut out_reference)
        .expect("apply reference");

    assert_eq!(
        out_reloaded.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
        out_reference.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
    );
}

#[test]
fn ns3s_v1_compatibility_decoding_and_inference() {
    let v1 = encode_v1_single_layer(&V1LayerSpec {
        n_vaults: 3,
        layer_name: "blk1.mlp_down",
        d_out: 3,
        d_in: 4,
        rank: 2,
        s_fp32: &[0.5, 0.25],
        u_scales: &[0.1, 0.2],
        v_scales: &[0.3, 0.4],
        u_i8: &[10, -20, 30, -5, 15, 25],
        v_i8: &[1, 2, 3, 4, -2, 0, 2, 1],
    });

    let mut ledger = StiefelVaultLedger::decode_ns3s(&v1).expect("decode v1");
    assert_eq!(ledger.active_count(), 1);
    assert!(ledger.contains(0));

    let x = [1.0_f32, 0.5, -1.0, 2.0];
    let mut out = [0.0_f32; 3];
    ledger
        .apply_delta_f32("blk1.mlp_down", &x, &mut out)
        .expect("apply v1");

    // k=0: dot = 1*1 + 0.5*2 + (-1)*3 + 2*4 = 7.0; coeff = 7.0 * 0.3 * 0.5 * 0.1 = 0.105
    // k=1: dot = 1*(-2) + 0.5*0 + (-1)*2 + 2*1 = -2.0; coeff = -2.0 * 0.4 * 0.25 * 0.2 = -0.04
    let expected = [
        0.105_f32 * 10.0 + (-0.04_f32) * (-5.0),
        0.105_f32 * (-20.0) + (-0.04_f32) * 15.0,
        0.105_f32 * 30.0 + (-0.04_f32) * 25.0,
    ];
    for (got, exp) in out.iter().zip(expected.iter()) {
        assert!((got - exp).abs() < 1e-6);
    }

    assert!(ledger.revoke(0));
    assert_eq!(ledger.active_count(), 0);
}

#[test]
fn fail_closed_malformed_headers_and_dimensions() {
    // 1. Bad magic
    assert_eq!(
        StiefelVaultLedger::decode_ns3s(b"BADMAGIC\x00\x00\x00\x00").expect_err("bad magic"),
        StiefelError::InvalidMagic
    );

    // 2. Truncated input
    let valid = {
        let mut l = StiefelVaultLedger::new();
        l.push(make_vault(1, 4, 1, 1.0)).unwrap();
        l.encode_ns3s_v2().unwrap()
    };
    assert_eq!(
        StiefelVaultLedger::decode_ns3s(&valid[..15]).expect_err("truncated header"),
        StiefelError::UnexpectedEof
    );
    assert_eq!(
        StiefelVaultLedger::decode_ns3s(&valid[..valid.len() - 1]).expect_err("truncated payload"),
        StiefelError::UnexpectedEof
    );

    // 3. Overflowing u32 dimensions (u32::MAX x u32::MAX x u32::MAX)
    let mut overflow_v2 = Vec::new();
    overflow_v2.extend_from_slice(NS3S_MAGIC_V2);
    overflow_v2.extend_from_slice(&1_u32.to_le_bytes()); // n_records = 1
    overflow_v2.extend_from_slice(&1_u64.to_le_bytes()); // vault_id
    overflow_v2.extend_from_slice(&1_u32.to_le_bytes()); // name_len = 1
    overflow_v2.push(b'a');
    overflow_v2.extend_from_slice(&u32::MAX.to_le_bytes()); // d_out
    overflow_v2.extend_from_slice(&u32::MAX.to_le_bytes()); // d_in
    overflow_v2.extend_from_slice(&u32::MAX.to_le_bytes()); // rank
    overflow_v2.extend_from_slice(&1.0_f32.to_le_bytes()); // balanced_gain
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&overflow_v2),
        Err(StiefelError::DimensionOverflow(_))
    ));

    // 4. Vault exceeds MAX_VAULT_BYTES (e.g. rank=2048, d_out=4096, d_in=4096 => >16 MiB)
    let mut oversized_vault = Vec::new();
    oversized_vault.extend_from_slice(NS3S_MAGIC_V2);
    oversized_vault.extend_from_slice(&1_u32.to_le_bytes());
    oversized_vault.extend_from_slice(&1_u64.to_le_bytes());
    oversized_vault.extend_from_slice(&1_u32.to_le_bytes());
    oversized_vault.push(b'a');
    oversized_vault.extend_from_slice(&4096_u32.to_le_bytes());
    oversized_vault.extend_from_slice(&4096_u32.to_le_bytes());
    oversized_vault.extend_from_slice(&2048_u32.to_le_bytes());
    oversized_vault.extend_from_slice(&1.0_f32.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&oversized_vault),
        Err(StiefelError::VaultTooLarge {
            max,
            ..
        }) if max == MAX_VAULT_BYTES
    ));

    // 5. Sidecar exceeds MAX_SIDECAR_BYTES
    let oversized_sidecar = vec![0u8; MAX_SIDECAR_BYTES + 1];
    assert_eq!(
        StiefelVaultLedger::decode_ns3s(&oversized_sidecar).expect_err("oversized sidecar"),
        StiefelError::SidecarTooLarge {
            size: MAX_SIDECAR_BYTES + 1,
            max: MAX_SIDECAR_BYTES
        }
    );

    // 6. NaN / Inf scales in v1 and v2
    let nan_v1 = encode_v1_single_layer(&V1LayerSpec {
        n_vaults: 1,
        layer_name: "layer",
        d_out: 2,
        d_in: 2,
        rank: 1,
        s_fp32: &[f32::NAN],
        u_scales: &[1.0],
        v_scales: &[1.0],
        u_i8: &[1, 2],
        v_i8: &[3, 4],
    });
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&nan_v1),
        Err(StiefelError::NonFiniteScale { field: "s_fp32", index: 0 })
    ));

    let mut inf_v2 = valid.clone();
    // balanced_gain sits right after magic(8) + n_records(4) + vault_id(8) + name_len(4) + name + d_out(4) + d_in(4) + rank(4)
    let name_len = u32::from_le_bytes(inf_v2[20..24].try_into().unwrap()) as usize;
    let bg_offset = 24 + name_len + 12;
    inf_v2[bg_offset..bg_offset + 4].copy_from_slice(&f32::INFINITY.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&inf_v2),
        Err(StiefelError::NonFiniteScale { field: "balanced_gain", index: 0 })
    ));

    // 7. Inference dimension mismatch fails closed without mutating `out`
    let ledger = StiefelVaultLedger::decode_ns3s(&valid).unwrap();
    let mut out = [99.0_f32; 4];
    let err = ledger
        .apply_delta_f32(LAYER_NAME, &[1.0_f32; 3], &mut out)
        .expect_err("dim mismatch");
    assert!(matches!(err, StiefelError::DimensionMismatch { .. }));
    assert_eq!(out, [99.0_f32; 4]);
}

#[test]
fn cpr_revocation_statement_json_bridge() {
    let dim = 8;
    let rank = 2;
    let mut ledger = StiefelVaultLedger::new();
    for id in 1..=5_u64 {
        ledger
            .push(make_vault(id, dim, rank, 1.0))
            .expect("push vault");
    }

    let key = SigningKey::from_bytes(&deterministic_seed("stiefel-revoker"));
    let stmt_single = sign_cpr_revocation(
        &key,
        "2026-12-27T19:00:00Z",
        &[("vault_id", json!(2)), ("reason", json!("law7_unlearn"))],
    );
    let stmt_multi = sign_cpr_revocation(
        &key,
        "2026-12-27T19:05:00Z",
        &[("stiefel_vault_ids", json!([4, 99]))],
    );

    let revoked = apply_revocation_statements(&mut ledger, &[stmt_single, stmt_multi])
        .expect("apply signed statements");
    assert_eq!(revoked, 2);
    assert!(!ledger.contains(2));
    assert!(!ledger.contains(4));
    assert!(ledger.contains(1));
    assert!(ledger.contains(3));
    assert!(ledger.contains(5));
    assert_eq!(ledger.active_count(), 3);

    // Forged / tampered signature must fail closed without revoking vault 1.
    let mut tampered = sign_cpr_revocation(
        &key,
        "2026-12-27T19:10:00Z",
        &[("vault_id", json!(3))],
    );
    tampered["vault_id"] = json!(1);
    let err = apply_revocation_statements(&mut ledger, &[tampered])
        .expect_err("tampered statement must fail closed");
    assert!(matches!(err, StiefelError::InvalidRevocationStatement(_)));
    assert!(ledger.contains(1));
    assert!(ledger.contains(3));
}

#[test]
fn tombstone_ledger_digest_and_state_commitment_erasure_binding() {
    use continuity_receipt::canon::sha256_prefixed;

    let dim = 8;
    let rank = 2;
    let mut ledger = StiefelVaultLedger::new();
    for id in [10_u64, 3, 7, 15] {
        ledger
            .push(make_vault(id, dim, rank, 1.0))
            .expect("push vault");
    }

    // Revoke in non-sorted order: digest must sort and deduplicate revoked IDs canonically.
    assert!(ledger.revoke(10));
    assert!(ledger.revoke(3));
    assert!(!ledger.revoke(3));
    assert_eq!(ledger.revoked_count(), 2);
    assert_eq!(ledger.revoked_vault_ids(), vec![3, 10]);

    let expected_canonical = br#"{"erasure_count":2,"revoked_vault_ids":[3,10]}"#;
    let expected_digest = sha256_prefixed(expected_canonical);
    assert_eq!(ledger.tombstone_ledger_digest(), expected_digest);

    // 1. Exact match passes
    let commitment_ok = json!({
        "state_kind": "stiefel-ns3s/2.0",
        "scope": "vault-ledger:main",
        "count": 2,
        "head_digest": "sha256:".to_string() + &"1".repeat(64),
        "erasure_count": 2,
        "erased_ids_digest": expected_digest,
        "revision": 2
    });
    ledger
        .verify_state_commitment_erasure(&commitment_ok)
        .expect("matching erasure commitment must verify");

    // 2. Tampered erasure_count fails closed
    let mut tampered_count = commitment_ok.clone();
    tampered_count["erasure_count"] = json!(1);
    let err_count = ledger
        .verify_state_commitment_erasure(&tampered_count)
        .expect_err("tampered erasure_count must fail");
    assert!(matches!(err_count, StiefelError::VaultInvariant(_)));

    // 3. Resurrected vault mismatch (pre-erasure snapshot ledger missing vault 10 revocation)
    let mut resurrected_ledger = StiefelVaultLedger::new();
    for id in [10_u64, 3, 7, 15] {
        resurrected_ledger
            .push(make_vault(id, dim, rank, 1.0))
            .expect("push");
    }
    assert!(resurrected_ledger.revoke(3));
    let err_resurrect = resurrected_ledger
        .verify_state_commitment_erasure(&commitment_ok)
        .expect_err("resurrected vault snapshot must fail commitment verification");
    assert!(matches!(err_resurrect, StiefelError::VaultInvariant(_)));

    // 4. Re-inserting a previously revoked vault_id into the active ledger fails closed
    let err_repush = ledger
        .push(make_vault(10, dim, rank, 1.0))
        .expect_err("re-inserting revoked vault must be refused");
    assert!(matches!(err_repush, StiefelError::VaultInvariant(_)));
}

#[test]
fn ns3s_v3_persists_tombstones_and_fails_closed_on_corrupt_revoked_list() {
    let dim = 8;
    let rank = 2;
    let mut ledger = StiefelVaultLedger::new();
    for id in [1_u64, 5, 9] {
        ledger.push(make_vault(id, dim, rank, 1.0)).expect("push");
    }
    assert!(ledger.revoke(5));
    assert!(ledger.revoke(1));

    // v2 intentionally omits revoked_ids
    let v2_bytes = ledger.encode_ns3s_v2().expect("encode v2");
    let decoded_v2 = StiefelVaultLedger::decode_ns3s(&v2_bytes).expect("decode v2");
    assert_eq!(decoded_v2.revoked_count(), 0);

    // v3 persists sorted revoked_ids, digest, and re-insert refusal
    let v3_bytes = ledger.encode_ns3s_v3().expect("encode v3");
    assert_eq!(&v3_bytes[..8], NS3S_MAGIC_V3);
    let mut decoded_v3 = StiefelVaultLedger::decode_ns3s(&v3_bytes).expect("decode v3");
    assert_eq!(decoded_v3.active_count(), 1);
    assert!(decoded_v3.contains(9));
    assert_eq!(decoded_v3.revoked_vault_ids(), vec![1, 5]);
    assert_eq!(decoded_v3.tombstone_ledger_digest(), ledger.tombstone_ledger_digest());
    let commitment = json!({
        "erasure_count": ledger.revoked_count(),
        "erased_ids_digest": ledger.tombstone_ledger_digest(),
    });
    assert!(decoded_v3.verify_state_commitment_erasure(&commitment).is_ok());
    assert!(matches!(
        decoded_v3.push(make_vault(5, dim, rank, 1.0)),
        Err(StiefelError::VaultInvariant(_))
    ));

    // Unsorted revoked list -> rejected
    let mut unsorted = v3_bytes.clone();
    let tail = unsorted.len() - 16;
    unsorted[tail..tail + 8].copy_from_slice(&5_u64.to_le_bytes());
    unsorted[tail + 8..tail + 16].copy_from_slice(&1_u64.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&unsorted),
        Err(StiefelError::VaultInvariant(_))
    ));

    // Duplicate revoked ID -> rejected
    let mut dup = v3_bytes.clone();
    dup[tail + 8..tail + 16].copy_from_slice(&1_u64.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&dup),
        Err(StiefelError::VaultInvariant(_))
    ));

    // Active vault ID collision in revoked list -> rejected
    let mut collide = v3_bytes.clone();
    collide[tail + 8..tail + 16].copy_from_slice(&9_u64.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&collide),
        Err(StiefelError::VaultInvariant(_))
    ));

    // Truncated revoked section -> UnexpectedEof
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&v3_bytes[..v3_bytes.len() - 1]),
        Err(StiefelError::UnexpectedEof)
    ));

    // Trailing byte -> TrailingBytes
    let mut trailing = v3_bytes;
    trailing.push(0xAA);
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&trailing),
        Err(StiefelError::TrailingBytes(1))
    ));
}

#[test]
fn ns3s_v3_edge_cases_empty_zero_revoked_extreme_ids_and_overflow() {
    let dim = 8;
    let rank = 2;

    // 1. Completely empty ledger (0 active, 0 revoked) -> 16-byte v3 header round-trip.
    let empty = StiefelVaultLedger::new();
    let empty_bytes = empty.encode_ns3s_v3().expect("encode empty v3");
    assert_eq!(empty_bytes.len(), 16);
    assert_eq!(&empty_bytes[..8], NS3S_MAGIC_V3);
    let dec_empty = StiefelVaultLedger::decode_ns3s(&empty_bytes).expect("decode empty v3");
    assert_eq!(dec_empty.active_count(), 0);
    assert_eq!(dec_empty.revoked_count(), 0);
    assert_eq!(dec_empty.tombstone_ledger_digest(), empty.tombstone_ledger_digest());

    // 2. Active vaults with 0 revoked IDs -> round-trip cleanly.
    let mut active_only = StiefelVaultLedger::new();
    active_only.push(make_vault(42, dim, rank, 1.0)).expect("push");
    let active_bytes = active_only.encode_ns3s_v3().expect("encode active-only v3");
    let dec_active = StiefelVaultLedger::decode_ns3s(&active_bytes).expect("decode active-only v3");
    assert_eq!(dec_active.active_count(), 1);
    assert!(dec_active.contains(42));
    assert_eq!(dec_active.revoked_count(), 0);

    // 3. Empty active ledger with revoked IDs including 0 and u64::MAX -> round-trip + Law 7 binding.
    let mut revoked_only = StiefelVaultLedger::new();
    revoked_only.push(make_vault(u64::MAX, dim, rank, 1.0)).expect("push max");
    revoked_only.push(make_vault(0, dim, rank, 1.0)).expect("push zero");
    assert!(revoked_only.revoke(u64::MAX));
    assert!(revoked_only.revoke(0));
    assert_eq!(revoked_only.active_count(), 0);
    let revoked_bytes = revoked_only.encode_ns3s_v3().expect("encode revoked-only v3");
    assert_eq!(revoked_bytes.len(), 16 + 16);
    let mut dec_revoked = StiefelVaultLedger::decode_ns3s(&revoked_bytes).expect("decode revoked-only v3");
    assert_eq!(dec_revoked.active_count(), 0);
    assert_eq!(dec_revoked.revoked_vault_ids(), vec![0, u64::MAX]);
    assert_eq!(
        dec_revoked.tombstone_ledger_digest(),
        revoked_only.tombstone_ledger_digest()
    );
    let commitment = json!({
        "erasure_count": 2,
        "erased_ids_digest": revoked_only.tombstone_ledger_digest(),
    });
    assert!(dec_revoked.verify_state_commitment_erasure(&commitment).is_ok());
    assert!(matches!(
        dec_revoked.push(make_vault(0, dim, rank, 1.0)),
        Err(StiefelError::VaultInvariant(_))
    ));
    assert!(matches!(
        dec_revoked.push(make_vault(u64::MAX, dim, rank, 1.0)),
        Err(StiefelError::VaultInvariant(_))
    ));

    // 4. Huge n_revoked (u32::MAX) with n_records=0 and n_records=1 -> fails closed without OOM.
    let mut huge_revoked = Vec::new();
    huge_revoked.extend_from_slice(NS3S_MAGIC_V3);
    huge_revoked.extend_from_slice(&0_u32.to_le_bytes());
    huge_revoked.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&huge_revoked),
        Err(StiefelError::UnexpectedEof | StiefelError::DimensionOverflow(_))
    ));

    let mut huge_revoked_with_record = active_bytes.clone();
    huge_revoked_with_record[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&huge_revoked_with_record),
        Err(StiefelError::UnexpectedEof | StiefelError::DimensionOverflow(_))
    ));

    // 5. Magic dispatch & truncated v3 header checks.
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&empty_bytes[..12]),
        Err(StiefelError::UnexpectedEof)
    ));
    let v2_bytes = active_only.encode_ns3s_v2().expect("encode v2");
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v3(&v2_bytes),
        Err(StiefelError::InvalidMagic)
    ));
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s_v2(&active_bytes),
        Err(StiefelError::InvalidMagic)
    ));
    let mut bad_v4 = empty_bytes.clone();
    bad_v4[4] = 4;
    assert!(matches!(
        StiefelVaultLedger::decode_ns3s(&bad_v4),
        Err(StiefelError::InvalidMagic)
    ));
}
