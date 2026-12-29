//! Deterministic generator for golden `.ns3s` v3 cross-language test fixtures.
//!
//! Run from `rust/`:
//!   cargo run --offline --example gen_ns3s_vectors

use std::fs;
use std::path::PathBuf;

use continuity_receipt::{StiefelInt8Vault, StiefelVaultLedger};
use serde_json::json;

fn make_vault(vault_id: u64, layer_name: &str) -> StiefelInt8Vault {
    let u_cols = vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]];
    let v_cols = vec![vec![0.5, -0.5, 0.5, -0.5], vec![0.5, 0.5, -0.5, -0.5]];
    StiefelInt8Vault::from_orthonormal_factors(vault_id, layer_name, 4, 4, &u_cols, &v_cols, 2.0, 4)
        .expect("construct deterministic vault")
}

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("vectors")
        .join("ns3s");
    fs::create_dir_all(&out_dir).expect("create vectors/ns3s");

    // 1. Valid active + tombstones ([1, 5], active vault 9)
    let mut active_ledger = StiefelVaultLedger::new();
    active_ledger
        .push(make_vault(1, "blk0.attn_q"))
        .expect("push 1");
    active_ledger
        .push(make_vault(5, "blk0.attn_q"))
        .expect("push 5");
    active_ledger
        .push(make_vault(9, "blk0.attn_q"))
        .expect("push 9");
    assert!(active_ledger.revoke(5));
    assert!(active_ledger.revoke(1));
    let active_bytes = active_ledger.encode_ns3s_v3().expect("encode active v3");
    assert!(StiefelVaultLedger::decode_ns3s_v3(&active_bytes).is_ok());

    // 2. Valid empty-active + extreme tombstones ([0, u64::MAX])
    let mut empty_active = StiefelVaultLedger::new();
    empty_active
        .push(make_vault(u64::MAX, "blk0.attn_q"))
        .expect("push u64::MAX");
    empty_active
        .push(make_vault(0, "blk0.attn_q"))
        .expect("push 0");
    assert!(empty_active.revoke(u64::MAX));
    assert!(empty_active.revoke(0));
    let empty_active_bytes = empty_active
        .encode_ns3s_v3()
        .expect("encode empty-active v3");
    assert!(StiefelVaultLedger::decode_ns3s_v3(&empty_active_bytes).is_ok());

    // 3. Valid completely empty ledger (0 active, 0 revoked -> 16-byte header)
    let empty = StiefelVaultLedger::new();
    let empty_bytes = empty.encode_ns3s_v3().expect("encode empty v3");
    assert_eq!(empty_bytes.len(), 16);
    assert!(StiefelVaultLedger::decode_ns3s_v3(&empty_bytes).is_ok());

    // 4. Negative: unsorted tombstones ([5, 1])
    let mut unsorted = active_bytes.clone();
    let tail = unsorted.len() - 16;
    unsorted[tail..tail + 8].copy_from_slice(&5_u64.to_le_bytes());
    unsorted[tail + 8..tail + 16].copy_from_slice(&1_u64.to_le_bytes());
    assert!(StiefelVaultLedger::decode_ns3s_v3(&unsorted).is_err());

    // 5. Negative: duplicate tombstone ([1, 1])
    let mut dup = active_bytes.clone();
    dup[tail..tail + 8].copy_from_slice(&1_u64.to_le_bytes());
    dup[tail + 8..tail + 16].copy_from_slice(&1_u64.to_le_bytes());
    assert!(StiefelVaultLedger::decode_ns3s_v3(&dup).is_err());

    // 6. Negative: active collision ([1, 9])
    let mut collide = active_bytes.clone();
    collide[tail..tail + 8].copy_from_slice(&1_u64.to_le_bytes());
    collide[tail + 8..tail + 16].copy_from_slice(&9_u64.to_le_bytes());
    assert!(StiefelVaultLedger::decode_ns3s_v3(&collide).is_err());

    // 7. Negative: truncated header (12 bytes)
    let truncated_header = empty_bytes[..12].to_vec();
    assert!(StiefelVaultLedger::decode_ns3s_v3(&truncated_header).is_err());

    // 8. Negative: valid v2 sidecar (wrong magic for v3 reader)
    let v2_bytes = active_ledger.encode_ns3s_v2().expect("encode v2");
    assert!(StiefelVaultLedger::decode_ns3s_v3(&v2_bytes).is_err());

    // 9. Negative: trailing byte
    let mut trailing = empty_bytes.clone();
    trailing.push(0xAA);
    assert!(StiefelVaultLedger::decode_ns3s_v3(&trailing).is_err());

    let files: Vec<(&str, &[u8])> = vec![
        ("valid_active_and_tombstones.ns3s", &active_bytes),
        ("valid_empty_active_tombstones.ns3s", &empty_active_bytes),
        ("valid_empty.ns3s", &empty_bytes),
        ("tampered_tombstone_unsorted.ns3s", &unsorted),
        ("tampered_tombstone_duplicate.ns3s", &dup),
        ("tampered_tombstone_collision.ns3s", &collide),
        ("truncated_header.ns3s", &truncated_header),
        ("bad_magic_v2.ns3s", &v2_bytes),
        ("trailing_byte.ns3s", &trailing),
    ];

    for (name, bytes) in files {
        fs::write(out_dir.join(name), bytes).expect("write fixture");
    }

    let manifest = json!({
        "format": "ns3s-v3-fixtures/1",
        "fixtures": [
            {
                "file": "valid_active_and_tombstones.ns3s",
                "expect_ok": true,
                "byte_length": active_bytes.len(),
                "n_records": 1,
                "n_revoked": 2,
                "active_vault_ids": ["9"],
                "active_vaults": [
                    {
                        "vault_id": "9",
                        "layer_name": "blk0.attn_q",
                        "d_out": 4,
                        "d_in": 4,
                        "rank": 2,
                        "balanced_gain": 1.0
                    }
                ],
                "revoked_vault_ids": ["1", "5"],
                "tombstone_ledger_digest": active_ledger.tombstone_ledger_digest()
            },
            {
                "file": "valid_empty_active_tombstones.ns3s",
                "expect_ok": true,
                "byte_length": empty_active_bytes.len(),
                "n_records": 0,
                "n_revoked": 2,
                "active_vault_ids": [],
                "active_vaults": [],
                "revoked_vault_ids": ["0", u64::MAX.to_string()],
                "tombstone_ledger_digest": empty_active.tombstone_ledger_digest()
            },
            {
                "file": "valid_empty.ns3s",
                "expect_ok": true,
                "byte_length": empty_bytes.len(),
                "n_records": 0,
                "n_revoked": 0,
                "active_vault_ids": [],
                "active_vaults": [],
                "revoked_vault_ids": [],
                "tombstone_ledger_digest": empty.tombstone_ledger_digest()
            },
            {
                "file": "tampered_tombstone_unsorted.ns3s",
                "expect_ok": false,
                "expected_error_code": "vault_invariant"
            },
            {
                "file": "tampered_tombstone_duplicate.ns3s",
                "expect_ok": false,
                "expected_error_code": "vault_invariant"
            },
            {
                "file": "tampered_tombstone_collision.ns3s",
                "expect_ok": false,
                "expected_error_code": "vault_invariant"
            },
            {
                "file": "truncated_header.ns3s",
                "expect_ok": false,
                "expected_error_code": "unexpected_eof"
            },
            {
                "file": "bad_magic_v2.ns3s",
                "expect_ok": false,
                "expected_error_code": "invalid_magic"
            },
            {
                "file": "trailing_byte.ns3s",
                "expect_ok": false,
                "expected_error_code": "trailing_bytes"
            }
        ]
    });

    let pretty = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    fs::write(out_dir.join("manifest.json"), format!("{pretty}\n")).expect("write manifest");
    println!("Generated {} fixtures in {}", 9, out_dir.display());
}
