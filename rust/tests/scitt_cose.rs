//! Cross-language parity tests for SCITT PR-3 COSE_Sign1 / CBOR / RFC 9942 vdp.

use std::fs;
use std::path::PathBuf;

use continuity_receipt::scitt::{
    cbor_decode, cbor_encode, verify_cose_sign1_statement, verify_scitt_receipt, CborValue,
};
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/vectors/scitt")
}

#[test]
fn cbor_deterministic_roundtrip_and_rejections() {
    let input = CborValue::Map(vec![
        (CborValue::Negative(-8), CborValue::Text("a".to_string())),
        (CborValue::Unsigned(15), CborValue::Text("b".to_string())),
        (CborValue::Unsigned(1), CborValue::Text("c".to_string())),
        (CborValue::Negative(-1), CborValue::Text("d".to_string())),
    ]);
    let encoded = cbor_encode(&input).expect("encode");
    let decoded = cbor_decode(&encoded).expect("decode");
    let CborValue::Map(entries) = decoded else {
        panic!("expected map");
    };
    let keys: Vec<i64> = entries.iter().map(|(k, _)| k.as_i64().unwrap()).collect();
    assert_eq!(keys, vec![1, 15, -1, -8]);

    // Non-minimal integer (0x18 0x05 encodes 5 in 2 bytes)
    assert!(cbor_decode(&[0x18, 0x05]).is_err());
    // Unsorted map keys {2: 1, 1: 1}
    assert!(cbor_decode(&[0xa2, 0x02, 0x01, 0x01, 0x01]).is_err());
    // Duplicate map keys {1: 1, 1: 2}
    assert!(cbor_decode(&[0xa2, 0x01, 0x01, 0x01, 0x02]).is_err());
    // Trailing bytes
    assert!(cbor_decode(&[0x01, 0x00]).is_err());
}

#[test]
fn shared_scitt_vectors_match_manifest() {
    let dir = vectors_dir();
    let manifest_text = fs::read_to_string(dir.join("manifest.json")).expect("manifest");
    let manifest: Value = serde_json::from_str(&manifest_text).expect("json");
    let issuer_did = manifest["issuer_did"].as_str().unwrap();
    let ts_did = manifest["ts_did"].as_str().unwrap();

    for entry in manifest["vectors"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        let kind = entry["kind"].as_str().unwrap();
        let expected_valid = entry["expected_valid"].as_bool().unwrap();
        let expected_error = entry["expected_error"].as_str();
        let raw = fs::read(dir.join(file)).expect("vector bytes");

        let res = if kind == "statement" {
            let expected_issuer = if expected_valid {
                Some(issuer_did)
            } else {
                None
            };
            verify_cose_sign1_statement(&raw, expected_issuer, &[])
        } else {
            let stmt_file = entry["statement"].as_str().unwrap();
            let stmt_raw = fs::read(dir.join(stmt_file)).expect("statement bytes");
            verify_scitt_receipt(&raw, &stmt_raw, ts_did, &[])
        };

        assert_eq!(
            res.valid, expected_valid,
            "{file}: got errors={:?}",
            res.errors
        );
        if let Some(exp_alg) = entry.get("expected_alg").and_then(Value::as_str) {
            assert_eq!(res.alg.as_deref(), Some(exp_alg), "{file}");
        }
        match expected_error {
            None => assert!(res.errors.is_empty(), "{file}: {:?}", res.errors),
            Some(err) => assert_eq!(res.errors, vec![err.to_string()], "{file}"),
        }
        if expected_valid && kind == "receipt" {
            assert_eq!(res.tree_size, entry["tree_size"].as_u64());
            assert_eq!(res.leaf_index, entry["leaf_index"].as_u64());
            assert!(res
                .merkle_root
                .as_deref()
                .is_some_and(|r| r.starts_with("sha256:")));
        }
    }
}
