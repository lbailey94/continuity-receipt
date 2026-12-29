//! Unit and adversarial tests for CPR-Assurance/1.0 dual-actor attribution and signature_meaning.

use std::fs;
use std::path::PathBuf;

use continuity_receipt::verify::{verify_bundle, ASSURANCE_PROFILE_1_0, SIGNATURE_MEANINGS};
use serde_json::{json, Value};

fn happy_bundle() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("vectors")
        .join("01_happy_minimal.json");
    let text = fs::read_to_string(&path).expect("read 01_happy_minimal.json");
    serde_json::from_str(&text).expect("parse 01_happy_minimal.json")
}

fn valid_digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

const WORKLOAD_KEY: &str = "did:key:z6MkwWorkloadAgent11111111111111111111111111111";
const HUMAN_KEY: &str = "did:key:z6MkhHumanReviewer2222222222222222222222222222";

fn make_binding(meaning: &str) -> Value {
    json!({
        "workload_actor": {
            "key_id": WORKLOAD_KEY,
            "public_key": "ed25519:workload_pub_abc",
            "binary_digest": valid_digest(),
        },
        "human_authority": {
            "key_id": HUMAN_KEY,
            "public_key": "ed25519:human_pub_xyz",
        },
        "signature_meaning": meaning,
    })
}

#[test]
fn valid_authority_binding_all_signature_meanings() {
    for meaning in SIGNATURE_MEANINGS {
        let mut bundle = happy_bundle();
        bundle["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
        bundle["authority_binding"] = make_binding(meaning);
        bundle["review_gates"] = json!([
            {
                "gate_id": "gate-1",
                "human_authority": { "key_id": HUMAN_KEY },
                "signature_meaning": meaning,
                "reviewed_at": "2026-01-01T00:00:00Z",
            }
        ]);
        let res = verify_bundle(&bundle, false);
        assert!(res.errors.is_empty(), "unexpected errors for {meaning}: {:?}", res.errors);
        assert_ne!(res.verdict(), "UNTRUSTED");
    }
}

#[test]
fn workload_key_masquerading_as_human_authority_rejected() {
    for field in ["key_id", "public_key"] {
        let mut bundle = happy_bundle();
        bundle["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
        let mut binding = make_binding("approved");
        let w_val = binding["workload_actor"][field].clone();
        binding["human_authority"][field] = w_val;
        bundle["authority_binding"] = binding;
        let res = verify_bundle(&bundle, false);
        assert_eq!(res.verdict(), "UNTRUSTED");
        assert!(res.codes().contains(&"authority_agent_mismatch"));
    }
}

#[test]
fn review_gate_reusing_bundle_workload_key_rejected() {
    let mut bundle = happy_bundle();
    bundle["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
    bundle["authority_binding"] = make_binding("authored");
    bundle["review_gates"] = json!([
        {
            "gate_id": "gate-spoof",
            "human_authority": { "key_id": WORKLOAD_KEY },
            "signature_meaning": "approved",
        }
    ]);
    let res = verify_bundle(&bundle, false);
    assert_eq!(res.verdict(), "UNTRUSTED");
    assert!(res.codes().contains(&"authority_agent_mismatch"));
}

#[test]
fn invalid_signature_meaning_rejected() {
    for bad in [json!("endorsed"), json!(""), Value::Null, json!(42)] {
        let mut bundle = happy_bundle();
        bundle["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
        let mut binding = make_binding("approved");
        binding["signature_meaning"] = bad;
        bundle["authority_binding"] = binding;
        let res = verify_bundle(&bundle, false);
        assert_eq!(res.verdict(), "UNTRUSTED");
        assert!(res.codes().contains(&"malformed"));
    }
}

#[test]
fn missing_or_invalid_binary_digest_rejected() {
    let mut bundle_missing = happy_bundle();
    bundle_missing["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
    let mut binding_missing = make_binding("authored");
    binding_missing["workload_actor"]
        .as_object_mut()
        .unwrap()
        .remove("binary_digest");
    bundle_missing["authority_binding"] = binding_missing;
    let res = verify_bundle(&bundle_missing, false);
    assert_eq!(res.verdict(), "UNTRUSTED");
    assert!(res.codes().contains(&"malformed"));

    let mut bundle_bad = happy_bundle();
    bundle_bad["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
    let mut binding_bad = make_binding("authored");
    binding_bad["workload_actor"]["binary_digest"] = json!("sha256:short");
    bundle_bad["authority_binding"] = binding_bad;
    let res2 = verify_bundle(&bundle_bad, false);
    assert_eq!(res2.verdict(), "UNTRUSTED");
    assert!(res2.codes().contains(&"malformed"));
}

#[test]
fn unsupported_assurance_profile_rejected() {
    let mut bundle = happy_bundle();
    bundle["assurance_profile"] = json!("CPR-Assurance/9.9");
    bundle["authority_binding"] = make_binding("approved");
    let res = verify_bundle(&bundle, false);
    assert_eq!(res.verdict(), "UNTRUSTED");
    assert!(res.codes().contains(&"version_unsupported"));
}

#[test]
fn assurance_profile_without_binding_or_gates_rejected() {
    let mut bundle = happy_bundle();
    bundle["assurance_profile"] = json!(ASSURANCE_PROFILE_1_0);
    let res = verify_bundle(&bundle, false);
    assert_eq!(res.verdict(), "UNTRUSTED");
    assert!(res.codes().contains(&"malformed"));
}

#[test]
fn receipt_level_authority_binding_validated() {
    let mut bundle = happy_bundle();
    let mut binding = make_binding("amended");
    binding["human_authority"]["key_id"] = json!(WORKLOAD_KEY);
    bundle["receipts"][0]["authority_binding"] = binding;
    let res = verify_bundle(&bundle, false);
    assert_eq!(res.verdict(), "UNTRUSTED");
    assert!(res.codes().contains(&"authority_agent_mismatch"));
}
