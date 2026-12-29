//! Vector runner: every entry in `../vectors/manifest.json` must match its
//! expected verdict and error code (mirrors `tests/test_vectors.py`).

use std::fs;
use std::path::PathBuf;

use continuity_receipt::verify::verify_bundle;
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
}

fn read_json(path: &PathBuf) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("cannot read {}: {error}", path.display());
    });
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("cannot parse {}: {error}", path.display()))
}

#[test]
fn all_vectors_match_manifest() {
    let vectors = repo_root().join("vectors");
    let manifest = read_json(&vectors.join("manifest.json"));
    let entries = manifest["vectors"]
        .as_array()
        .expect("manifest has a vectors array");
    assert_eq!(entries.len(), 40, "published manifest stays frozen");

    for entry in entries {
        let file = entry["file"].as_str().expect("vector file name");
        let expected_verdict = entry["expected_verdict"]
            .as_str()
            .expect("expected verdict");
        let expected_code = entry["expected_code"].as_str();
        let require_anchor = entry["require_anchor"]
            .as_bool()
            .expect("require_anchor flag");

        let bundle = read_json(&vectors.join(file));
        let result = verify_bundle(&bundle, require_anchor);

        assert_eq!(
            result.verdict(),
            expected_verdict,
            "{file}: verdict {:?} != {expected_verdict}; errors={:?}",
            result.verdict(),
            result.errors
        );
        if let Some(code) = expected_code {
            assert!(
                result.codes().contains(&code),
                "{file}: expected error {code}, got {:?}",
                result.codes()
            );
        }
    }

    let candidate = read_json(&vectors.join("manifest-0.5.json"));
    for entry in candidate["vectors"].as_array().expect("candidate vectors") {
        let file = entry["file"].as_str().expect("vector file name");
        let expected = entry["expected_verdict"].as_str().expect("verdict");
        let bundle = read_json(&vectors.join(file));
        let result = verify_bundle(&bundle, false);
        assert_eq!(result.verdict(), expected, "candidate {file}: {:?}", result.errors);
        if let Some(code) = entry["expected_code"].as_str() {
            assert!(result.codes().contains(&code), "candidate {file}: {:?}", result.codes());
        }
    }

    let candidate = read_json(&vectors.join("manifest-0.6.json"));
    for entry in candidate["vectors"].as_array().expect("candidate vectors") {
        let file = entry["file"].as_str().expect("vector file name");
        let expected = entry["expected_verdict"].as_str().expect("verdict");
        let require_anchor = entry["require_anchor"]
            .as_bool()
            .expect("require_anchor flag");
        let bundle = read_json(&vectors.join(file));
        let result = verify_bundle(&bundle, require_anchor);
        assert_eq!(result.verdict(), expected, "candidate {file}: {:?}", result.errors);
        if let Some(code) = entry["expected_code"].as_str() {
            assert!(result.codes().contains(&code), "candidate {file}: {:?}", result.codes());
        }
    }
}

/// Mirrors the Python `TestChainHead` semantics beyond the verdict table.
#[test]
fn chain_head_semantics_match_python() {
    let vectors = repo_root().join("vectors");

    let bundle = read_json(&vectors.join("25d_head_anchor_missing.json"));
    let result = verify_bundle(&bundle, true);
    assert_eq!(result.verdict(), "PROVISIONAL");
    assert!(
        result.provisional_reasons.iter().any(|reason| reason == "head_anchor_missing"),
        "{:?}",
        result.provisional_reasons
    );

    let bundle = read_json(&vectors.join("24_authority_grant.json"));
    let result = verify_bundle(&bundle, false);
    assert_eq!(result.verdict(), "TRUSTED");
    assert!(!result.summary.contains_key("chain_head"));

    let bundle = read_json(&vectors.join("25f_head_anchor_valid.json"));
    let result = verify_bundle(&bundle, false);
    assert_eq!(result.verdict(), "TRUSTED");
    assert_eq!(
        result
            .summary
            .get("chain_head")
            .and_then(|head| head.get("anchored")),
        Some(&serde_json::json!("opentimestamps"))
    );

    let mut bundle = read_json(&vectors.join("25a_head_valid.json"));
    bundle["chain_head"] = serde_json::json!("not-an-object");
    let result = verify_bundle(&bundle, false);
    assert_eq!(result.verdict(), "UNTRUSTED");
    assert!(result.codes().contains(&"malformed"));
}

#[test]
fn malformed_bundles_fail_closed_without_panicking() {
    let cases: Vec<(&str, Value, &str)> = vec![
        ("empty array", serde_json::json!([]), "malformed"),
        ("string bundle", serde_json::json!("nope"), "malformed"),
        ("empty object", serde_json::json!({}), "version_unsupported"),
        (
            "missing receipts",
            serde_json::json!({"spec": "continuity-receipt/0.2"}),
            "malformed",
        ),
        (
            "empty receipts",
            serde_json::json!({"spec": "continuity-receipt/0.2", "receipts": []}),
            "malformed",
        ),
        (
            "unknown spec",
            serde_json::json!({"spec": "continuity-receipt/9.9", "receipts": [{}]}),
            "version_unsupported",
        ),
        (
            "non-object receipt",
            serde_json::json!({"spec": "continuity-receipt/0.2", "task_id": "t", "receipts": [42]}),
            "malformed",
        ),
        (
            "unknown record type",
            serde_json::json!({
                "spec": "continuity-receipt/0.2",
                "task_id": "t",
                "receipts": [{"spec": "continuity-receipt/0.2", "task_id": "t", "type": "nope", "seq": 0}]
            }),
            "unknown_type",
        ),
        (
            "too many receipts",
            serde_json::json!({
                "spec": "continuity-receipt/0.2",
                "task_id": "t",
                "receipts": vec![serde_json::json!({}); 10_001]
            }),
            "too_many_receipts",
        ),
        (
            "nesting too deep",
            {
                let mut deep = serde_json::json!("leaf");
                for _ in 0..100 {
                    deep = serde_json::json!({"next": deep});
                }
                serde_json::json!({"spec": "continuity-receipt/0.2", "task_id": "t", "deep": deep})
            },
            "nesting_too_deep",
        ),
    ];

    for (name, bundle, code) in cases {
        let result = verify_bundle(&bundle, false);
        assert_eq!(result.verdict(), "UNTRUSTED", "{name}: {bundle}");
        assert!(
            result.codes().contains(&code),
            "{name}: expected {code}, got {:?}",
            result.codes()
        );
    }
}

#[test]
fn verifier_clis_reject_duplicate_json_members() {
    let path = std::env::temp_dir().join(format!("continuity-receipt-duplicate-{}.json", std::process::id()));
    fs::write(&path, r#"{"spec":"continuity-receipt/0.4","nested":{"x":1,"x":2},"receipts":[]}"#).expect("write input");
    let bundle = std::process::Command::new(env!("CARGO_BIN_EXE_continuity-receipt-verify"))
        .arg(&path).output().expect("run bundle verifier");
    assert!(!bundle.status.success());
    assert!(String::from_utf8_lossy(&bundle.stdout).contains("malformed"));

    let verification = std::process::Command::new(env!("CARGO_BIN_EXE_continuity-receipt-verify-receipt"))
        .arg(&path).output().expect("run verification-receipt verifier");
    assert!(!verification.status.success());
    assert!(String::from_utf8_lossy(&verification.stderr).contains("duplicate JSON object member"));
    let _ = fs::remove_file(path);
}

#[test]
fn canonicalization_pins_the_subset() {
    use continuity_receipt::canon::{canonical_bytes, commit_field};

    let first = canonical_bytes(&serde_json::json!({
        "b": 1,
        "a": [1, 2, {"d": "x", "c": true}]
    }))
    .expect("canonicalizes");
    let second = canonical_bytes(&serde_json::json!({
        "a": [1, 2, {"c": true, "d": "x"}],
        "b": 1
    }))
    .expect("canonicalizes");
    assert_eq!(first, second);
    assert_eq!(first, br#"{"a":[1,2,{"c":true,"d":"x"}],"b":1}"#);

    let big: Value =
        serde_json::from_str(r#"{"n": 123456789012345678901234567890}"#).expect("big integer");
    assert_eq!(
        canonical_bytes(&big).expect("canonicalizes"),
        br#"{"n":123456789012345678901234567890}"#
    );

    let escaped = canonical_bytes(&serde_json::json!({"s": "a\"b\\c\u{1}f\n"})).expect("escapes");
    assert_eq!(escaped, br#"{"s":"a\"b\\c\u0001f\n"}"#);

    assert!(canonical_bytes(&serde_json::json!({"amount": 1.5})).is_err());
    assert!(commit_field("zz", &serde_json::json!(1)).is_err());
}

#[test]
fn truthful_observability_semantics_match_python() {
    let vectors = repo_root().join("vectors");

    // 27c with require_anchor=false -> TRUSTED + summary.unobservable_anchors
    let v27c = read_json(&vectors.join("27c_cross_layer_declared_only.json"));
    let res_default = verify_bundle(&v27c, false);
    assert_eq!(res_default.verdict(), "TRUSTED");
    assert_eq!(
        res_default.summary.get("unobservable_anchors"),
        Some(&serde_json::json!([format!("stiefel_ns3s:sha256:{}", "a".repeat(64))]))
    );

    // 27c with require_anchor=true -> PROVISIONAL + cross_layer_anchor_unverified:...
    let res_strict = verify_bundle(&v27c, true);
    assert_eq!(res_strict.verdict(), "PROVISIONAL");
    assert!(
        res_strict
            .provisional_reasons
            .iter()
            .any(|r| r == &format!("cross_layer_anchor_unverified:stiefel_ns3s:sha256:{}", "a".repeat(64))),
        "{:?}",
        res_strict.provisional_reasons
    );

    // 27d -> INSUFFICIENT_EVIDENCE with both erased_content:... and relation_unknown:...
    let v27d = read_json(&vectors.join("27d_relation_unknown_and_disclosed_erasure.json"));
    let res_27d = verify_bundle(&v27d, false);
    assert_eq!(res_27d.verdict(), "INSUFFICIENT_EVIDENCE");
    assert!(res_27d
        .insufficient_reasons
        .iter()
        .any(|r| r.starts_with("erased_content:")));
    assert!(res_27d
        .insufficient_reasons
        .iter()
        .any(|r| r == &format!("relation_unknown:sha256:{}", "b".repeat(64))));

    // 27b -> summary.unobservable_claims still recorded even though claim failed
    let v27b = read_json(&vectors.join("27b_unbacked_verification_claim.json"));
    let res_27b = verify_bundle(&v27b, false);
    assert_eq!(res_27b.verdict(), "UNTRUSTED");
    assert_eq!(res_27b.codes(), vec!["unbacked_verification_claim"]);
    assert_eq!(
        res_27b.summary.get("unobservable_claims"),
        Some(&serde_json::json!(["kernel_syscall_trace"]))
    );
}

#[test]
fn backed_refs_duplicate_receipt_id_anchored_and_07_refused() {
    let vectors = repo_root().join("vectors");
    let mut base = read_json(&vectors.join("27c_cross_layer_declared_only.json"));
    base.as_object_mut()
        .unwrap()
        .remove("cross_layer_anchors");
    let r0_digest = base["receipts"][1]["prev"]
        .as_str()
        .expect("r0 digest")
        .to_string();
    let r0_id = base["receipts"][0]["receipt_id"]
        .as_str()
        .expect("r0 id")
        .to_string();

    // 0.7 remains schema-only and is not yet in SUPPORTED_SPECS.
    let mut v07 = base.clone();
    v07["spec"] = serde_json::json!("continuity-receipt/0.7");
    let res_07 = verify_bundle(&v07, false);
    assert_eq!(res_07.verdict(), "UNTRUSTED");
    assert!(res_07.codes().contains(&"version_unsupported"));

    // Receipt-level cross_layer_anchors proof_attached backed by distinct sig-verified r0 vs unbacked.
    let mut cla_ok = base.clone();
    cla_ok["receipts"][3]["body"]["cross_layer_anchors"] = serde_json::json!([{
        "layer": "scitt",
        "anchor_type": "cose_vdp",
        "reference": r0_digest,
        "binding_mode": "proof_attached",
        "proof_ref": r0_digest,
    }]);
    let res_cla_ok = verify_bundle(&cla_ok, false);
    assert!(!res_cla_ok.codes().contains(&"unbacked_verification_claim"));

    let mut cla_bad = cla_ok.clone();
    cla_bad["receipts"][3]["body"]["cross_layer_anchors"][0]["proof_ref"] =
        serde_json::json!(format!("sha256:{}", "9".repeat(64)));
    let res_cla_bad = verify_bundle(&cla_bad, false);
    assert!(res_cla_bad.codes().contains(&"unbacked_verification_claim"));

    // Break r0 signature so r0 is excluded from sig_refs while preserving r0's unsigned digest.
    let mut unanchored = base.clone();
    unanchored["receipts"][0]["sig"]["value"] = serde_json::json!("A".repeat(86));
    unanchored["receipts"][3]["body"]["negative_scope"] = serde_json::json!({
        "claims": [{"item": "egress_isolated", "status": "verified", "proof_ref": r0_digest}]
    });
    let res_unanchored = verify_bundle(&unanchored, false);
    assert!(res_unanchored.codes().contains(&"bad_signature"));
    assert!(res_unanchored.codes().contains(&"unbacked_verification_claim"));

    // Anchoring r0 in anchors[] backs proof_ref via anchor_refs independently of sig_refs.
    let mut anchored = unanchored.clone();
    anchored["anchors"] = serde_json::json!([{
        "target": r0_id,
        "hash": r0_digest,
        "anchor": {"type": "opentimestamps", "proof": "demo"},
    }]);
    let res_anchored = verify_bundle(&anchored, false);
    assert!(res_anchored.codes().contains(&"bad_signature"));
    assert!(!res_anchored.codes().contains(&"unbacked_verification_claim"));

    // Duplicate receipt_id whose later entry is malformed/undigestible clears the last-wins anchor target.
    let mut dup_malformed = anchored.clone();
    dup_malformed["receipts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "spec": "continuity-receipt/0.6",
            "receipt_id": r0_id,
            "type": "unknown.malformed",
        }));
    let res_dup = verify_bundle(&dup_malformed, false);
    assert!(res_dup.codes().contains(&"unbacked_verification_claim"));
}
