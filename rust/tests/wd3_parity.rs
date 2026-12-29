//! WD3 parity, audit-vs-fail-fast, eval_time snapshot replay, offline
//! revocation distribution, and PHI-safe selective-disclosure tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use continuity_receipt::canon::{canonical_bytes, sha256_prefixed};
use continuity_receipt::disclose::{attach, deterministic_seed, did_from_signing_key, redact, reveal};
use continuity_receipt::revocations::{
    load_and_merge, load_statements, merge_statements, MAX_DOCUMENT_BYTES,
};
use continuity_receipt::verify::{verify_bundle, verify_bundle_with_options, VerifyOptions};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("vectors")
}

fn read_json(path: &Path) -> Value {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("cannot parse {}: {error}", path.display()))
}

fn all_manifest_entries() -> Vec<Value> {
    let dir = vectors_dir();
    let mut entries = Vec::new();
    for name in ["manifest.json", "manifest-0.5.json", "manifest-0.6.json"] {
        let manifest = read_json(&dir.join(name));
        let items = manifest["vectors"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} missing vectors array"));
        entries.extend(items.iter().cloned());
    }
    entries
}

fn gate_key() -> SigningKey {
    SigningKey::from_bytes(&deterministic_seed("gate-1"))
}

fn sign_revocation_statement(key: &SigningKey, revoked_at: &str, reason: Option<&str>) -> Value {
    let did = did_from_signing_key(key);
    let mut map = Map::new();
    map.insert("key".to_string(), json!(did));
    map.insert("revoked_at".to_string(), json!(revoked_at));
    if let Some(reason) = reason {
        map.insert("reason".to_string(), json!(reason));
    }
    let message = canonical_bytes(&Value::Object(map.clone())).expect("canonical statement");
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

fn write_revocation_doc(path: &Path, statements: &[Value]) {
    let doc = json!({
        "kind": "continuity-receipt-revocations",
        "version": 1,
        "statements": statements,
    });
    fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).expect("write revocation doc");
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cr-wd3-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn resign_chain_from_zero(bundle: &mut Value, key: &SigningKey) {
    let did = did_from_signing_key(key);
    let receipts = bundle["receipts"].as_array_mut().expect("receipts array");
    let mut prev: Option<String> = None;
    for (index, slot) in receipts.iter_mut().enumerate() {
        let obj = slot.as_object_mut().expect("receipt object");
        obj.insert("seq".to_string(), json!(index));
        obj.insert("prev".to_string(), prev.clone().map_or(Value::Null, Value::String));
        obj.remove("sig");
        let raw = canonical_bytes(&Value::Object(obj.clone())).expect("canonical unsigned");
        let sig = key.sign(&raw);
        obj.insert(
            "sig".to_string(),
            json!({
                "alg": "ed25519",
                "key": did,
                "value": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            }),
        );
        prev = Some(sha256_prefixed(&raw));
    }
}

#[test]
fn eighty_vectors_exact_verdicts_and_ordered_error_codes() {
    let entries = all_manifest_entries();
    assert_eq!(entries.len(), 84, "expected 84 vectors across 3 manifests");

    let dir = vectors_dir();
    let mut multi_code_observed: Vec<(String, Vec<String>)> = Vec::new();

    for entry in &entries {
        let file = entry["file"].as_str().expect("file");
        let expected_verdict = entry["expected_verdict"].as_str().expect("expected_verdict");
        let expected_code = entry["expected_code"].as_str();
        let require_anchor = entry["require_anchor"].as_bool().expect("require_anchor");

        let bundle = read_json(&dir.join(file));
        let result = verify_bundle_with_options(
            &bundle,
            &VerifyOptions {
                require_anchor,
                ..Default::default()
            },
        );
        assert_eq!(
            result.verdict(),
            expected_verdict,
            "{file}: verdict {:?} != {expected_verdict}; errors={:?}",
            result.verdict(),
            result.errors
        );
        assert!(
            !result.summary.contains_key("fail_fast"),
            "{file}: default exhaustive mode must omit summary.fail_fast"
        );
        if let Some(code) = expected_code {
            assert_eq!(
                result.codes().first().copied(),
                Some(code),
                "{file}: primary error mismatch: {:?}",
                result.codes()
            );
        } else {
            assert!(
                result.errors.is_empty(),
                "{file}: non-UNTRUSTED vector emitted errors: {:?}",
                result.errors
            );
        }
        if let Some(expected_codes) = entry.get("expected_codes").and_then(Value::as_array) {
            let expected: Vec<&str> = expected_codes
                .iter()
                .map(|v| v.as_str().expect("code string"))
                .collect();
            assert_eq!(
                result.codes(),
                expected,
                "{file}: ordered error codes mismatch"
            );
        }
        if result.errors.len() > 1 {
            multi_code_observed.push((
                file.to_string(),
                result.codes().into_iter().map(str::to_string).collect(),
            ));
        }
    }

    let expected_multi: Vec<(&str, Vec<&str>)> = vec![
        ("03_tampered_body.json", vec!["bad_signature", "chain_break"]),
        (
            "14a_revoked_key.json",
            vec!["key_revoked", "key_revoked", "key_revoked", "key_revoked"],
        ),
        (
            "17b_offeree_mismatch.json",
            vec!["offeree_mismatch", "agreement_issuer_mismatch"],
        ),
        (
            "22f_legacy_state_type.json",
            vec!["unknown_type", "chain_break"],
        ),
        (
            "24c_authority_before_grant.json",
            vec!["authority_before_grant", "authority_before_grant"],
        ),
        (
            "24e_authority_agent_mismatch.json",
            vec!["authority_agent_mismatch", "authority_agent_mismatch"],
        ),
        (
            "24g_legacy_authority_type.json",
            vec!["unknown_type", "chain_break"],
        ),
    ];

    assert_eq!(
        multi_code_observed.len(),
        expected_multi.len(),
        "unexpected multi-code vectors: {multi_code_observed:?}"
    );
    for (file, expected_codes) in expected_multi {
        let found = multi_code_observed
            .iter()
            .find(|(name, _)| name == file)
            .unwrap_or_else(|| panic!("missing multi-code vector {file}"));
        let actual: Vec<&str> = found.1.iter().map(String::as_str).collect();
        assert_eq!(actual, expected_codes, "{file}");
    }
}

#[test]
fn fail_fast_returns_single_primary_error_on_all_42_untrusted_vectors() {
    let entries = all_manifest_entries();
    let dir = vectors_dir();
    let mut untrusted_count = 0usize;

    for entry in &entries {
        let file = entry["file"].as_str().expect("file");
        let expected_verdict = entry["expected_verdict"].as_str().expect("expected_verdict");
        let expected_code = entry["expected_code"].as_str();
        let require_anchor = entry["require_anchor"].as_bool().expect("require_anchor");

        let bundle = read_json(&dir.join(file));
        let result = verify_bundle_with_options(
            &bundle,
            &VerifyOptions {
                require_anchor,
                fail_fast: true,
                ..Default::default()
            },
        );
        assert_eq!(result.verdict(), expected_verdict, "{file}");
        assert_eq!(
            result.summary.get("fail_fast"),
            Some(&json!(true)),
            "{file}: fail_fast=true must set summary.fail_fast=true"
        );
        for key in ["receipts", "types", "issuers", "terminated", "settled"] {
            assert!(
                result.summary.contains_key(key),
                "{file}: missing standard summary field {key} in fail_fast mode"
            );
        }
        if expected_verdict == "UNTRUSTED" {
            untrusted_count += 1;
            let primary = expected_code.expect("UNTRUSTED vector has expected_code");
            assert_eq!(
                result.errors.len(),
                1,
                "{file}: fail_fast must stop after 1 error, got {:?}",
                result.errors
            );
            assert_eq!(result.codes(), vec![primary], "{file}");
        }
    }
    assert_eq!(untrusted_count, 44, "expected 44 UNTRUSTED vectors");

    // Non-parseable / early-rejection bundles under fail_fast=true
    let early = verify_bundle_with_options(
        &json!({}),
        &VerifyOptions {
            fail_fast: true,
            ..Default::default()
        },
    );
    assert_eq!(early.verdict(), "UNTRUSTED");
    assert_eq!(early.codes(), vec!["version_unsupported"]);
    assert_eq!(early.summary.get("fail_fast"), Some(&json!(true)));
}

#[test]
fn eval_time_and_offline_revocation_snapshot_replay() {
    let dir = vectors_dir();
    let minimal = read_json(&dir.join("01_happy_minimal.json"));
    // Receipts in 01_happy_minimal.json are issued at 2026-09-23T20:38:57Z.
    let key = gate_key();
    let did = did_from_signing_key(&key);

    // 1. Invalid eval_time -> UNTRUSTED malformed
    for bad_ts in [
        "not-a-timestamp",
        "2026-09-23T20:38:57+02:00",
        "2026-02-30T00:00:00Z",
    ] {
        let res = verify_bundle_with_options(
            &minimal,
            &VerifyOptions {
                eval_time: Some(bad_ts),
                ..Default::default()
            },
        );
        assert_eq!(res.verdict(), "UNTRUSTED", "{bad_ts}");
        assert_eq!(res.codes(), vec!["malformed"], "{bad_ts}");
    }

    // 2. eval_time before receipts' issued_at -> INSUFFICIENT_EVIDENCE after_eval_time:<rid>
    let early = verify_bundle_with_options(
        &minimal,
        &VerifyOptions {
            eval_time: Some("2026-09-23T20:00:00Z"),
            ..Default::default()
        },
    );
    assert_eq!(early.verdict(), "INSUFFICIENT_EVIDENCE");
    assert_eq!(
        early.summary.get("evaluation"),
        Some(&json!({"eval_time": "2026-09-23T20:00:00Z"}))
    );
    let expected_ids: Vec<String> = minimal["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| format!("after_eval_time:{}", r["receipt_id"].as_str().unwrap()))
        .collect();
    assert_eq!(early.insufficient_reasons, expected_ids);

    // 3. Offline revocation snapshot replay
    // Statement revokes gate-1 at 2026-09-23T20:30:00Z (before receipt issued_at 20:38:57Z),
    // and a second statement revokes at 2026-09-24T00:00:00Z.
    let stmt_before = sign_revocation_statement(&key, "2026-09-23T20:30:00Z", Some("compromise"));
    let stmt_future = sign_revocation_statement(&key, "2026-09-24T00:00:00Z", Some("rotation"));

    let tmp = temp_dir("rev");
    let doc1 = tmp.join("rev1.json");
    let doc2 = tmp.join("rev2.json");
    // Include duplicate stmt_future across both docs to verify canonical deduplication.
    write_revocation_doc(&doc1, std::slice::from_ref(&stmt_future));
    write_revocation_doc(&doc2, std::slice::from_ref(&stmt_future));

    let merged = load_and_merge(&[
        doc1.to_string_lossy().into_owned(),
        doc2.to_string_lossy().into_owned(),
    ])
    .expect("load_and_merge");
    assert_eq!(merged.len(), 1, "canonical deduplication across files");

    // Replay at 2026-09-23T21:00:00Z: stmt_future (2026-09-24) is filtered out -> TRUSTED
    let replay_ok = verify_bundle_with_options(
        &minimal,
        &VerifyOptions {
            eval_time: Some("2026-09-23T21:00:00Z"),
            external_revocations: Some(&merged),
            ..Default::default()
        },
    );
    assert_eq!(replay_ok.verdict(), "TRUSTED");
    assert_eq!(
        replay_ok.summary.get("evaluation"),
        Some(&json!({
            "eval_time": "2026-09-23T21:00:00Z",
            "revocations_applied": 0,
            "revocations_total": 1,
        }))
    );

    // Replay at 2026-09-23T21:00:00Z with stmt_before (2026-09-23T20:30:00Z <= eval_time) -> UNTRUSTED key_revoked
    let doc_mixed = tmp.join("rev_mixed.json");
    write_revocation_doc(&doc_mixed, &[stmt_before.clone(), stmt_future.clone()]);
    let mixed = load_statements(doc_mixed.to_str().unwrap()).expect("load mixed");
    let replay_revoked = verify_bundle_with_options(
        &minimal,
        &VerifyOptions {
            eval_time: Some("2026-09-23T21:00:00Z"),
            external_revocations: Some(&mixed),
            ..Default::default()
        },
    );
    assert_eq!(replay_revoked.verdict(), "UNTRUSTED");
    assert!(replay_revoked.codes().contains(&"key_revoked"));
    assert_eq!(
        replay_revoked.summary.get("evaluation"),
        Some(&json!({
            "eval_time": "2026-09-23T21:00:00Z",
            "revocations_applied": 1,
            "revocations_total": 2,
        }))
    );

    // Forged revocation statement even after eval_time MUST fail closed with bad_revocation
    let other_key = SigningKey::from_bytes(&deterministic_seed("agent-1"));
    let mut forged = sign_revocation_statement(&other_key, "2099-01-01T00:00:00Z", None);
    forged["key"] = json!(did);
    let forged_res = verify_bundle_with_options(
        &minimal,
        &VerifyOptions {
            eval_time: Some("2026-09-23T21:00:00Z"),
            external_revocations: Some(&[forged]),
            ..Default::default()
        },
    );
    assert_eq!(forged_res.verdict(), "UNTRUSTED");
    assert_eq!(forged_res.codes(), vec!["bad_revocation"]);

    // Loader error codes
    let missing_err = load_statements(tmp.join("does-not-exist.json").to_str().unwrap()).unwrap_err();
    assert_eq!(missing_err.code, "revocations_unreachable");

    let bad_doc_path = tmp.join("bad-kind.json");
    fs::write(&bad_doc_path, r#"{"kind":"wrong","version":1,"statements":[]}"#).unwrap();
    let bad_doc_err = load_statements(bad_doc_path.to_str().unwrap()).unwrap_err();
    assert_eq!(bad_doc_err.code, "bad_revocations_document");

    let dup_doc_path = tmp.join("dup.json");
    fs::write(
        &dup_doc_path,
        r#"{"kind":"continuity-receipt-revocations","version":1,"version":1,"statements":[]}"#,
    )
    .unwrap();
    assert_eq!(
        load_statements(dup_doc_path.to_str().unwrap()).unwrap_err().code,
        "bad_revocations_document"
    );

    let big_doc_path = tmp.join("too-big.json");
    fs::write(&big_doc_path, vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap();
    assert_eq!(
        load_statements(big_doc_path.to_str().unwrap()).unwrap_err().code,
        "revocations_too_large"
    );

    // merge_statements preserves non-object entries for fail-closed handling
    let merged_bad = merge_statements([vec![json!(42)].as_slice()]);
    assert_eq!(merged_bad, vec![json!(42)]);

    // CLI parity: continuity-receipt-verify & continuity-receipt-disclose verify
    let bundle_path = dir.join("01_happy_minimal.json");
    for bin in [
        env!("CARGO_BIN_EXE_continuity-receipt-verify"),
        env!("CARGO_BIN_EXE_continuity-receipt-disclose"),
    ] {
        let mut cmd = Command::new(bin);
        if bin.ends_with("continuity-receipt-disclose") {
            cmd.arg("verify").arg("--bundle").arg(&bundle_path);
        } else {
            cmd.arg(&bundle_path);
        }
        let ok_out = cmd
            .arg("--eval-time")
            .arg("2026-09-23T21:00:00Z")
            .arg("--revocations")
            .arg(&doc1)
            .arg("--revocations")
            .arg(&doc2)
            .output()
            .expect("run CLI");
        assert!(ok_out.status.success(), "{bin}: {:?}", ok_out);
        let parsed: Value = serde_json::from_slice(&ok_out.stdout).expect("json");
        assert_eq!(parsed["verdict"], "TRUSTED");
        assert_eq!(parsed["summary"]["evaluation"]["revocations_total"], 1);
        assert_eq!(parsed["summary"]["evaluation"]["revocations_applied"], 0);

        // Unreachable revocations -> INSUFFICIENT_EVIDENCE JSON
        let mut err_cmd = Command::new(bin);
        if bin.ends_with("continuity-receipt-disclose") {
            err_cmd.arg("verify").arg("--bundle").arg(&bundle_path);
        } else {
            err_cmd.arg(&bundle_path);
        }
        let err_out = err_cmd
            .arg("--revocations")
            .arg(tmp.join("missing.json"))
            .output()
            .expect("run CLI missing rev");
        assert!(!err_out.status.success());
        let err_parsed: Value = serde_json::from_slice(&err_out.stdout).expect("json");
        assert_eq!(err_parsed["verdict"], "INSUFFICIENT_EVIDENCE");
        assert_eq!(err_parsed["errors"][0]["code"], "revocations_unreachable");
    }

    // --fail-fast CLI flag on 03_tampered_body.json
    let tampered_path = dir.join("03_tampered_body.json");
    let ff_out = Command::new(env!("CARGO_BIN_EXE_continuity-receipt-verify"))
        .arg(&tampered_path)
        .arg("--fail-fast")
        .output()
        .expect("run verify --fail-fast");
    assert!(!ff_out.status.success());
    let ff_json: Value = serde_json::from_slice(&ff_out.stdout).expect("json");
    assert_eq!(ff_json["verdict"], "UNTRUSTED");
    assert_eq!(ff_json["errors"].as_array().unwrap().len(), 1);
    assert_eq!(ff_json["errors"][0]["code"], "bad_signature");
    assert_eq!(ff_json["summary"]["fail_fast"], true);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn phi_safe_selective_disclosure_invariants() {
    let dir = vectors_dir();
    let mut bundle = read_json(&dir.join("02_happy_full.json"));
    let phi_mrn = "MRN-PHI-84729";
    let phi_dob = "1984-07-19";
    let phi_note = "diagnosis:acute-rhinitis";
    let phi_salt = "aa11bb22cc33dd44ee55ff6677889900";
    let spec_salt = "11223344556677889900aabbccddeeff";

    // Attach optional PHI payload onto receipt 0 and re-sign chain from 0.
    bundle["receipts"][0]["body"]["patient_phi"] = json!({
        "mrn": phi_mrn,
        "dob": phi_dob,
        "note": phi_note,
    });
    let key = gate_key();
    resign_chain_from_zero(&mut bundle, &key);
    assert_eq!(verify_bundle(&bundle, false).verdict(), "TRUSTED");

    // 1. Required fields cannot be redacted.
    let err = redact(
        &bundle,
        &["receipts[1].body.action".to_string()],
        None,
        Some(&key),
    )
    .expect_err("required field redaction must fail");
    assert!(err.to_string().contains("required field"));

    // 2. Redact PHI field and non-PHI optional field.
    let phi_path = "receipts[0].body.patient_phi";
    let spec_path = "receipts[3].body.spec_ref";
    let mut salts = Map::new();
    salts.insert(phi_path.to_string(), json!(phi_salt));
    salts.insert(spec_path.to_string(), json!(spec_salt));

    let (redacted, map) = redact(
        &bundle,
        &[phi_path.to_string(), spec_path.to_string()],
        Some(&salts),
        Some(&key),
    )
    .expect("redact");

    // 3. Zero-leakage on redacted bundle and its VerifyResult.as_dict().
    let redacted_text = serde_json::to_string(&redacted).unwrap();
    let redacted_res = verify_bundle(&redacted, false);
    assert_eq!(redacted_res.verdict(), "PROVISIONAL");
    let res_text = serde_json::to_string(&redacted_res.as_dict()).unwrap();
    for secret in [phi_mrn, phi_dob, phi_note, phi_salt, spec_salt] {
        assert!(!redacted_text.contains(secret), "redacted bundle leaked {secret}");
        assert!(!res_text.contains(secret), "verify result leaked {secret}");
    }

    // 4. Minimal reveal isolates only requested path without leaking PHI plaintext or salt.
    let package = reveal(&redacted, &map, &[spec_path.to_string()]).expect("reveal");
    let pkg_map = package["disclosure_map"].as_object().unwrap();
    assert_eq!(pkg_map.len(), 1);
    assert!(pkg_map.contains_key(spec_path));
    assert!(!pkg_map.contains_key(phi_path));
    let pkg_res = verify_bundle(&package, false);
    assert_eq!(pkg_res.verdict(), "PROVISIONAL");
    assert_eq!(
        pkg_res.provisional_reasons,
        vec![format!("redacted_without_disclosure:{phi_path}")]
    );
    let pkg_text = serde_json::to_string(&package).unwrap();
    let pkg_res_text = serde_json::to_string(&pkg_res.as_dict()).unwrap();
    for secret in [phi_mrn, phi_dob, phi_note, phi_salt] {
        assert!(!pkg_text.contains(secret), "minimal reveal leaked {secret}");
        assert!(!pkg_res_text.contains(secret), "minimal reveal verify leaked {secret}");
    }

    // 5. Full attach verifies TRUSTED.
    let full = attach(&redacted, &map).expect("attach");
    assert_eq!(verify_bundle(&full, false).verdict(), "TRUSTED");

    // 6. commit_mismatch when disclosed value or salt is tampered.
    let mut bad_commit = full.clone();
    bad_commit["disclosure_map"][phi_path]["value"]["mrn"] = json!("MRN-TAMPERED");
    let bad_res = verify_bundle(&bad_commit, false);
    assert_eq!(bad_res.verdict(), "UNTRUSTED");
    assert_eq!(bad_res.codes(), vec!["commit_mismatch"]);

    // 7. erased: true with intact signatures -> INSUFFICIENT_EVIDENCE (erased_content:<path>).
    let mut erased_bundle = redacted.clone();
    erased_bundle["receipts"][0]["body"]["patient_phi"]["erased"] = json!(true);
    resign_chain_from_zero(&mut erased_bundle, &key);
    let erased_res = verify_bundle(&erased_bundle, false);
    assert_eq!(erased_res.verdict(), "INSUFFICIENT_EVIDENCE");
    assert!(erased_res.errors.is_empty());
    assert!(erased_res
        .insufficient_reasons
        .contains(&format!("erased_content:{phi_path}")));

    // Also verify frozen vector 09_erased_content.json.
    let v09 = read_json(&dir.join("09_erased_content.json"));
    let v09_res = verify_bundle(&v09, false);
    assert_eq!(v09_res.verdict(), "INSUFFICIENT_EVIDENCE");
    assert!(v09_res.errors.is_empty());
    assert!(v09_res
        .insufficient_reasons
        .iter()
        .any(|r| r.starts_with("erased_content:")));
}
