//! CLI: `continuity-receipt-verify <bundle.json> [--require-anchor] [--require-freshness] [--fail-fast] [--eval-time <RFC3339-UTC>] [--revocations <PATH> ...] [--expected-head <DIGEST>]`.
//!
//! Prints the same JSON shape as `python3 -m continuity_receipt.verify` and
//! exits `0` iff the final verdict is `TRUSTED`, else `1`.

use std::process::ExitCode;

use continuity_receipt::canon::{canonical_bytes, sha256_prefixed};
use continuity_receipt::revocations::load_and_merge;
use continuity_receipt::strict_json;
use continuity_receipt::verify::{verify_bundle_with_options, VerifyOptions, VerifyResult};
use serde_json::{json, Value};

const USAGE: &str = "usage: continuity-receipt-verify <bundle.json> [--require-anchor] [--require-freshness] [--fail-fast] [--eval-time <RFC3339-UTC>] [--revocations <PATH>] [--expected-head <DIGEST>]";

fn compute_bundle_head_digest(bundle: &Value) -> Option<String> {
    if let Some(digest) = bundle
        .get("chain_head")
        .and_then(|v| v.get("digest"))
        .and_then(Value::as_str)
    {
        return Some(digest.to_string());
    }
    let last = bundle.get("receipts")?.as_array()?.last()?.as_object()?;
    let mut unsigned = last.clone();
    unsigned.remove("sig");
    let bytes = canonical_bytes(&Value::Object(unsigned)).ok()?;
    Some(sha256_prefixed(&bytes))
}

fn main() -> ExitCode {
    let mut bundle_path: Option<String> = None;
    let mut require_anchor = false;
    let mut require_freshness = false;
    let mut fail_fast = false;
    let mut eval_time: Option<String> = None;
    let mut expected_head: Option<String> = None;
    let mut revocation_paths: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        if let Some(value) = argument.strip_prefix("--eval-time=") {
            eval_time = Some(value.to_string());
            continue;
        }
        if let Some(value) = argument.strip_prefix("--revocations=") {
            revocation_paths.push(value.to_string());
            continue;
        }
        if let Some(value) = argument.strip_prefix("--expected-head=") {
            expected_head = Some(value.to_string());
            continue;
        }
        match argument.as_str() {
            "--require-anchor" => require_anchor = true,
            "--require-freshness" => require_freshness = true,
            "--fail-fast" => fail_fast = true,
            "--eval-time" => {
                let Some(value) = args.next() else {
                    eprintln!(
                        "continuity-receipt-verify: error: --eval-time needs a value\n{USAGE}"
                    );
                    return ExitCode::from(2);
                };
                eval_time = Some(value);
            }
            "--expected-head" => {
                let Some(value) = args.next() else {
                    eprintln!(
                        "continuity-receipt-verify: error: --expected-head needs a value\n{USAGE}"
                    );
                    return ExitCode::from(2);
                };
                expected_head = Some(value);
            }
            "--revocations" => {
                let Some(value) = args.next() else {
                    eprintln!(
                        "continuity-receipt-verify: error: --revocations needs a value\n{USAGE}"
                    );
                    return ExitCode::from(2);
                };
                revocation_paths.push(value);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') && other != "-" => {
                eprintln!(
                    "continuity-receipt-verify: error: unrecognized argument: {other}\n{USAGE}"
                );
                return ExitCode::from(2);
            }
            other => {
                if bundle_path.is_some() {
                    eprintln!(
                        "continuity-receipt-verify: error: unexpected extra argument: {other}\n{USAGE}"
                    );
                    return ExitCode::from(2);
                }
                bundle_path = Some(other.to_string());
            }
        }
    }

    let Some(path) = bundle_path else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let external = if revocation_paths.is_empty() {
        None
    } else {
        match load_and_merge(&revocation_paths) {
            Ok(statements) => Some(statements),
            Err(error) => {
                print_json(&json!({
                    "verdict": "INSUFFICIENT_EVIDENCE",
                    "errors": [{"code": error.code, "detail": error.detail}],
                }));
                return ExitCode::from(1);
            }
        }
    };

    const MAX_BUNDLE_BYTES: u64 = 8 * 1024 * 1024;
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.len() > MAX_BUNDLE_BYTES => {
            print_result(&VerifyResult::coded(
                "bundle_too_large",
                format!("{} bytes exceeds limit {MAX_BUNDLE_BYTES}", metadata.len()),
            ));
            return ExitCode::from(1);
        }
        _ => {}
    }

    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("continuity-receipt-verify: error: cannot read {path}: {error}");
            return ExitCode::from(1);
        }
    };

    let bundle: Value = match strict_json::from_str(&text) {
        Ok(bundle) => bundle,
        Err(error) => {
            let message = error.to_string();
            let code = if message.contains("recursion limit exceeded")
                || message.contains("JSON nesting exceeds parser limit")
            {
                "nesting_too_deep"
            } else {
                "malformed"
            };
            print_result(&VerifyResult::coded(
                code,
                format!("bundle is not valid JSON: {message}"),
            ));
            return ExitCode::from(1);
        }
    };

    let result = verify_bundle_with_options(
        &bundle,
        &VerifyOptions {
            require_anchor,
            fail_fast,
            eval_time: eval_time.as_deref(),
            external_revocations: external.as_deref(),
        },
    );
    let mut output = result.as_dict();
    let mut head_ok = true;
    let mut freshness = "unpinned";
    if let Some(expected_raw) = expected_head.as_deref() {
        let norm_expected = if expected_raw.starts_with("sha256:") {
            expected_raw.to_string()
        } else {
            format!("sha256:{expected_raw}")
        };
        let is_valid_hex = norm_expected.len() == 71
            && norm_expected[7..].bytes().all(|b| b.is_ascii_hexdigit());
        let actual = compute_bundle_head_digest(&bundle);
        if !is_valid_hex || actual.as_deref() != Some(norm_expected.to_ascii_lowercase().as_str()) {
            head_ok = false;
            freshness = "head_mismatch";
            if let Some(obj) = output.as_object_mut() {
                obj.insert(
                    "verdict".to_string(),
                    Value::String("UNTRUSTED_HEAD_MISMATCH".to_string()),
                );
                obj.insert(
                    "closed_verdict".to_string(),
                    Value::String("UNTRUSTED".to_string()),
                );
                obj.insert(
                    "reason_code".to_string(),
                    Value::String("UNTRUSTED_HEAD_MISMATCH".to_string()),
                );
                let errs = obj
                    .entry("errors".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = errs.as_array_mut() {
                    arr.push(json!({
                        "code": "expected_head_mismatch",
                        "detail": format!(
                            "expected head {norm_expected}, got {}",
                            actual.as_deref().unwrap_or("<none>")
                        ),
                    }));
                }
            }
        } else {
            freshness = "pinned";
        }
        if let Some(summary) = output
            .as_object_mut()
            .and_then(|o| o.get_mut("summary"))
            .and_then(Value::as_object_mut)
        {
            summary.insert("expected_head_match".to_string(), Value::Bool(head_ok));
            if let Some(a) = actual {
                summary.insert("actual_head_digest".to_string(), Value::String(a));
            }
        }
    } else if output
        .get("summary")
        .and_then(|s| s.get("chain_head"))
        .and_then(|h| h.get("anchored"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        freshness = "declared_anchor_unverified";
    }
    if let Some(obj) = output.as_object_mut() {
        obj.insert("freshness".to_string(), Value::String(freshness.to_string()));
        if require_freshness
            && head_ok
            && obj.get("verdict").and_then(Value::as_str) == Some("TRUSTED")
            && freshness != "pinned"
        {
            let reason = if freshness == "declared_anchor_unverified" {
                "head_anchor_unverified"
            } else {
                "unpinned_rollback"
            };
            obj.insert("verdict".to_string(), Value::String("PROVISIONAL".to_string()));
            let prov = obj
                .entry("provisional_reasons".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = prov.as_array_mut() {
                arr.push(Value::String(reason.to_string()));
            }
        }
    }
    let final_verdict = output
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("UNTRUSTED");
    let ok = head_ok && final_verdict == "TRUSTED";
    print_json(&output);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_result(result: &VerifyResult) {
    print_json(&result.as_dict());
}

fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(error) => {
            eprintln!("continuity-receipt-verify: error: cannot serialize result: {error}");
        }
    }
}
