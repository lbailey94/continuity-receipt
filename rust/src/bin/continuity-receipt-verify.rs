//! CLI: `continuity-receipt-verify <bundle.json> [--require-anchor] [--fail-fast] [--eval-time <RFC3339-UTC>] [--revocations <PATH> ...]`.
//!
//! Prints the same JSON shape as `python3 -m continuity_receipt.verify` and
//! exits `0` iff the verdict is `TRUSTED`, else `1`.

use std::process::ExitCode;

use continuity_receipt::revocations::load_and_merge;
use continuity_receipt::strict_json;
use continuity_receipt::verify::{verify_bundle_with_options, VerifyOptions, VerifyResult};
use serde_json::{json, Value};

const USAGE: &str = "usage: continuity-receipt-verify <bundle.json> [--require-anchor] [--fail-fast] [--eval-time <RFC3339-UTC>] [--revocations <PATH>]";

fn main() -> ExitCode {
    let mut bundle_path: Option<String> = None;
    let mut require_anchor = false;
    let mut fail_fast = false;
    let mut eval_time: Option<String> = None;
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
        match argument.as_str() {
            "--require-anchor" => require_anchor = true,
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
    print_result(&result);
    if result.verdict() == "TRUSTED" {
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
