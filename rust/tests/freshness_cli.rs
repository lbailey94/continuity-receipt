//! Integration tests for SCITT-02 freshness fields and `--require-freshness` CLI parity.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const HAPPY_HEAD: &str = "sha256:08f42e5529b3eacd461da6832a297c0169af86c919b33f350597b0b2f7805a2d";
const WRONG_HEAD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("vectors")
        .join(name)
}

fn run_cli(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_continuity-receipt-verify"))
        .args(args)
        .output()
        .expect("run continuity-receipt-verify");
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    (code, val)
}

#[test]
fn unpinned_default_emits_freshness_unpinned() {
    let bundle = vector_path("01_happy_minimal.json");
    let (code, data) = run_cli(&[bundle.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(data["verdict"], "TRUSTED");
    assert_eq!(data["freshness"], "unpinned");
}

#[test]
fn require_freshness_unpinned_returns_provisional() {
    let bundle = vector_path("01_happy_minimal.json");
    let (code, data) = run_cli(&[bundle.to_str().unwrap(), "--require-freshness"]);
    assert_eq!(code, 1);
    assert_eq!(data["verdict"], "PROVISIONAL");
    assert_eq!(data["freshness"], "unpinned");
    let reasons = data["provisional_reasons"].as_array().expect("provisional_reasons array");
    assert!(reasons.iter().any(|r| r.as_str() == Some("unpinned_rollback")));
}

#[test]
fn require_freshness_pinned_match_returns_trusted() {
    let bundle = vector_path("01_happy_minimal.json");
    let (code, data) = run_cli(&[
        bundle.to_str().unwrap(),
        "--expected-head",
        HAPPY_HEAD,
        "--require-freshness",
    ]);
    assert_eq!(code, 0);
    assert_eq!(data["verdict"], "TRUSTED");
    assert_eq!(data["freshness"], "pinned");
    assert_eq!(data["summary"]["expected_head_match"], true);
    assert_eq!(data["summary"]["actual_head_digest"], HAPPY_HEAD);
}

#[test]
fn expected_head_mismatch_emits_closed_verdict_and_freshness() {
    let bundle = vector_path("01_happy_minimal.json");
    let (code, data) = run_cli(&[bundle.to_str().unwrap(), "--expected-head", WRONG_HEAD]);
    assert_eq!(code, 1);
    assert_eq!(data["verdict"], "UNTRUSTED_HEAD_MISMATCH");
    assert_eq!(data["closed_verdict"], "UNTRUSTED");
    assert_eq!(data["reason_code"], "UNTRUSTED_HEAD_MISMATCH");
    assert_eq!(data["freshness"], "head_mismatch");
    assert_eq!(data["summary"]["expected_head_match"], false);
}

#[test]
fn require_freshness_declared_anchor_without_pin_returns_provisional() {
    let bundle = vector_path("25b_head_anchored.json");
    if !bundle.exists() {
        return;
    }
    let (code, data) = run_cli(&[bundle.to_str().unwrap(), "--require-freshness"]);
    assert_eq!(code, 1);
    assert_eq!(data["verdict"], "PROVISIONAL");
    assert_eq!(data["freshness"], "declared_anchor_unverified");
    let reasons = data["provisional_reasons"].as_array().expect("provisional_reasons array");
    assert!(reasons.iter().any(|r| r.as_str() == Some("head_anchor_unverified")));
}
