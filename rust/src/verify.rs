//! Bundle verification (0.1 + 0.2).
//!
//! Port of `continuity_receipt/verify.py`. Verdict precedence is
//! `errors -> UNTRUSTED`, `insufficient -> INSUFFICIENT_EVIDENCE`,
//! `provisional -> PROVISIONAL`, else `TRUSTED`. Error codes are identical to
//! the Python verifier. Docstrings note the few places where malformed input
//! that would raise in Python (floats in canonicalization, unhashable
//! members, non-object shapes) is failed closed with a structured error
//! instead.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::canon::{canonical_bytes, commit_field, sha256_prefixed, CanonError};
use crate::didkey;

pub const SUPPORTED_SPECS: [&str; 6] = [
    "continuity-receipt/0.1",
    "continuity-receipt/0.2",
    "continuity-receipt/0.3",
    "continuity-receipt/0.4",
    "continuity-receipt/0.5",
    "continuity-receipt/0.6",
];
pub const ASSURANCE_PROFILE_1_0: &str = "CPR-Assurance/1.0";
pub const SIGNATURE_MEANINGS: [&str; 5] = [
    "authored",
    "reviewed",
    "approved",
    "amended",
    "redacted",
];
pub const RECORD_TYPES: [&str; 11] = [
    "session.pass.created",
    "task.decision",
    "task.execution",
    "delivery.attestation",
    "task.termination",
    "settlement",
    "authority.succession",
    "agreement.offer",
    "agreement.accept",
    "state.commitment",
    "authority.grant",
];

const ANCHOR_TYPES: [&str; 4] = ["opentimestamps", "public-chain", "scitt", "custom"];
// Pre-wired for 0.7 candidate; SUPPORTED_SPECS activates 0.1-0.6 only.
const OBS_SPECS: [&str; 2] = ["continuity-receipt/0.6", "continuity-receipt/0.7"];
const PROVENANCE_PREFIXES: [&str; 2] = ["sha256:", "merkle-sha256:"];
/// 0.4: record types an `agreement.accept` binds.
const BOUND_TYPES: [&str; 4] = [
    "task.decision",
    "task.execution",
    "delivery.attestation",
    "settlement",
];

const PASS_FIELDS: [&str; 7] = [
    "gate_id",
    "mandala_class",
    "quotas",
    "expires_at",
    "policy_version",
    "mandate_ref",
    "agent_id",
];
const DECISION_FIELDS: [&str; 6] = [
    "action",
    "action_args_hash",
    "model",
    "input_provenance",
    "decision",
    "policy_version",
];
const EXECUTION_FIELDS: [&str; 4] = ["tool_calls", "egress", "resources", "sandbox_class"];
const DELIVERY_FIELDS: [&str; 3] = ["request_hash", "response_hash", "counterparty"];
const TERMINATION_FIELDS: [&str; 3] = ["reason", "limits_at_stop", "remaining"];
const SETTLEMENT_FIELDS: [&str; 5] = [
    "rail",
    "rail_ref",
    "amount",
    "gated_on_delivery",
    "settled_at",
];
const SUCCESSION_FIELDS: [&str; 4] = ["from_authority", "to_authority", "effective_at", "reason"];
const OFFER_FIELDS: [&str; 5] = ["offer_id", "offeree", "terms_hash", "valid_until", "nonce"];
const ACCEPT_FIELDS: [&str; 3] = ["offer_ref", "offer_id", "terms_hash"];
/// 0.4: the accept names the offeree (mirrors `REQUIRED_FIELDS_04`).
const ACCEPT_FIELDS_04: [&str; 4] = ["offer_ref", "offer_id", "terms_hash", "offeree"];
const COMMITMENT_FIELDS: [&str; 4] = ["state_kind", "scope", "count", "head_digest"];
const AUTHORITY_FIELDS: [&str; 5] = ["grant_id", "principal", "agent", "scope", "granted_at"];

fn required_fields(record_type: &str, spec: Option<&str>) -> Option<&'static [&'static str]> {
    if matches!(spec, Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6")) && record_type == "agreement.accept" {
        return Some(&ACCEPT_FIELDS_04);
    }
    match record_type {
        "session.pass.created" => Some(&PASS_FIELDS),
        "task.decision" => Some(&DECISION_FIELDS),
        "task.execution" => Some(&EXECUTION_FIELDS),
        "delivery.attestation" => Some(&DELIVERY_FIELDS),
        "task.termination" => Some(&TERMINATION_FIELDS),
        "settlement" => Some(&SETTLEMENT_FIELDS),
        "authority.succession" => Some(&SUCCESSION_FIELDS),
        "agreement.offer" => Some(&OFFER_FIELDS),
        "agreement.accept" => Some(&ACCEPT_FIELDS),
        "state.commitment" if matches!(spec, Some("continuity-receipt/0.5" | "continuity-receipt/0.6")) => Some(&COMMITMENT_FIELDS),
        "authority.grant" if spec == Some("continuity-receipt/0.6") => Some(&AUTHORITY_FIELDS),
        _ => None,
    }
}

fn prefixed_hex(value: Option<&Value>, prefix: &str) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| {
        text.strip_prefix(prefix).is_some_and(|hex| {
            hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    })
}

fn check_05_body(
    result: &mut VerifyResult,
    record_type: &str,
    body: &Map<String, Value>,
    receipt_id: Option<&Value>,
    fail_fast: bool,
) {
    let mut bad = Vec::new();
    match record_type {
        "session.pass.created" => {
            if !matches!(body.get("mandala_class").and_then(Value::as_str), Some("gate-lite" | "gate-hard" | "local")) {
                bad.push("mandala_class must be gate-lite, gate-hard, or local");
            }
        }
        "task.execution" => {
            if !matches!(body.get("sandbox_class").and_then(Value::as_str), Some("bwrap" | "landlock" | "bwrap-landlock" | "microvm-ch" | "microvm-fc" | "none")) {
                bad.push("sandbox_class is unknown");
            }
            let profile = body.get("runner_profile");
            if body.get("sandbox_class").and_then(Value::as_str) == Some("bwrap") && profile.is_none() {
                bad.push("bwrap execution requires runner_profile");
            }
            if let Some(profile) = profile {
                let valid_digest = |value: Option<&str>| {
                    value.is_some_and(|digest| {
                        digest.strip_prefix("sha256:").is_some_and(|hex| {
                            hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                        })
                    })
                };
                let valid = profile.as_object().is_some_and(|object| {
                    object.len() == 3
                        && object.get("profile_id").and_then(Value::as_str).is_some_and(|id| !id.is_empty())
                        && valid_digest(object.get("executable_digest").and_then(Value::as_str))
                        && valid_digest(object.get("invocation_digest").and_then(Value::as_str))
                });
                if !valid {
                    bad.push("runner_profile must contain a nonempty profile_id and sha256 executable_digest and invocation_digest");
                }
            }
        }
        "state.commitment" => {
            if !body.get("state_kind").and_then(Value::as_str).is_some_and(|text| !text.is_empty()) {
                bad.push("state_kind must be nonempty text");
            }
            if !body.get("scope").and_then(Value::as_str).is_some_and(|text| !text.is_empty()) {
                bad.push("scope must be nonempty text");
            }
            if !body.get("count").and_then(Value::as_u64).is_some_and(|count| count <= 9_007_199_254_740_991) {
                bad.push("count must be an exact JSON integer from 0 through 2^53-1");
            }
            if !prefixed_hex(body.get("head_digest"), "sha256:") {
                bad.push("head_digest must be a sha256 digest");
            }
            if body.get("merkle_root").is_some_and(|root| !root.is_null()) && !prefixed_hex(body.get("merkle_root"), "merkle-sha256:") {
                bad.push("merkle_root must be a merkle-sha256 digest");
            }
        }
        _ => {}
    }
    for detail in bad {
        fatal(result, "malformed", detail, receipt_id);
        if stopped(result, fail_fast) {
            return;
        }
    }
}

/// Options controlling bundle verification (`verify_bundle_with_options`).
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyOptions<'a> {
    pub require_anchor: bool,
    pub fail_fast: bool,
    pub eval_time: Option<&'a str>,
    pub external_revocations: Option<&'a [Value]>,
}

fn stopped(result: &VerifyResult, fail_fast: bool) -> bool {
    fail_fast && !result.errors.is_empty()
}

/// One structured verification failure.
#[derive(Debug, Clone)]
pub struct ErrorEntry {
    pub code: String,
    pub detail: String,
    pub receipt_id: Value,
}

/// Mirrors Python's `VerifyResult` (`as_dict` produces the same JSON shape).
#[derive(Debug, Clone, Default)]
pub struct VerifyResult {
    pub errors: Vec<ErrorEntry>,
    pub provisional_reasons: Vec<String>,
    pub insufficient_reasons: Vec<String>,
    pub summary: Map<String, Value>,
}

impl VerifyResult {
    /// CTQ-aligned verdict, computed from the collected reasons/errors.
    pub fn verdict(&self) -> &'static str {
        if !self.errors.is_empty() {
            "UNTRUSTED"
        } else if !self.insufficient_reasons.is_empty() {
            "INSUFFICIENT_EVIDENCE"
        } else if !self.provisional_reasons.is_empty() {
            "PROVISIONAL"
        } else {
            "TRUSTED"
        }
    }

    pub fn codes(&self) -> Vec<&str> {
        self.errors
            .iter()
            .map(|entry| entry.code.as_str())
            .collect()
    }

    /// `VerifyResult.as_dict()` equivalent.
    pub fn as_dict(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "verdict".to_string(),
            Value::String(self.verdict().to_string()),
        );
        map.insert("errors".to_string(), self.errors_value());
        map.insert(
            "provisional_reasons".to_string(),
            Value::Array(
                self.provisional_reasons
                    .iter()
                    .map(|reason| Value::String(reason.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "insufficient_reasons".to_string(),
            Value::Array(
                self.insufficient_reasons
                    .iter()
                    .map(|reason| Value::String(reason.clone()))
                    .collect(),
            ),
        );
        map.insert("summary".to_string(), Value::Object(self.summary.clone()));
        Value::Object(map)
    }

    fn errors_value(&self) -> Value {
        Value::Array(
            self.errors
                .iter()
                .map(|entry| {
                    let mut item = Map::new();
                    item.insert("code".to_string(), Value::String(entry.code.clone()));
                    item.insert("detail".to_string(), Value::String(entry.detail.clone()));
                    item.insert("receipt_id".to_string(), entry.receipt_id.clone());
                    Value::Object(item)
                })
                .collect(),
        )
    }

    /// Result carrying a single `malformed` error (used for unparseable input).
    pub fn malformed(detail: impl Into<String>) -> Self {
        Self::coded("malformed", detail)
    }

    /// A result carrying a single error with the given code (CLI input guards).
    pub fn coded(code: &str, detail: impl Into<String>) -> Self {
        let mut result = Self::default();
        fatal(&mut result, code, detail.into(), None);
        result
    }
}

fn check_06_body(
    result: &mut VerifyResult,
    record_type: &str,
    body: &Map<String, Value>,
    receipt_id: Option<&Value>,
    fail_fast: bool,
) {
    if record_type != "authority.grant" {
        return;
    }
    if body.get("grant_id").and_then(Value::as_str).is_none_or(str::is_empty) {
        fatal(result, "malformed", "grant_id must be nonempty text".to_string(), receipt_id);
        if stopped(result, fail_fast) {
            return;
        }
    }
    let principal_ok = body
        .get("principal")
        .and_then(Value::as_object)
        .is_some_and(|principal| {
            principal
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty())
                && matches!(
                    principal.get("assurance").and_then(Value::as_str),
                    Some("self_asserted" | "issuer_verified")
                )
        });
    if !principal_ok {
        fatal(
            result,
            "malformed",
            "principal must name an id and an assurance of self_asserted or issuer_verified".to_string(),
            receipt_id,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if body.get("agent").and_then(Value::as_str).is_none_or(str::is_empty) {
        fatal(result, "malformed", "agent must be a nonempty identifier".to_string(), receipt_id);
        if stopped(result, fail_fast) {
            return;
        }
    }
    let scope_ok = body.get("scope").and_then(Value::as_array).is_some_and(|items| {
        !items.is_empty()
            && items
                .iter()
                .all(|item| item.as_str().is_some_and(|text| !text.is_empty()))
    });
    if !scope_ok {
        fatal(
            result,
            "malformed",
            "scope must be a nonempty list of nonempty strings".to_string(),
            receipt_id,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if !validate_timestamp(body.get("granted_at")) {
        fatal(
            result,
            "malformed",
            "granted_at must be an RFC 3339 UTC timestamp".to_string(),
            receipt_id,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if let Some(expires) = body.get("expires_at").filter(|value| !value.is_null()) {
        if !validate_timestamp(Some(expires)) {
            fatal(
                result,
                "malformed",
                "expires_at must be an RFC 3339 UTC timestamp".to_string(),
                receipt_id,
            );
            if stopped(result, fail_fast) {
                return;
            }
        } else if let (Some(granted), Some(expires_at)) = (
            body.get("granted_at").and_then(Value::as_str).and_then(parse_timestamp),
            expires.as_str().and_then(parse_timestamp),
        ) {
            if expires_at <= granted {
                fatal(result, "malformed", "expires_at must follow granted_at".to_string(), receipt_id);
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }
    if body
        .get("review_policy")
        .filter(|value| !value.is_null())
        .is_some_and(|value| !matches!(value.as_str(), Some("none" | "flagged" | "full")))
    {
        fatal(
            result,
            "malformed",
            "review_policy must be none, flagged, or full".to_string(),
            receipt_id,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if body
        .get("constraints")
        .filter(|value| !value.is_null())
        .is_some_and(|value| !value.is_object())
    {
        fatal(result, "malformed", "constraints must be an object".to_string(), receipt_id);
        if stopped(result, fail_fast) {
            return;
        }
    }
    if body
        .get("policy_ref")
        .filter(|value| !value.is_null())
        .is_some_and(|value| !prefixed_hex(Some(value), "sha256:"))
    {
        fatal(result, "malformed", "policy_ref must be a sha256 digest".to_string(), receipt_id);
        if stopped(result, fail_fast) {
            return;
        }
    }
    if body.get("gate_ref").and_then(Value::as_str).is_some_and(str::is_empty) {
        fatal(result, "malformed", "gate_ref must be nonempty text".to_string(), receipt_id);
    }
}

fn fatal(
    result: &mut VerifyResult,
    code: &str,
    detail: impl Into<String>,
    receipt_id: Option<&Value>,
) {
    result.errors.push(ErrorEntry {
        code: code.to_string(),
        detail: detail.into(),
        receipt_id: receipt_id.cloned().unwrap_or(Value::Null),
    });
}

fn spec_supported(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .map(|spec| SUPPORTED_SPECS.contains(&spec))
        .unwrap_or(false)
}

/// Iterative depth probe so hostile nesting cannot exhaust the stack
/// (mirrors Python `_depth_exceeded`).
fn depth_exceeded(value: &Value, limit: usize) -> bool {
    let mut stack = vec![(value, 1usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth > limit {
            return true;
        }
        match current {
            Value::Object(map) => stack.extend(map.values().map(|item| (item, depth + 1))),
            Value::Array(items) => stack.extend(items.iter().map(|item| (item, depth + 1))),
            _ => {}
        }
    }
    false
}

/// Whole-shape validation before any semantic check (mirrors Python
/// `_check_shape`): structural violations are recorded up front so every
/// later pass can rely on shape.
fn check_shape(
    result: &mut VerifyResult,
    bundle_object: &Map<String, Value>,
    receipts: &[Value],
    fail_fast: bool,
) {
    for (index, receipt) in receipts.iter().enumerate() {
        let Some(record) = receipt.as_object() else {
            fatal(
                result,
                "malformed",
                format!("receipt {index} is not an object"),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        };
        let receipt_id = record.get("receipt_id").filter(|value| value.is_string());
        if !record.get("body").map(Value::is_object).unwrap_or(false) {
            fatal(result, "malformed", "body is not an object", receipt_id);
            if stopped(result, fail_fast) {
                return;
            }
        }
        if !record.get("issuer").map(Value::is_object).unwrap_or(false) {
            fatal(result, "malformed", "issuer is not an object", receipt_id);
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
    if let Some(anchors) = bundle_object.get("anchors") {
        if !anchors.is_null() && !anchors.is_array() {
            fatal(result, "malformed", "anchors is not a list", None);
            if stopped(result, fail_fast) {
                return;
            }
        } else if let Some(items) = anchors.as_array() {
            for anchor in items {
                if !anchor.is_object() {
                    fatal(result, "anchor_invalid", "anchor entry is not an object", None);
                    if stopped(result, fail_fast) {
                        return;
                    }
                }
            }
        }
    }
    if let Some(revocations) = bundle_object.get("revocations") {
        if !revocations.is_null() && !revocations.is_array() {
            fatal(result, "bad_revocation", "revocations must be a list", None);
            if stopped(result, fail_fast) {
                return;
            }
        } else if let Some(items) = revocations.as_array() {
            for statement in items {
                if !statement.is_object() {
                    fatal(
                        result,
                        "bad_revocation",
                        "revocation statements must be objects",
                        None,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                }
            }
        }
    }
    if let Some(disclosure) = bundle_object.get("disclosure_map") {
        if !disclosure.is_null() && !disclosure.is_object() {
            fatal(result, "malformed", "disclosure_map is not an object", None);
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
    if let Some(chain_head) = bundle_object.get("chain_head") {
        if !chain_head.is_null() && !chain_head.is_object() {
            fatal(result, "malformed", "chain_head is not an object", None);
        }
    }
}

fn finish_result(
    mut result: VerifyResult,
    options: &VerifyOptions<'_>,
    receipts: Option<&[Value]>,
    eval_valid: bool,
) -> VerifyResult {
    if let Some(receipts) = receipts {
        let mut summary = build_summary(receipts);
        let extras = std::mem::take(&mut result.summary);
        for (key, value) in extras {
            summary.insert(key, value);
        }
        result.summary = summary;
    }
    if eval_valid {
        if let Some(ts) = options.eval_time {
            let entry = result
                .summary
                .entry("evaluation".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(map) = entry.as_object_mut() {
                map.insert("eval_time".to_string(), Value::String(ts.to_string()));
            }
        }
    }
    if options.fail_fast {
        result
            .summary
            .insert("fail_fast".to_string(), Value::Bool(true));
    }
    result
}

/// Verify a parsed bundle (Python `verify_bundle`).
pub fn verify_bundle(bundle: &Value, require_anchor: bool) -> VerifyResult {
    verify_bundle_with_options(
        bundle,
        &VerifyOptions {
            require_anchor,
            ..Default::default()
        },
    )
}

/// Helper for `fail_fast` early exits: extract `receipts` for standard summary
/// population when the bundle is a non-deep object with `1..=MAX_RECEIPTS`.
fn parseable_receipts(bundle: &Value) -> Option<&[Value]> {
    const MAX_NESTING_DEPTH: usize = 64;
    const MAX_RECEIPTS: usize = 10_000;
    let obj = bundle.as_object()?;
    if depth_exceeded(bundle, MAX_NESTING_DEPTH) {
        return None;
    }
    obj.get("receipts")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty() && items.len() <= MAX_RECEIPTS)
        .map(Vec::as_slice)
}

/// Verify a parsed bundle with full evaluation options (`fail_fast`,
/// `eval_time`, `external_revocations`, `require_anchor`).
pub fn verify_bundle_with_options(bundle: &Value, options: &VerifyOptions<'_>) -> VerifyResult {
    let mut result = VerifyResult::default();
    let fail_fast = options.fail_fast;

    let eval_dt: Option<Timestamp> = if let Some(ts) = options.eval_time {
        if let Some(parsed) = parse_timestamp(ts) {
            Some(parsed)
        } else {
            fatal(
                &mut result,
                "malformed",
                format!("eval_time not RFC 3339 UTC: {}", py_repr(Some(&Value::String(ts.to_string())))),
                None,
            );
            let receipts = if fail_fast { parseable_receipts(bundle) } else { None };
            return finish_result(result, options, receipts, false);
        }
    } else {
        None
    };
    let eval_valid = options.eval_time.is_some();

    let Some(bundle_object) = bundle.as_object() else {
        fatal(&mut result, "malformed", "bundle is not an object", None);
        return finish_result(result, options, None, eval_valid);
    };

    const MAX_NESTING_DEPTH: usize = 64;
    if depth_exceeded(bundle, MAX_NESTING_DEPTH) {
        fatal(
            &mut result,
            "nesting_too_deep",
            format!("bundle nesting exceeds depth {MAX_NESTING_DEPTH}"),
            None,
        );
        return finish_result(result, options, None, eval_valid);
    }

    const MAX_RECEIPTS: usize = 10_000;
    if !spec_supported(bundle_object.get("spec")) {
        fatal(
            &mut result,
            "version_unsupported",
            format!("spec={}", py_repr(bundle_object.get("spec"))),
            None,
        );
        let receipts = if fail_fast {
            bundle_object
                .get("receipts")
                .and_then(Value::as_array)
                .filter(|items| !items.is_empty() && items.len() <= MAX_RECEIPTS)
                .map(Vec::as_slice)
        } else {
            None
        };
        return finish_result(result, options, receipts, eval_valid);
    }

    let Some(receipts) = bundle_object
        .get("receipts")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
    else {
        fatal(&mut result, "malformed", "bundle has no receipts", None);
        return finish_result(result, options, None, eval_valid);
    };

    if receipts.len() > MAX_RECEIPTS {
        fatal(
            &mut result,
            "too_many_receipts",
            format!("{} receipts exceeds limit {MAX_RECEIPTS}", receipts.len()),
            None,
        );
        return finish_result(result, options, None, eval_valid);
    }

    // Missing and explicit-null compare equal here, as Python's dict.get does.
    let task_id = bundle_object
        .get("task_id")
        .filter(|value| !value.is_null());
    let mut expected_prev: Option<String> = None;
    let mut type_by_seq: BTreeMap<usize, String> = BTreeMap::new();
    let mut receipt_digests: Vec<Option<String>> = vec![None; receipts.len()];
    let mut sig_verified: Vec<bool> = vec![false; receipts.len()];

    check_shape(&mut result, bundle_object, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }

    for (index, receipt) in receipts.iter().enumerate() {
        let Some(record) = receipt.as_object() else {
            continue;
        };
        let receipt_id = record.get("receipt_id");

        if !spec_supported(record.get("spec")) {
            fatal(
                &mut result,
                "version_unsupported",
                format!("receipt spec={}", py_repr(record.get("spec"))),
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }
        if record.get("task_id").filter(|value| !value.is_null()) != task_id {
            fatal(
                &mut result,
                "task_mismatch",
                "receipt task_id != bundle task_id",
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }

        let record_type = record.get("type").and_then(Value::as_str);
        let spec_of = record.get("spec").and_then(Value::as_str);
        let Some(record_type) = record_type.filter(|name| RECORD_TYPES.contains(name) && (*name != "state.commitment" || matches!(spec_of, Some("continuity-receipt/0.5" | "continuity-receipt/0.6"))) && (*name != "authority.grant" || spec_of == Some("continuity-receipt/0.6"))) else {
            fatal(
                &mut result,
                "unknown_type",
                format!("type={}", py_repr(record.get("type"))),
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
            continue;
        };
        type_by_seq.insert(index, record_type.to_string());

        let Some(body) = record.get("body").and_then(Value::as_object) else {
            continue;
        };
        let missing: Vec<&str> =
            required_fields(record_type, record.get("spec").and_then(Value::as_str))
                .unwrap_or(&[])
                .iter()
                .copied()
                .filter(|name| !body.contains_key(*name))
            .collect();
        if !missing.is_empty() {
            let listed = missing
                .iter()
                .map(|name| quote_py_string(name))
                .collect::<Vec<_>>()
                .join(", ");
            fatal(
                &mut result,
                "malformed",
                format!("missing body fields [{listed}]"),
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }
        if matches!(record.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.5" | "continuity-receipt/0.6")) {
            check_05_body(&mut result, record_type, body, receipt_id, fail_fast);
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }
        if record.get("spec").and_then(Value::as_str) == Some("continuity-receipt/0.6") {
            check_06_body(&mut result, record_type, body, receipt_id, fail_fast);
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }

        if !validate_timestamp(record.get("issued_at")) {
            fatal(
                &mut result,
                "malformed",
                format!(
                    "issued_at not RFC 3339 UTC: {}",
                    py_repr(record.get("issued_at"))
                ),
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }

        if !seq_matches(record.get("seq"), index) {
            fatal(
                &mut result,
                "chain_break",
                format!("seq {} != position {index}", py_str(record.get("seq"))),
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }
        let prev = record.get("prev").filter(|value| !value.is_null());
        let prev_matches = match (prev, expected_prev.as_deref()) {
            (None, None) => true,
            (Some(Value::String(text)), Some(expected)) => text == expected,
            _ => false,
        };
        if !prev_matches {
            fatal(
                &mut result,
                "chain_break",
                "prev digest mismatch",
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
        }

        match receipt_digest(record) {
            Ok(digest) => {
                receipt_digests[index] = Some(digest.clone());
                expected_prev = Some(digest);
            }
            Err(error) => {
                fatal(
                    &mut result,
                    "malformed",
                    format!("canonicalization failed: {error}"),
                    receipt_id,
                );
                if stopped(&result, fail_fast) {
                    return finish_result(result, options, Some(receipts), eval_valid);
                }
                expected_prev = None;
                continue;
            }
        }

        let sig = record.get("sig").and_then(Value::as_object);
        let sig_shape_ok = sig
            .and_then(|value| value.get("alg"))
            .and_then(Value::as_str)
            == Some("ed25519")
            && py_truthy(sig.and_then(|value| value.get("value")));
        if !sig_shape_ok {
            fatal(
                &mut result,
                "bad_signature",
                "missing or unsupported sig",
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
            continue;
        }
        let issuer = record
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let sig_key = sig
            .and_then(|value| value.get("key"))
            .and_then(Value::as_str);
        if issuer.is_empty() {
            fatal(
                &mut result,
                "bad_signature",
                "missing issuer id",
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
            continue;
        }
        if sig_key != Some(issuer) {
            fatal(
                &mut result,
                "bad_signature",
                "sig.key does not match issuer.id",
                receipt_id,
            );
            if stopped(&result, fail_fast) {
                return finish_result(result, options, Some(receipts), eval_valid);
            }
            continue;
        }
        let signature = sig
            .and_then(|value| value.get("value"))
            .and_then(Value::as_str);
        match canonical_bytes(&Value::Object(unsigned_view(record))) {
            Ok(message) => {
                let verified = signature
                    .map(|value| didkey::verify(issuer, &message, value))
                    .unwrap_or(false);
                if !verified {
                    fatal(
                        &mut result,
                        "bad_signature",
                        "signature does not verify",
                        receipt_id,
                    );
                    if stopped(&result, fail_fast) {
                        return finish_result(result, options, Some(receipts), eval_valid);
                    }
                } else {
                    sig_verified[index] = true;
                }
            }
            Err(error) => {
                fatal(
                    &mut result,
                    "malformed",
                    format!("canonicalization failed: {error}"),
                    receipt_id,
                );
                if stopped(&result, fail_fast) {
                    return finish_result(result, options, Some(receipts), eval_valid);
                }
            }
        }
    }

    check_cross_record(&mut result, receipts, &type_by_seq, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_agreements(&mut result, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_authority(&mut result, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_assurance_authority_binding(&mut result, bundle_object, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_redactions(
        &mut result,
        receipts,
        bundle_object
            .get("disclosure_map")
            .and_then(Value::as_object),
        bundle_object.get("ns3s_tombstones"),
        fail_fast,
    );
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_attestations(&mut result, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_provenance(&mut result, receipts, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_revocations(&mut result, bundle_object, receipts, options, eval_dt);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_anchors(&mut result, bundle_object, receipts, options.require_anchor, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_chain_head(&mut result, bundle_object, receipts, options.require_anchor);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    let (sig_refs, anchor_refs) =
        collect_backed_refs(bundle_object, receipts, &receipt_digests, &sig_verified);
    check_negative_scope(
        &mut result,
        receipts,
        &receipt_digests,
        &sig_refs,
        &anchor_refs,
        fail_fast,
    );
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_cross_layer_anchors(
        &mut result,
        bundle_object,
        receipts,
        &receipt_digests,
        options.require_anchor,
        &sig_refs,
        &anchor_refs,
        fail_fast,
    );
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    check_causal_relations(&mut result, receipts, &receipt_digests, fail_fast);
    if stopped(&result, fail_fast) {
        return finish_result(result, options, Some(receipts), eval_valid);
    }
    if let Some(cutoff) = eval_dt {
        check_eval_time(&mut result, receipts, cutoff);
    }

    finish_result(result, options, Some(receipts), eval_valid)
}

fn check_cross_record(
    result: &mut VerifyResult,
    receipts: &[Value],
    type_by_seq: &BTreeMap<usize, String>,
    fail_fast: bool,
) {
    let pass_receipts: Vec<&Map<String, Value>> = receipts
        .iter()
        .filter_map(Value::as_object)
        .filter(|record| record.get("type").and_then(Value::as_str) == Some("session.pass.created"))
        .collect();
    if pass_receipts.is_empty() {
        fatal(
            result,
            "malformed",
            "chain has no session.pass.created receipt",
            None,
        );
        return;
    }
    let Some(pass_body) = pass_receipts[0].get("body").and_then(Value::as_object) else {
        return;
    };
    let policy_version = pass_body.get("policy_version");

    for receipt in receipts.iter().filter_map(Value::as_object) {
        if receipt.get("type").and_then(Value::as_str) != Some("task.decision") {
            continue;
        }
        let Some(decision_body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let decision_policy = decision_body.get("policy_version");
        if decision_policy != policy_version {
            fatal(
                result,
                "policy_mismatch",
                format!(
                    "decision policy {} != pass policy {}",
                    py_repr(decision_policy),
                    py_repr(policy_version)
                ),
                receipt.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }

    let mut spend_cap = pass_body.get("spend_cap").filter(|value| !value.is_null());
    if spend_cap.is_some() && !spend_cap.map(Value::is_object).unwrap_or(false) {
        fatal(
            result,
            "malformed",
            "pass spend_cap is not an object",
            pass_receipts[0].get("receipt_id"),
        );
        if stopped(result, fail_fast) {
            return;
        }
        spend_cap = None;
    }
    let settlement_indexes: Vec<usize> = type_by_seq
        .iter()
        .filter(|(_, record_type)| record_type.as_str() == "settlement")
        .map(|(index, _)| *index)
        .collect();
    let delivery_indexes: Vec<usize> = type_by_seq
        .iter()
        .filter(|(_, record_type)| record_type.as_str() == "delivery.attestation")
        .map(|(index, _)| *index)
        .collect();

    for index in settlement_indexes {
        let Some(settlement) = receipts.get(index).and_then(Value::as_object) else {
            continue;
        };
        let Some(body) = settlement.get("body").and_then(Value::as_object) else {
            continue;
        };
        let amount = body.get("amount");
        if amount.is_some() && !amount.map(Value::is_object).unwrap_or(false) {
            fatal(
                result,
                "malformed",
                "settlement amount is not an object",
                settlement.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        }
        if let Some(cap) = spend_cap {
            let cap_object = cap.as_object();
            let amount_object = amount.and_then(Value::as_object);
            let currency_mismatch = amount_object.and_then(|item| item.get("currency"))
                != cap_object.and_then(|item| item.get("currency"));
            let exceeded = if currency_mismatch {
                true
            } else {
                match (minor_units(amount_object), minor_units(cap_object)) {
                    (Some(settled), Some(limit)) => settled > limit,
                    _ => {
                        fatal(
                            result,
                            "malformed",
                            "settlement amount is not numeric",
                            settlement.get("receipt_id"),
                        );
                        if stopped(result, fail_fast) {
                            return;
                        }
                        false
                    }
                }
            };
            if exceeded {
                let amount_repr = amount
                    .map(py_repr_value)
                    .unwrap_or_else(|| "{}".to_string());
                fatal(
                    result,
                    "cap_exceeded",
                    format!(
                        "settlement {amount_repr} exceeds cap {}",
                        py_repr(Some(cap))
                    ),
                    settlement.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        if py_truthy(body.get("gated_on_delivery")) {
            let gated_late =
                delivery_indexes.is_empty() || delivery_indexes.iter().min().copied() > Some(index);
            if gated_late {
                fatal(
                    result,
                    "delivery_before_settlement",
                    "gated settlement recorded before any delivery attestation",
                    settlement.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }

    if !type_by_seq
        .values()
        .any(|record_type| record_type == "task.termination")
    {
        fatal(
            result,
            "missing_termination",
            "task has no termination receipt",
            None,
        );
    }
}

/// 0.3: `agreement.accept` binds to a preceding `agreement.offer` (spec §4.9).
///
/// `offer_ref` is the digest of the offer receipt; an accept whose offer is
/// absent from the bundle is unverifiable, not false (INSUFFICIENT_EVIDENCE,
/// `missing_offer`). A present offer with a different `offer_id`/`terms_hash`
/// is `offer_mismatch`; an accept issued after `valid_until` is
/// `offer_expired`.
fn check_agreements(result: &mut VerifyResult, receipts: &[Value], fail_fast: bool) {
    let mut offers: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    let mut accepts: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    let mut accept_list: Vec<&Map<String, Value>> = Vec::new();
    for receipt in receipts.iter().filter_map(Value::as_object) {
        match receipt.get("type").and_then(Value::as_str) {
            Some("agreement.offer") => {
                if let Ok(digest) = receipt_digest(receipt) {
                    offers.insert(digest, receipt);
                }
            }
            Some("agreement.accept") => {
                accept_list.push(receipt);
                if let Ok(digest) = receipt_digest(receipt) {
                    accepts.insert(digest, receipt);
                }
            }
            _ => {}
        }
    }

    for accept in accept_list {
        check_accept(result, accept, &offers, fail_fast);
        if stopped(result, fail_fast) {
            return;
        }
    }

    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for receipt in receipts.iter().filter_map(Value::as_object) {
        let Some(record_type) = receipt.get("type").and_then(Value::as_str) else {
            continue;
        };
        if !BOUND_TYPES.contains(&record_type) {
            continue;
        }
        if !matches!(receipt.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6")) {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let Some(reference) = body.get("agreement_ref").filter(|value| !value.is_null()) else {
            continue;
        };
        let accept = reference
            .as_str()
            .and_then(|reference| accepts.get(reference));
        let Some(accept) = accept else {
            result.insufficient_reasons.push(format!(
                "missing_agreement:{}",
                receipt
                    .get("receipt_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ));
            continue;
        };
        referenced.insert(reference.as_str().unwrap_or("").to_string());
        let Some(accept_body) = accept.get("body").and_then(Value::as_object) else {
            continue;
        };
        let accept_issued = accept
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        let bound_issued = receipt
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        if let (Some(accept_issued), Some(bound_issued)) = (accept_issued, bound_issued) {
            if bound_issued < accept_issued {
                fatal(
                    result,
                    "agreement_before_accept",
                    format!(
                        "bound receipt issued before its accept {}",
                        py_repr(accept.get("receipt_id"))
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        let issuer_id = receipt
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str);
        if let Some(offeree) = accept_body.get("offeree").and_then(Value::as_str) {
            if issuer_id != Some(offeree) {
                fatal(
                    result,
                    "agreement_issuer_mismatch",
                    format!("bound receipt issuer {issuer_id:?} is not the offeree"),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }

    if !accepts.is_empty() {
        check_agreement_completeness(result, receipts, &accepts, &referenced);
    }
}

/// 0.3 offer resolution plus the 0.4 offeree and chronology rules.
fn check_authority(result: &mut VerifyResult, receipts: &[Value], fail_fast: bool) {
    let mut grants: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    let mut grant_order: Vec<(String, &Map<String, Value>)> = Vec::new();
    for receipt in receipts.iter().filter_map(Value::as_object) {
        if receipt.get("type").and_then(Value::as_str) != Some("authority.grant") {
            continue;
        }
        if let Ok(digest) = receipt_digest(receipt) {
            grants.insert(digest.clone(), receipt);
            grant_order.push((digest, receipt));
        }
    }

    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for receipt in receipts.iter().filter_map(Value::as_object) {
        let Some(record_type) = receipt.get("type").and_then(Value::as_str) else {
            continue;
        };
        if !BOUND_TYPES.contains(&record_type) {
            continue;
        }
        if receipt.get("spec").and_then(Value::as_str) != Some("continuity-receipt/0.6") {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let Some(reference) = body.get("authority_ref").filter(|value| !value.is_null()) else {
            continue;
        };
        let grant = reference.as_str().and_then(|reference| grants.get(reference));
        let Some(grant) = grant else {
            result.insufficient_reasons.push(format!(
                "missing_authority:{}",
                receipt
                    .get("receipt_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ));
            continue;
        };
        referenced.insert(reference.as_str().unwrap_or("").to_string());
        let Some(grant_body) = grant.get("body").and_then(Value::as_object) else {
            continue;
        };
        // authority is effective from the later of granted_at and the grant
        // receipt's own issued_at
        let grant_issued = grant
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        let granted_at = grant_body
            .get("granted_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        let effective = match (grant_issued, granted_at) {
            (Some(issued), Some(granted)) => Some(if granted > issued { granted } else { issued }),
            (issued, granted) => issued.or(granted),
        };
        let bound_issued = receipt
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        if let (Some(effective), Some(bound_at)) = (effective, bound_issued) {
            if bound_at < effective {
                fatal(
                    result,
                    "authority_before_grant",
                    format!(
                        "bound receipt issued before its authority grant {}",
                        py_repr(grant.get("receipt_id"))
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        let issuer_id = receipt
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str);
        if let (Some(issuer_id), Some(agent)) =
            (issuer_id, grant_body.get("agent").and_then(Value::as_str))
        {
            if issuer_id != agent {
                fatal(
                    result,
                    "authority_agent_mismatch",
                    format!(
                        "bound receipt issuer {} is not the grant's agent",
                        py_repr(
                            receipt
                                .get("issuer")
                                .and_then(Value::as_object)
                                .and_then(|issuer| issuer.get("id"))
                        )
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        let expires = grant_body
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        let bound_again = receipt
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        if let (Some(expires_at), Some(bound_at)) = (expires, bound_again) {
            if bound_at > expires_at {
                fatal(
                    result,
                    "authority_expired",
                    format!(
                        "bound receipt issued after the authority window {}",
                        py_repr(grant_body.get("expires_at"))
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }

    for (digest, grant) in grant_order {
        if !referenced.contains(&digest) {
            result.provisional_reasons.push(format!(
                "authority_unreferenced:{}",
                grant.get("receipt_id").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
}

fn valid_binary_digest(value: Option<&Value>) -> bool {
    let Some(s) = value.and_then(Value::as_str) else {
        return false;
    };
    let (prefix, hex_len) = if s.starts_with("sha256:") {
        ("sha256:", 64)
    } else if s.starts_with("sha384:") {
        ("sha384:", 96)
    } else if s.starts_with("sha512:") {
        ("sha512:", 128)
    } else {
        return false;
    };
    let rest = &s[prefix.len()..];
    rest.len() == hex_len
        && rest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_signature_meaning(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|s| SIGNATURE_MEANINGS.contains(&s))
}

fn extract_actor_keys(
    result: &mut VerifyResult,
    actor: &Map<String, Value>,
    label: &str,
    receipt_id: Option<&Value>,
    fail_fast: bool,
) -> BTreeSet<String> {
    let mut keys_found = BTreeSet::new();
    for field in ["key_id", "public_key"] {
        if let Some(val) = actor.get(field) {
            if !val.is_null() {
                match val.as_str() {
                    Some(s) if !s.is_empty() => {
                        keys_found.insert(s.to_string());
                    }
                    _ => {
                        fatal(
                            result,
                            "malformed",
                            format!("{label}.{field} must be a non-empty string"),
                            receipt_id,
                        );
                        if stopped(result, fail_fast) {
                            return keys_found;
                        }
                    }
                }
            }
        }
    }
    if keys_found.is_empty() {
        fatal(
            result,
            "malformed",
            format!("{label} requires key_id or public_key"),
            receipt_id,
        );
    }
    keys_found
}

fn validate_workload_actor(
    result: &mut VerifyResult,
    value: &Value,
    label: &str,
    receipt_id: Option<&Value>,
    fail_fast: bool,
) -> BTreeSet<String> {
    let Some(actor) = value.as_object() else {
        fatal(
            result,
            "malformed",
            format!("{label} must be an object"),
            receipt_id,
        );
        return BTreeSet::new();
    };
    let keys_found = extract_actor_keys(result, actor, label, receipt_id, fail_fast);
    if stopped(result, fail_fast) {
        return keys_found;
    }
    if !valid_binary_digest(actor.get("binary_digest")) {
        fatal(
            result,
            "malformed",
            format!("{label}.binary_digest missing or invalid hash digest"),
            receipt_id,
        );
    }
    keys_found
}

fn validate_human_authority(
    result: &mut VerifyResult,
    value: &Value,
    label: &str,
    receipt_id: Option<&Value>,
    fail_fast: bool,
) -> BTreeSet<String> {
    let Some(actor) = value.as_object() else {
        fatal(
            result,
            "malformed",
            format!("{label} must be an object"),
            receipt_id,
        );
        return BTreeSet::new();
    };
    extract_actor_keys(result, actor, label, receipt_id, fail_fast)
}

fn validate_authority_binding_obj(
    result: &mut VerifyResult,
    value: &Value,
    label: &str,
    receipt_id: Option<&Value>,
    known_workload_keys: &mut BTreeSet<String>,
    fail_fast: bool,
) {
    let Some(binding) = value.as_object() else {
        fatal(
            result,
            "malformed",
            format!("{label} must be an object"),
            receipt_id,
        );
        return;
    };
    let w_keys = match binding.get("workload_actor") {
        Some(w) => {
            let k = validate_workload_actor(
                result,
                w,
                &format!("{label}.workload_actor"),
                receipt_id,
                fail_fast,
            );
            known_workload_keys.extend(k.iter().cloned());
            k
        }
        None => {
            fatal(
                result,
                "malformed",
                format!("{label} missing workload_actor"),
                receipt_id,
            );
            BTreeSet::new()
        }
    };
    if stopped(result, fail_fast) {
        return;
    }
    let h_keys = match binding.get("human_authority") {
        Some(h) => validate_human_authority(
            result,
            h,
            &format!("{label}.human_authority"),
            receipt_id,
            fail_fast,
        ),
        None => {
            fatal(
                result,
                "malformed",
                format!("{label} missing human_authority"),
                receipt_id,
            );
            BTreeSet::new()
        }
    };
    if stopped(result, fail_fast) {
        return;
    }
    if !valid_signature_meaning(binding.get("signature_meaning")) {
        fatal(
            result,
            "malformed",
            format!(
                "{label}.signature_meaning invalid: {}",
                py_repr(binding.get("signature_meaning"))
            ),
            receipt_id,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if !w_keys.is_empty() && !h_keys.is_empty() && w_keys.intersection(&h_keys).next().is_some() {
        fatal(
            result,
            "authority_agent_mismatch",
            format!("{label}.human_authority cannot reuse workload_actor key"),
            receipt_id,
        );
    }
}

fn validate_review_gates_list(
    result: &mut VerifyResult,
    value: &Value,
    label: &str,
    receipt_id: Option<&Value>,
    known_workload_keys: &mut BTreeSet<String>,
    fail_fast: bool,
) {
    let Some(gates) = value.as_array().filter(|arr| !arr.is_empty()) else {
        fatal(
            result,
            "malformed",
            format!("{label} must be a non-empty array"),
            receipt_id,
        );
        return;
    };
    for (idx, gate_val) in gates.iter().enumerate() {
        let g_label = format!("{label}[{idx}]");
        let Some(gate) = gate_val.as_object() else {
            fatal(
                result,
                "malformed",
                format!("{g_label} must be an object"),
                receipt_id,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        };
        if let Some(gid) = gate.get("gate_id") {
            if !gid.is_null() && !gid.as_str().is_some_and(|s| !s.is_empty()) {
                fatal(
                    result,
                    "malformed",
                    format!("{g_label}.gate_id must be a non-empty string"),
                    receipt_id,
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        if let Some(reviewed_at) = gate.get("reviewed_at") {
            if !reviewed_at.is_null()
                && !reviewed_at
                    .as_str()
                    .is_some_and(|s| parse_timestamp(s).is_some())
            {
                fatal(
                    result,
                    "malformed",
                    format!(
                        "{g_label}.reviewed_at not RFC 3339 UTC: {}",
                        py_repr(Some(reviewed_at))
                    ),
                    receipt_id,
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        let mut local_w_keys = BTreeSet::new();
        if let Some(w) = gate.get("workload_actor") {
            if !w.is_null() {
                local_w_keys = validate_workload_actor(
                    result,
                    w,
                    &format!("{g_label}.workload_actor"),
                    receipt_id,
                    fail_fast,
                );
                known_workload_keys.extend(local_w_keys.iter().cloned());
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
        let h_keys = match gate.get("human_authority") {
            Some(h) => validate_human_authority(
                result,
                h,
                &format!("{g_label}.human_authority"),
                receipt_id,
                fail_fast,
            ),
            None => {
                fatal(
                    result,
                    "malformed",
                    format!("{g_label} missing human_authority"),
                    receipt_id,
                );
                BTreeSet::new()
            }
        };
        if stopped(result, fail_fast) {
            return;
        }
        if !valid_signature_meaning(gate.get("signature_meaning")) {
            fatal(
                result,
                "malformed",
                format!(
                    "{g_label}.signature_meaning invalid: {}",
                    py_repr(gate.get("signature_meaning"))
                ),
                receipt_id,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
        if !h_keys.is_empty()
            && (h_keys.intersection(&local_w_keys).next().is_some()
                || h_keys.intersection(known_workload_keys).next().is_some())
        {
            fatal(
                result,
                "authority_agent_mismatch",
                format!("{g_label}.human_authority cannot reuse workload_actor key"),
                receipt_id,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
}

fn check_assurance_authority_binding(
    result: &mut VerifyResult,
    bundle_object: &Map<String, Value>,
    receipts: &[Value],
    fail_fast: bool,
) {
    let profile_val = bundle_object
        .get("assurance_profile")
        .filter(|v| !v.is_null());
    if let Some(p) = profile_val {
        if p.as_str() != Some(ASSURANCE_PROFILE_1_0) {
            fatal(
                result,
                "version_unsupported",
                format!("assurance_profile={}", py_repr(Some(p))),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }

    let bundle_binding = bundle_object
        .get("authority_binding")
        .filter(|v| !v.is_null());
    let bundle_gates = bundle_object
        .get("review_gates")
        .filter(|v| !v.is_null());
    let receipt_entries: Vec<&Map<String, Value>> = receipts
        .iter()
        .filter_map(Value::as_object)
        .filter(|r| {
            r.get("authority_binding").is_some_and(|v| !v.is_null())
                || r.get("review_gates").is_some_and(|v| !v.is_null())
        })
        .collect();

    if profile_val.is_none()
        && bundle_binding.is_none()
        && bundle_gates.is_none()
        && receipt_entries.is_empty()
    {
        return;
    }

    if profile_val.and_then(Value::as_str) == Some(ASSURANCE_PROFILE_1_0)
        && bundle_binding.is_none()
        && bundle_gates.is_none()
        && receipt_entries.is_empty()
    {
        fatal(
            result,
            "malformed",
            "CPR-Assurance/1.0 requires authority_binding or review_gates",
            None,
        );
        return;
    }

    let mut bundle_workload_keys = BTreeSet::new();
    if let Some(binding) = bundle_binding {
        validate_authority_binding_obj(
            result,
            binding,
            "authority_binding",
            None,
            &mut bundle_workload_keys,
            fail_fast,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    if let Some(gates) = bundle_gates {
        validate_review_gates_list(
            result,
            gates,
            "review_gates",
            None,
            &mut bundle_workload_keys,
            fail_fast,
        );
        if stopped(result, fail_fast) {
            return;
        }
    }
    for r in receipt_entries {
        let rid = r.get("receipt_id");
        let mut receipt_workload_keys = bundle_workload_keys.clone();
        if let Some(binding) = r.get("authority_binding").filter(|v| !v.is_null()) {
            validate_authority_binding_obj(
                result,
                binding,
                "authority_binding",
                rid,
                &mut receipt_workload_keys,
                fail_fast,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
        if let Some(gates) = r.get("review_gates").filter(|v| !v.is_null()) {
            validate_review_gates_list(
                result,
                gates,
                "review_gates",
                rid,
                &mut receipt_workload_keys,
                fail_fast,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
}

fn check_accept(
    result: &mut VerifyResult,
    receipt: &Map<String, Value>,
    offers: &BTreeMap<String, &Map<String, Value>>,
    fail_fast: bool,
) {
    let Some(body) = receipt.get("body").and_then(Value::as_object) else {
        return;
    };
    let offer = body
        .get("offer_ref")
        .and_then(Value::as_str)
        .and_then(|reference| offers.get(reference));
    let Some(offer) = offer else {
        result.insufficient_reasons.push(format!(
            "missing_offer:{}",
            receipt
                .get("receipt_id")
                .and_then(Value::as_str)
                .unwrap_or("")
        ));
        return;
    };
    let Some(offer_body) = offer.get("body").and_then(Value::as_object) else {
        return;
    };
    let valid_until = offer_body.get("valid_until");
    if !validate_timestamp(valid_until) {
        fatal(
            result,
            "malformed",
            format!(
                "offer valid_until not RFC 3339 UTC: {}",
                py_repr(valid_until)
            ),
            offer.get("receipt_id"),
        );
        return;
    }
    let same_offer_id = body.get("offer_id") == offer_body.get("offer_id");
    let same_terms = body.get("terms_hash") == offer_body.get("terms_hash");
    if !same_offer_id || !same_terms {
        fatal(
            result,
            "offer_mismatch",
            "accept does not match the referenced offer",
            receipt.get("receipt_id"),
        );
        return;
    }
    let accept_issued = receipt
        .get("issued_at")
        .and_then(Value::as_str)
        .and_then(parse_timestamp);
    let valid_until_at = valid_until.and_then(Value::as_str).and_then(parse_timestamp);
    if let (Some(accept_issued), Some(valid_until_at)) = (accept_issued, valid_until_at) {
        if accept_issued > valid_until_at {
            fatal(
                result,
                "offer_expired",
                format!(
                    "accept issued after offer valid_until {}",
                    py_repr(offer_body.get("valid_until"))
                ),
                receipt.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
    if !matches!(receipt.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6")) {
        return;
    }
    let offeree = body.get("offeree").and_then(Value::as_str);
    let issuer_id = receipt
        .get("issuer")
        .and_then(Value::as_object)
        .and_then(|issuer| issuer.get("id"))
        .and_then(Value::as_str);
    match offeree {
        None | Some("") => {
            fatal(
                result,
                "malformed",
                format!("accept offeree is not a string: {}", py_repr(body.get("offeree"))),
                receipt.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
        Some(offeree) => {
            if issuer_id != Some(offeree)
                || offer_body.get("offeree").and_then(Value::as_str) != Some(offeree)
            {
                fatal(
                    result,
                    "offeree_mismatch",
                    format!(
                        "accept offeree {offeree:?} does not match the signer {issuer_id:?} / offer"
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }
    let offer_issued = offer
        .get("issued_at")
        .and_then(Value::as_str)
        .and_then(parse_timestamp);
    if let (Some(accept_issued), Some(offer_issued)) = (accept_issued, offer_issued) {
        if accept_issued < offer_issued {
            fatal(
                result,
                "accept_before_offer",
                format!("accept issued before offer {}", py_repr(offer.get("receipt_id"))),
                receipt.get("receipt_id"),
            );
        }
    }
}

/// 0.4 completeness: unreferenced accepts, and offeree receipts that skip the ref.
fn check_agreement_completeness(
    result: &mut VerifyResult,
    receipts: &[Value],
    accepts: &BTreeMap<String, &Map<String, Value>>,
    referenced: &BTreeSet<String>,
) {
    for (digest, accept) in accepts {
        if matches!(accept.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6"))
            && !referenced.contains(digest)
        {
            result.provisional_reasons.push(format!(
                "agreement_unreferenced:{}",
                accept
                    .get("receipt_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ));
        }
    }
    for receipt in receipts.iter().filter_map(Value::as_object) {
        if !matches!(receipt.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6")) {
            continue;
        }
        let Some(record_type) = receipt.get("type").and_then(Value::as_str) else {
            continue;
        };
        if !BOUND_TYPES.contains(&record_type) {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let has_ref = body
            .get("agreement_ref")
            .map(|value| !value.is_null())
            .unwrap_or(false);
        if has_ref {
            continue;
        }
        let issuer_id = receipt
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str);
        let bound_issued = receipt
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
        let (Some(issuer_id), Some(bound_at)) = (issuer_id, bound_issued) else {
            continue;
        };
        for accept in accepts.values() {
            if !matches!(accept.get("spec").and_then(Value::as_str), Some("continuity-receipt/0.4" | "continuity-receipt/0.5" | "continuity-receipt/0.6")) {
                continue;
            }
            let Some(accept_body) = accept.get("body").and_then(Value::as_object) else {
                continue;
            };
            if accept_body.get("offeree").and_then(Value::as_str) != Some(issuer_id) {
                continue;
            }
            let accept_issued = accept
                .get("issued_at")
                .and_then(Value::as_str)
                .and_then(parse_timestamp);
            let Some(accept_at) = accept_issued else {
                continue;
            };
            if accept_at <= bound_at {
                result.provisional_reasons.push(format!(
                    "missing_agreement_ref:{}",
                    receipt
                        .get("receipt_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ));
                break;
            }
        }
    }
}

fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn validate_ns3s_tombstone_obj(
    result: &mut VerifyResult,
    obj: &Map<String, Value>,
    context: &str,
    fail_fast: bool,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut erased_commits = BTreeSet::new();
    let mut erased_paths = BTreeSet::new();

    if let Some(fmt) = obj.get("format") {
        if fmt.as_str() != Some("ns3s/v3") {
            fatal(
                result,
                "malformed",
                format!("{context}.format must be 'ns3s/v3'"),
                None,
            );
            return (erased_commits, erased_paths);
        }
    }

    let erasure_count = obj.get("erasure_count");
    if let Some(count_val) = erasure_count {
        if count_val.as_u64().is_none() {
            fatal(
                result,
                "tombstone_mismatch",
                format!("{context}.erasure_count must be a non-negative integer"),
                None,
            );
            return (erased_commits, erased_paths);
        }
    }

    let ledger_digest = obj.get("ledger_digest");
    if let Some(digest_val) = ledger_digest {
        let valid = digest_val.as_str().is_some_and(is_sha256_digest);
        if !valid {
            fatal(
                result,
                "tombstone_mismatch",
                format!("{context}.ledger_digest must be a sha256 digest"),
                None,
            );
            return (erased_commits, erased_paths);
        }
    }

    if let Some(revoked_val) = obj.get("revoked_vault_ids") {
        let Some(arr) = revoked_val.as_array() else {
            fatal(
                result,
                "tombstone_mismatch",
                format!("{context}.revoked_vault_ids must be an array"),
                None,
            );
            return (erased_commits, erased_paths);
        };
        let mut ids = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(id) = item.as_u64() else {
                fatal(
                    result,
                    "tombstone_mismatch",
                    format!("{context}.revoked_vault_ids must contain non-negative integers"),
                    None,
                );
                return (erased_commits, erased_paths);
            };
            ids.push(id);
        }
        let Ok(computed) = crate::stiefel_ns3s::tombstone_ledger_digest_for_ids(&ids) else {
            fatal(
                result,
                "tombstone_mismatch",
                format!("{context}.revoked_vault_ids must be strictly sorted and unique"),
                None,
            );
            return (erased_commits, erased_paths);
        };
        if let Some(count) = erasure_count.and_then(Value::as_u64) {
            if count != ids.len() as u64 {
                fatal(
                    result,
                    "tombstone_mismatch",
                    format!("{context}.erasure_count does not match revoked_vault_ids length"),
                    None,
                );
                return (erased_commits, erased_paths);
            }
        }
        if let Some(digest) = ledger_digest.and_then(Value::as_str) {
            if digest != computed {
                fatal(
                    result,
                    "tombstone_mismatch",
                    format!("{context}.ledger_digest does not match revoked_vault_ids"),
                    None,
                );
                return (erased_commits, erased_paths);
            }
        }
    }

    if let Some(raw_commits) = obj.get("erased_commits") {
        let Some(arr) = raw_commits.as_array() else {
            fatal(
                result,
                "malformed",
                format!("{context}.erased_commits must be a list of sha256 digests"),
                None,
            );
            return (erased_commits, erased_paths);
        };
        for item in arr {
            let Some(c) = item.as_str().filter(|s| is_sha256_digest(s)) else {
                fatal(
                    result,
                    "malformed",
                    format!("{context}.erased_commits must be a list of sha256 digests"),
                    None,
                );
                return (erased_commits, erased_paths);
            };
            erased_commits.insert(c.to_string());
        }
    }

    if let Some(raw_paths) = obj.get("erased_paths") {
        let Some(arr) = raw_paths.as_array() else {
            fatal(
                result,
                "malformed",
                format!("{context}.erased_paths must be a list of non-empty strings"),
                None,
            );
            return (erased_commits, erased_paths);
        };
        for item in arr {
            let Some(p) = item.as_str().filter(|s| !s.is_empty()) else {
                fatal(
                    result,
                    "malformed",
                    format!("{context}.erased_paths must be a list of non-empty strings"),
                    None,
                );
                return (erased_commits, erased_paths);
            };
            erased_paths.insert(p.to_string());
        }
    }

    let _ = fail_fast;
    (erased_commits, erased_paths)
}

fn resolve_receipt_path<'a>(receipts: &'a [Value], path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let first = parts.next()?;
    let idx_str = first.strip_prefix("receipts[")?.strip_suffix(']')?;
    let idx: usize = idx_str.parse().ok()?;
    let mut node = receipts.get(idx)?;
    for token in parts {
        if let Some(rest_stripped) = token.strip_suffix(']') {
            if let Some((key, arr_idx_str)) = rest_stripped.split_once('[') {
                let arr_idx: usize = arr_idx_str.parse().ok()?;
                node = node.as_object()?.get(key)?.as_array()?.get(arr_idx)?;
                continue;
            }
        }
        node = node.as_object()?.get(token)?;
    }
    Some(node)
}

fn check_redactions(
    result: &mut VerifyResult,
    receipts: &[Value],
    disclosure_map: Option<&Map<String, Value>>,
    ns3s_tombstones: Option<&Value>,
    fail_fast: bool,
) {
    let mut tombstoned_commits: BTreeSet<String> = BTreeSet::new();
    let mut tombstoned_paths: BTreeSet<String> = BTreeSet::new();

    if let Some(ns3s_val) = ns3s_tombstones {
        if let Some(ns3s_obj) = ns3s_val.as_object() {
            let (c_set, p_set) =
                validate_ns3s_tombstone_obj(result, ns3s_obj, "ns3s_tombstones", fail_fast);
            if stopped(result, fail_fast) {
                return;
            }
            tombstoned_commits.extend(c_set);
            tombstoned_paths.extend(p_set);
        } else {
            fatal(
                result,
                "malformed",
                "ns3s_tombstones is not an object",
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }

    let root = Value::Array(receipts.to_vec());
    let mut redactions: Vec<(String, &Map<String, Value>)> = Vec::new();
    iter_redactions(&root, "receipts", &mut redactions);

    let mut tombstoned_summary: Vec<String> = Vec::new();
    let mut retained_summary: Vec<String> = Vec::new();

    for (path, field) in redactions {
        if required_field_for_path(&path, receipts).is_some() {
            fatal(
                result,
                "redacted_required",
                format!("required field redacted at {path}"),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        }

        let disposition = field.get("erasure_disposition").and_then(Value::as_str);
        if field.contains_key("erasure_disposition")
            && !matches!(
                disposition,
                Some("erased") | Some("retained_under_obligation")
            )
        {
            fatal(
                result,
                "malformed",
                format!("invalid erasure_disposition at {path}"),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        }
        if disposition == Some("retained_under_obligation") && py_truthy(field.get("erased")) {
            fatal(
                result,
                "claim_contradiction",
                format!("erased field cannot be retained_under_obligation at {path}"),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        }

        if let Some(t_val) = field.get("tombstone") {
            let Some(t_obj) = t_val.as_object() else {
                fatal(
                    result,
                    "malformed",
                    format!("tombstone at {path} is not an object"),
                    None,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            };
            let (c_set, p_set) = validate_ns3s_tombstone_obj(
                result,
                t_obj,
                &format!("{path}.tombstone"),
                fail_fast,
            );
            if stopped(result, fail_fast) {
                return;
            }
            tombstoned_commits.extend(c_set);
            tombstoned_paths.extend(p_set);
        }

        if field.contains_key("merkle_root")
            || field.contains_key("merkle_path")
            || field.contains_key("leaf_index")
            || field.contains_key("tree_size")
        {
            let proof_ok = match (
                field.get("commit").and_then(Value::as_str),
                field.get("merkle_root").and_then(Value::as_str),
                field.get("leaf_index").and_then(Value::as_u64),
                field.get("tree_size").and_then(Value::as_u64),
                field.get("merkle_path").and_then(Value::as_array),
            ) {
                (Some(c), Some(r), Some(li), Some(ts), Some(mp)) => {
                    crate::disclose::verify_salted_merkle_proof(&path, c, r, li, ts, mp)
                }
                _ => false,
            };
            if !proof_ok {
                fatal(
                    result,
                    "merkle_commit_mismatch",
                    format!("salted merkle proof failed at {path}"),
                    None,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            }
        }

        let is_erased = py_truthy(field.get("erased"))
            || disposition == Some("erased")
            || field.contains_key("tombstone")
            || tombstoned_paths.contains(&path);
        if is_erased {
            if let Some(c) = field.get("commit").and_then(Value::as_str) {
                tombstoned_commits.insert(c.to_string());
            }
            tombstoned_paths.insert(path.clone());
        }

        let entry = disclosure_map.and_then(|map| map.get(path.as_str()));
        if is_erased {
            if entry.is_some() {
                fatal(
                    result,
                    "erasure_resurrection",
                    format!("erased payload re-presented at {path}"),
                    None,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            }
            result
                .insufficient_reasons
                .push(format!("erased_content:{path}"));
            if !tombstoned_summary.contains(&path) {
                tombstoned_summary.push(path);
            }
            continue;
        }

        if let Some(entry_obj) = entry.and_then(Value::as_object) {
            if !entry_obj.is_empty()
                && entry_obj.contains_key("salt")
                && entry_obj.contains_key("value")
            {
                let computed = match (
                    entry_obj.get("salt").and_then(Value::as_str),
                    entry_obj.get("value"),
                ) {
                    (Some(salt), Some(value)) => commit_field(salt, value).ok(),
                    _ => None,
                };
                if computed.as_deref() != field.get("commit").and_then(Value::as_str) {
                    fatal(
                        result,
                        "commit_mismatch",
                        format!("commit mismatch at {path}"),
                        None,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                }
                if let Some(ref c) = computed {
                    if tombstoned_commits.contains(c) {
                        fatal(
                            result,
                            "erasure_resurrection",
                            format!("tombstoned commit replayed at {path}"),
                            None,
                        );
                        if stopped(result, fail_fast) {
                            return;
                        }
                        continue;
                    }
                }
                if disposition == Some("retained_under_obligation")
                    && !retained_summary.contains(&path)
                {
                    retained_summary.push(path);
                }
                continue;
            }
        }

        if let Some(c) = field.get("commit").and_then(Value::as_str) {
            if tombstoned_commits.contains(c) {
                fatal(
                    result,
                    "erasure_resurrection",
                    format!("tombstoned commit replayed without erasure at {path}"),
                    None,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            }
        }

        if disposition == Some("retained_under_obligation") {
            result
                .provisional_reasons
                .push(format!("retained_under_obligation:{path}"));
            if !retained_summary.contains(&path) {
                retained_summary.push(path);
            }
        } else {
            result
                .provisional_reasons
                .push(format!("redacted_without_disclosure:{path}"));
        }
    }

    if let Some(d_map) = disclosure_map {
        for (d_path, entry_val) in d_map {
            if let Some(entry_obj) = entry_val.as_object() {
                if let (Some(salt), Some(value)) = (
                    entry_obj.get("salt").and_then(Value::as_str),
                    entry_obj.get("value"),
                ) {
                    if let Ok(commit) = commit_field(salt, value) {
                        if tombstoned_commits.contains(&commit) {
                            fatal(
                                result,
                                "erasure_resurrection",
                                format!("tombstoned commit replayed in disclosure_map at {d_path}"),
                                None,
                            );
                            if stopped(result, fail_fast) {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    for t_path in &tombstoned_paths {
        if let Some(val) = resolve_receipt_path(receipts, t_path) {
            let is_redacted_node = val
                .as_object()
                .and_then(|m| m.get("redacted"))
                .and_then(Value::as_bool)
                == Some(true);
            if !is_redacted_node {
                fatal(
                    result,
                    "erasure_resurrection",
                    format!("erased path re-presented in plaintext at {t_path}"),
                    None,
                );
                if stopped(result, fail_fast) {
                    return;
                }
            }
        }
    }

    if !tombstoned_summary.is_empty() {
        result.summary.insert(
            "erasure_status".to_string(),
            Value::String("TOMBSTONED".to_string()),
        );
        result.summary.insert(
            "tombstoned_paths".to_string(),
            Value::Array(tombstoned_summary.into_iter().map(Value::String).collect()),
        );
    }
    if !retained_summary.is_empty() {
        result.summary.insert(
            "retained_under_obligation".to_string(),
            Value::Array(retained_summary.into_iter().map(Value::String).collect()),
        );
    }
}

/// Collect `(path, node)` for every `{"redacted": true}` node, Python order not
/// required for verdicts (paths/reasons are identical).
fn iter_redactions<'a>(
    node: &'a Value,
    path: &str,
    out: &mut Vec<(String, &'a Map<String, Value>)>,
) {
    match node {
        Value::Object(map) => {
            if map.get("redacted") == Some(&Value::Bool(true)) {
                out.push((path.to_string(), map));
                return;
            }
            for (key, value) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                iter_redactions(value, &child, out);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                iter_redactions(value, &format!("{path}[{index}]"), out);
            }
        }
        _ => {}
    }
}

/// `_required_field_for_path`: required body fields may not be redacted.
pub(crate) fn required_field_for_path(path: &str, receipts: &[Value]) -> Option<String> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.len() < 3 || !parts[0].starts_with("receipts[") || parts[1] != "body" {
        return None;
    }
    let index_text = parts[0].strip_prefix("receipts[")?.trim_end_matches(']');
    let index: usize = index_text.parse().ok()?;
    let receipt = receipts.get(index).and_then(Value::as_object)?;
    let record_type = receipt.get("type").and_then(Value::as_str)?;
    required_fields(record_type, receipt.get("spec").and_then(Value::as_str))
        .filter(|fields| fields.contains(&parts[2]))
        .map(|_| parts[2].to_string())
}

/// 0.2: counterparty attestations are verified per-signature and reported.
/// Absence is reported in the summary but does not change the verdict.
fn check_attestations(result: &mut VerifyResult, receipts: &[Value], fail_fast: bool) {
    let mut seen: Vec<Value> = Vec::new();
    for receipt in receipts.iter().filter_map(Value::as_object) {
        if receipt.get("type").and_then(Value::as_str) != Some("delivery.attestation") {
            continue;
        }
        let body = receipt.get("body").and_then(Value::as_object);
        let counterparty = body
            .and_then(|body| body.get("counterparty"))
            .and_then(Value::as_object);
        let counterparty_id = counterparty.and_then(|item| item.get("id"));
        let attestation = counterparty.and_then(|item| item.get("attestation"));

        if !py_truthy(attestation) {
            let mut entry = Map::new();
            entry.insert(
                "receipt_id".to_string(),
                receipt.get("receipt_id").cloned().unwrap_or(Value::Null),
            );
            entry.insert(
                "counterparty".to_string(),
                counterparty_id.cloned().unwrap_or(Value::Null),
            );
            entry.insert(
                "attestation".to_string(),
                Value::String("absent".to_string()),
            );
            seen.push(Value::Object(entry));
            continue;
        }

        let attestation_object = attestation.and_then(Value::as_object);
        let algorithm_ok = attestation_object
            .and_then(|item| item.get("alg"))
            .and_then(Value::as_str)
            == Some("ed25519");
        let key = attestation_object
            .and_then(|item| item.get("key"))
            .and_then(Value::as_str);
        let value = attestation_object
            .and_then(|item| item.get("value"))
            .and_then(Value::as_str);
        let valid = match (body, key, value) {
            (Some(body), Some(key), Some(value)) if algorithm_ok => {
                let message = Value::Object(attestation_view(body));
                canonical_bytes(&message)
                    .map(|bytes| didkey::verify(key, &bytes, value))
                    .unwrap_or(false)
            }
            _ => false,
        };

        let mut entry = Map::new();
        entry.insert(
            "receipt_id".to_string(),
            receipt.get("receipt_id").cloned().unwrap_or(Value::Null),
        );
        entry.insert(
            "counterparty".to_string(),
            counterparty_id.cloned().unwrap_or(Value::Null),
        );
        entry.insert(
            "attestation".to_string(),
            Value::String(if valid { "valid" } else { "invalid" }.to_string()),
        );
        entry.insert(
            "key".to_string(),
            attestation_object
                .and_then(|item| item.get("key"))
                .cloned()
                .unwrap_or(Value::Null),
        );
        seen.push(Value::Object(entry));

        if !valid {
            fatal(
                result,
                "bad_attestation",
                "counterparty attestation does not verify",
                receipt.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
    if !seen.is_empty() {
        result
            .summary
            .insert("attestations".to_string(), Value::Array(seen));
    }
}

/// The view a counterparty attestation signs: body without
/// `counterparty.attestation`.
fn attestation_view(body: &Map<String, Value>) -> Map<String, Value> {
    let mut view = body.clone();
    if let Some(counterparty) = view.get("counterparty").and_then(Value::as_object).cloned() {
        let mut counterparty = counterparty;
        counterparty.remove("attestation");
        view.insert("counterparty".to_string(), Value::Object(counterparty));
    }
    view
}

/// 0.2: `observed_sources_hash` is a flat sha256 or a merkle-sha256 root.
fn check_provenance(result: &mut VerifyResult, receipts: &[Value], fail_fast: bool) {
    for receipt in receipts.iter().filter_map(Value::as_object) {
        if receipt.get("type").and_then(Value::as_str) != Some("task.decision") {
            continue;
        }
        let Some(provenance) = receipt
            .get("body")
            .and_then(Value::as_object)
            .and_then(|body| body.get("input_provenance"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        let Some(observed) = provenance
            .get("observed_sources_hash")
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let supported = observed
            .as_str()
            .map(|text| {
                PROVENANCE_PREFIXES
                    .iter()
                    .any(|prefix| text.starts_with(*prefix))
            })
            .unwrap_or(false);
        if !supported {
            fatal(
                result,
                "provenance_invalid",
                format!(
                    "observed_sources_hash has unsupported form: {}",
                    py_repr(Some(observed))
                ),
                receipt.get("receipt_id"),
            );
            if stopped(result, fail_fast) {
                return;
            }
        }
    }
}

/// 0.2: bundle-level and external revocation statements, self-signed by the revoked key.
///
/// A receipt is `UNTRUSTED` (`key_revoked`) when its issuer key was revoked at
/// or before the receipt's `issued_at`; receipts before revocation remain
/// valid, and invalid statements are themselves an error (fail-closed).
fn check_revocations(
    result: &mut VerifyResult,
    bundle: &Map<String, Value>,
    receipts: &[Value],
    options: &VerifyOptions<'_>,
    eval_dt: Option<Timestamp>,
) {
    let bundle_slice: &[Value] = match bundle.get("revocations") {
        None | Some(Value::Null) => &[],
        Some(Value::Array(items)) => {
            if items.iter().any(|statement| !statement.is_object()) {
                return;
            }
            items.as_slice()
        }
        Some(_) => return,
    };
    if bundle_slice.is_empty() && options.external_revocations.is_none() {
        return;
    }

    let mut groups: Vec<&[Value]> = Vec::new();
    if !bundle_slice.is_empty() {
        groups.push(bundle_slice);
    }
    if let Some(external) = options.external_revocations {
        groups.push(external);
    }
    let merged = crate::revocations::merge_statements(groups);
    let (revoked, statement_errors) = verify_revocation_statements(&merged);
    if !statement_errors.is_empty() {
        if options.fail_fast {
            if let Some(first) = statement_errors.into_iter().next() {
                result.errors.push(first);
            }
            return;
        }
        result.errors.extend(statement_errors);
    }

    let checked = revoked.len();
    let total = merged.len();
    let active_revoked: Vec<(String, Timestamp)> = match eval_dt {
        Some(cutoff) => revoked
            .into_iter()
            .filter(|(_, revoked_at)| *revoked_at <= cutoff)
            .collect(),
        None => revoked,
    };
    let applied = active_revoked.len();

    if let Some(ts) = options.eval_time {
        let mut eval_map = Map::new();
        eval_map.insert("eval_time".to_string(), Value::String(ts.to_string()));
        eval_map.insert("revocations_applied".to_string(), Value::from(applied));
        eval_map.insert("revocations_total".to_string(), Value::from(total));
        result
            .summary
            .insert("evaluation".to_string(), Value::Object(eval_map));
    }
    if !merged.is_empty() {
        result
            .summary
            .insert("revocations_checked".to_string(), Value::from(checked));
    }
    if let Some(external) = options.external_revocations {
        result
            .summary
            .insert("revocations_external".to_string(), Value::from(external.len()));
    }

    for receipt in receipts.iter().filter_map(Value::as_object) {
        let key_id = receipt
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str);
        let Some(key_id) = key_id else {
            continue;
        };
        let issued_at = receipt.get("issued_at");
        if !validate_timestamp(issued_at) {
            continue;
        }
        let Some(issued_timestamp) = issued_at.and_then(Value::as_str).and_then(parse_timestamp)
        else {
            continue;
        };
        for (revoked_key, revoked_at) in &active_revoked {
            if revoked_key == key_id && issued_timestamp >= *revoked_at {
                fatal(
                    result,
                    "key_revoked",
                    format!(
                        "issuer key {key_id} was revoked at {}",
                        isoformat(revoked_at)
                    ),
                    receipt.get("receipt_id"),
                );
                if stopped(result, options.fail_fast) {
                    return;
                }
            }
        }
    }
}

/// Verify self-signed revocation statements (0.2 §7.5), shared by the bundle
/// verifier and the verification-receipt verifier.
///
/// Returns the verified `(key, revoked_at)` pairs plus structured
/// `bad_revocation` errors for statements that do not verify. Callers decide
/// fatality (the bundle verifier fails closed) and how to apply the times.
pub(crate) fn verify_revocation_statements(
    statements: &[Value],
) -> (Vec<(String, Timestamp)>, Vec<ErrorEntry>) {
    let mut revoked: Vec<(String, Timestamp)> = Vec::new();
    let mut errors: Vec<ErrorEntry> = Vec::new();
    for statement in statements {
        let Some(statement) = statement.as_object() else {
            errors.push(ErrorEntry {
                code: "bad_revocation".to_string(),
                detail: "revocation statement is not an object".to_string(),
                receipt_id: Value::Null,
            });
            continue;
        };
        let key_id = statement.get("key").and_then(Value::as_str);
        let revoked_at = statement.get("revoked_at");
        if key_id.is_none() || !validate_timestamp(revoked_at) {
            errors.push(ErrorEntry {
                code: "bad_revocation".to_string(),
                detail: format!(
                    "malformed revocation statement for {}",
                    py_repr(statement.get("key"))
                ),
                receipt_id: Value::Null,
            });
            continue;
        }
        let key_id = key_id.unwrap_or_default();
        let revoked_at_text = revoked_at.and_then(Value::as_str).unwrap_or_default();

        let sig = statement.get("sig").and_then(Value::as_object);
        let signature_ok = sig.and_then(|item| item.get("alg")).and_then(Value::as_str)
            == Some("ed25519")
            && py_truthy(sig.and_then(|item| item.get("value")));
        if !signature_ok {
            errors.push(ErrorEntry {
                code: "bad_revocation".to_string(),
                detail: format!(
                    "revocation statement unsigned for {}",
                    py_repr(statement.get("key"))
                ),
                receipt_id: Value::Null,
            });
            continue;
        }

        let mut unsigned = statement.clone();
        unsigned.remove("sig");
        let verified = match canonical_bytes(&Value::Object(unsigned)) {
            Ok(message) => sig
                .and_then(|item| item.get("value"))
                .and_then(Value::as_str)
                .map(|value| didkey::verify(key_id, &message, value))
                .unwrap_or(false),
            Err(_) => false,
        };
        if !verified {
            errors.push(ErrorEntry {
                code: "bad_revocation".to_string(),
                detail: format!(
                    "revocation signature invalid for {}",
                    py_repr(statement.get("key"))
                ),
                receipt_id: Value::Null,
            });
            continue;
        }
        let Some(revoked_timestamp) = parse_timestamp(revoked_at_text) else {
            continue; // validated above; defensive
        };
        revoked.push((key_id.to_string(), revoked_timestamp));
    }
    (revoked, errors)
}

/// Anchors: shape and digest binding only (`anchor.hash == receipt_digest`).
fn check_anchors(
    result: &mut VerifyResult,
    bundle: &Map<String, Value>,
    receipts: &[Value],
    require_anchor: bool,
    fail_fast: bool,
) {
    let anchors = bundle.get("anchors");
    if !py_truthy(anchors) {
        if require_anchor {
            result
                .provisional_reasons
                .push("anchor_missing".to_string());
        }
        return;
    }
    let Some(anchor_list) = anchors.and_then(Value::as_array) else {
        return;
    };

    let mut kinds: Vec<Value> = Vec::new();
    for anchor in anchor_list {
        let Some(anchor_object) = anchor.as_object() else {
            continue;
        };
        let target = anchor_object.get("target");
        let target_receipt = find_receipt_by_id(receipts, target);
        let bound = match (
            target_receipt,
            anchor_object
                .get("hash")
                .and_then(Value::as_str),
        ) {
            (Some(receipt), Some(hash)) => receipt_digest(receipt)
                .map(|digest| digest == hash)
                .unwrap_or(false),
            _ => false,
        };
        if !bound {
            fatal(
                result,
                "anchor_invalid",
                format!("anchor invalid for {}", py_str(target)),
                None,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        }
        let meta = anchor_object
            .get("anchor")
            .filter(|value| !value.is_null());
        if let Some(meta) = meta {
            let anchor_type = meta.as_object().and_then(|item| item.get("type"));
            match anchor_type
                .and_then(Value::as_str)
                .filter(|name| ANCHOR_TYPES.contains(name))
            {
                Some(name) => kinds.push(Value::String(name.to_string())),
                None => {
                    let rendered = if meta.is_object() {
                        py_repr(anchor_type)
                    } else {
                        py_repr(Some(meta))
                    };
                    fatal(
                        result,
                        "anchor_invalid",
                        format!("unknown anchor type: {rendered}"),
                        None,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                }
            }
        }
    }
    let summary_kinds = if kinds.is_empty() {
        vec![Value::String("hash-only".to_string())]
    } else {
        kinds
    };
    result
        .summary
        .insert("anchors".to_string(), Value::Array(summary_kinds));
}

fn check_eval_time(result: &mut VerifyResult, receipts: &[Value], eval_dt: Timestamp) {
    for receipt in receipts.iter().filter_map(Value::as_object) {
        let Some(issued_at) = receipt
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp)
        else {
            continue;
        };
        if issued_at > eval_dt {
            let rid = receipt
                .get("receipt_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            result
                .insufficient_reasons
                .push(format!("after_eval_time:{rid}"));
        }
    }
}

/// 0.6 `chain_head`: optional bundle-level commitment to the final receipt.
///
/// Absence is not an error. When present, `seq`, `receipt_id`, and the
/// canonical digest must match the final receipt, else `head_mismatch`
/// (fatal). An optional `anchored {type, proof_ref}` reuses the anchor type
/// vocabulary and is reported in the summary; an unknown type or missing
/// `proof_ref` is `head_anchor_invalid` (fatal). Under `require_anchor`, an
/// unanchored head adds the provisional reason `head_anchor_missing`.
fn check_chain_head(
    result: &mut VerifyResult,
    bundle: &Map<String, Value>,
    receipts: &[Value],
    require_anchor: bool,
) {
    let Some(head) = bundle.get("chain_head").filter(|value| !value.is_null()) else {
        return; // absence is fine; a wrong shape was recorded as malformed
    };
    let Some(head) = head.as_object() else {
        return;
    };
    let Some(last) = receipts.iter().rev().find_map(Value::as_object) else {
        return; // empty/ill-formed chains already carry their own error
    };
    let Ok(digest) = receipt_digest(last) else {
        return; // not canonically encodable; already recorded
    };
    let digest_value = Value::String(digest);
    if !python_eq(py_get(head, "seq"), py_get(last, "seq"))
        || !python_eq(py_get(head, "receipt_id"), py_get(last, "receipt_id"))
        || !python_eq(py_get(head, "digest"), Some(&digest_value))
    {
        fatal(
            result,
            "head_mismatch",
            "chain_head does not match the final receipt",
            None,
        );
        return;
    }
    let Some(anchored) = head.get("anchored").filter(|value| !value.is_null()) else {
        if require_anchor {
            result
                .provisional_reasons
                .push("head_anchor_missing".to_string());
        }
        return;
    };
    let anchored_object = anchored.as_object();
    let anchor_type = anchored_object
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .filter(|name| ANCHOR_TYPES.contains(name));
    let proof_ref_ok = anchored_object
        .and_then(|object| object.get("proof_ref"))
        .and_then(Value::as_str)
        .is_some_and(|proof| !proof.is_empty());
    let (Some(anchor_type), true) = (anchor_type, proof_ref_ok) else {
        fatal(
            result,
            "head_anchor_invalid",
            "chain_head anchored entry is invalid",
            None,
        );
        return;
    };
    let mut head_summary = Map::new();
    head_summary.insert(
        "seq".to_string(),
        last.get("seq").cloned().unwrap_or(Value::Null),
    );
    head_summary.insert(
        "anchored".to_string(),
        Value::String(anchor_type.to_string()),
    );
    result
        .summary
        .insert("chain_head".to_string(), Value::Object(head_summary));
}

fn is_obs_spec(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|spec| OBS_SPECS.contains(&spec))
}

fn collect_backed_refs(
    bundle: &Map<String, Value>,
    receipts: &[Value],
    receipt_digests: &[Option<String>],
    sig_verified: &[bool],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut sig_refs = BTreeSet::new();
    let mut anchor_refs = BTreeSet::new();
    let mut by_id_digest: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for (index, receipt_val) in receipts.iter().enumerate() {
        let digest_opt = receipt_digests.get(index).and_then(|d| d.as_deref());
        if let Some(rid) = receipt_val
            .as_object()
            .and_then(|o| o.get("receipt_id"))
            .and_then(Value::as_str)
        {
            by_id_digest.insert(rid, digest_opt);
        }
        if sig_verified.get(index).copied().unwrap_or(false) {
            if let Some(digest) = digest_opt {
                sig_refs.insert(digest.to_string());
            }
        }
    }
    if let Some(anchors) = bundle.get("anchors").and_then(Value::as_array) {
        for anchor in anchors {
            let Some(anchor_obj) = anchor.as_object() else {
                continue;
            };
            let Some(target_id) = anchor_obj.get("target").and_then(Value::as_str) else {
                continue;
            };
            let Some(digest) = by_id_digest.get(target_id).copied().flatten() else {
                continue;
            };
            let hash_matches = anchor_obj
                .get("hash")
                .and_then(Value::as_str)
                .is_some_and(|h| h == digest);
            let meta_ok = anchor_obj
                .get("anchor")
                .and_then(Value::as_object)
                .is_some_and(|meta| {
                    !meta.is_empty()
                        && meta
                            .get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|name| ANCHOR_TYPES.contains(&name))
                });
            if hash_matches && meta_ok {
                anchor_refs.insert(digest.to_string());
            }
        }
    }
    (sig_refs, anchor_refs)
}

fn is_backed_ref(
    proof_ref: Option<&str>,
    self_digest: Option<&str>,
    sig_refs: &BTreeSet<String>,
    anchor_refs: &BTreeSet<String>,
) -> bool {
    let Some(r) = proof_ref.filter(|s| !s.is_empty()) else {
        return false;
    };
    if anchor_refs.contains(r) {
        return true;
    }
    if self_digest.is_some_and(|d| d == r) {
        return false;
    }
    sig_refs.contains(r)
}

fn check_negative_scope(
    result: &mut VerifyResult,
    receipts: &[Value],
    receipt_digests: &[Option<String>],
    sig_refs: &BTreeSet<String>,
    anchor_refs: &BTreeSet<String>,
    fail_fast: bool,
) {
    let mut all_unchecked_items: BTreeSet<String> = BTreeSet::new();

    for receipt in receipts.iter().filter_map(Value::as_object) {
        if !is_obs_spec(receipt.get("spec")) {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let Some(neg_val) = body.get("negative_scope").filter(|v| !v.is_null()) else {
            continue;
        };
        let rid = receipt.get("receipt_id");
        let Some(neg) = neg_val.as_object() else {
            fatal(result, "malformed", "negative_scope must be an object", rid);
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        };
        if let Some(unchecked_val) = neg.get("unchecked").filter(|v| !v.is_null()) {
            let Some(unchecked) = unchecked_val.as_array() else {
                fatal(
                    result,
                    "malformed",
                    "negative_scope.unchecked must be a list",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            };
            for entry_val in unchecked {
                let Some(entry) = entry_val.as_object() else {
                    fatal(
                        result,
                        "malformed",
                        "negative_scope.unchecked entry must be an object",
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                };
                let Some(item) = entry.get("item").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                    fatal(
                        result,
                        "malformed",
                        "negative_scope.unchecked item must be nonempty text",
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                };
                let status = entry.get("status").and_then(Value::as_str);
                if matches!(status, Some("verified" | "proof_attached" | "confirmed")) {
                    fatal(
                        result,
                        "claim_contradiction",
                        format!("unchecked item {item:?} cannot have status {status:?}"),
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                }
                if !matches!(status, Some("unchecked" | "unobservable" | "disclosed_erased")) {
                    fatal(
                        result,
                        "malformed",
                        format!("negative_scope.unchecked status is invalid for {item:?}"),
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                }
                if entry
                    .get("reason")
                    .filter(|v| !v.is_null())
                    .is_some_and(|v| !v.is_string())
                {
                    fatal(
                        result,
                        "malformed",
                        format!("negative_scope.unchecked reason must be a string for {item:?}"),
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                    continue;
                }
                all_unchecked_items.insert(item.to_string());
            }
        }
    }

    for (index, receipt_val) in receipts.iter().enumerate() {
        let Some(receipt) = receipt_val.as_object() else {
            continue;
        };
        let self_digest = receipt_digests.get(index).and_then(|d| d.as_deref());
        if !is_obs_spec(receipt.get("spec")) {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        let Some(neg) = body.get("negative_scope").and_then(Value::as_object) else {
            continue;
        };
        let rid = receipt.get("receipt_id");
        let Some(claims_val) = neg.get("claims").filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(claims) = claims_val.as_array() else {
            fatal(
                result,
                "malformed",
                "negative_scope.claims must be a list",
                rid,
            );
            if stopped(result, fail_fast) {
                return;
            }
            continue;
        };
        for entry_val in claims {
            let Some(entry) = entry_val.as_object() else {
                fatal(
                    result,
                    "malformed",
                    "negative_scope.claims entry must be an object",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            };
            let Some(item) = entry.get("item").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                fatal(
                    result,
                    "malformed",
                    "negative_scope.claims item must be nonempty text",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            };
            let status = entry.get("status").and_then(Value::as_str);
            if !matches!(status, Some("verified" | "unverified")) {
                fatal(
                    result,
                    "malformed",
                    format!("negative_scope.claims status is invalid for {item:?}"),
                    rid,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            }
            let proof_ref_val = entry.get("proof_ref").filter(|v| !v.is_null());
            if proof_ref_val.is_some_and(|v| !v.is_string()) {
                fatal(
                    result,
                    "malformed",
                    format!("negative_scope.claims proof_ref must be a string for {item:?}"),
                    rid,
                );
                if stopped(result, fail_fast) {
                    return;
                }
                continue;
            }
            if status == Some("verified") {
                if all_unchecked_items.contains(item) {
                    fatal(
                        result,
                        "claim_contradiction",
                        format!("claim {item:?} marked verified contradicts negative_scope.unchecked"),
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return;
                    }
                } else {
                    let backed = is_backed_ref(
                        proof_ref_val.and_then(Value::as_str),
                        self_digest,
                        sig_refs,
                        anchor_refs,
                    );
                    if !backed {
                        fatal(
                            result,
                            "unbacked_verification_claim",
                            format!("verified claim {item:?} lacks a resolving proof_ref"),
                            rid,
                        );
                        if stopped(result, fail_fast) {
                            return;
                        }
                    }
                }
            }
        }
    }

    if !all_unchecked_items.is_empty() {
        result.summary.insert(
            "unobservable_claims".to_string(),
            Value::Array(all_unchecked_items.into_iter().map(Value::String).collect()),
        );
    }
}

fn check_cross_layer_anchors(
    result: &mut VerifyResult,
    bundle: &Map<String, Value>,
    receipts: &[Value],
    receipt_digests: &[Option<String>],
    require_anchor: bool,
    sig_refs: &BTreeSet<String>,
    anchor_refs: &BTreeSet<String>,
    fail_fast: bool,
) {
    let mut unobservable_anchors: Vec<String> = Vec::new();

    let mut check_entries = |entries_val: &Value, rid: Option<&Value>, self_digest: Option<&str>| -> bool {
        let Some(entries) = entries_val.as_array() else {
            fatal(
                result,
                "anchor_invalid",
                "cross_layer_anchors must be a list",
                rid,
            );
            return !stopped(result, fail_fast);
        };
        for entry_val in entries {
            let Some(entry) = entry_val.as_object() else {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors entry must be an object",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            };
            let Some(layer) = entry.get("layer").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors layer must be nonempty text",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            };
            if entry
                .get("anchor_type")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors anchor_type must be nonempty text",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            }
            if !prefixed_hex(entry.get("reference"), "sha256:") {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors reference must be a sha256 digest",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            }
            let reference = entry
                .get("reference")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let binding_mode = entry.get("binding_mode").and_then(Value::as_str);
            if !matches!(
                binding_mode,
                Some("declared_only" | "proof_attached" | "verifier_receipt_bound")
            ) {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors binding_mode is invalid",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            }
            let proof_ref_val = entry.get("proof_ref").filter(|v| !v.is_null());
            if proof_ref_val.is_some_and(|v| !v.is_string()) {
                fatal(
                    result,
                    "anchor_invalid",
                    "cross_layer_anchors proof_ref must be a string",
                    rid,
                );
                if stopped(result, fail_fast) {
                    return false;
                }
                continue;
            }
            if binding_mode == Some("declared_only") {
                let tag = format!("{layer}:{reference}");
                if !unobservable_anchors.contains(&tag) {
                    unobservable_anchors.push(tag);
                }
                if require_anchor {
                    result
                        .provisional_reasons
                        .push(format!("cross_layer_anchor_unverified:{layer}:{reference}"));
                }
            } else {
                let backed = is_backed_ref(
                    proof_ref_val.and_then(Value::as_str),
                    self_digest,
                    sig_refs,
                    anchor_refs,
                );
                if !backed {
                    fatal(
                        result,
                        "unbacked_verification_claim",
                        format!(
                            "cross_layer_anchors {layer}:{reference} with {} lacks a resolving proof_ref",
                            binding_mode.unwrap_or_default()
                        ),
                        rid,
                    );
                    if stopped(result, fail_fast) {
                        return false;
                    }
                }
            }
        }
        true
    };

    if is_obs_spec(bundle.get("spec")) {
        if let Some(entries_val) = bundle.get("cross_layer_anchors").filter(|v| !v.is_null()) {
            if !check_entries(entries_val, None, None) {
                return;
            }
        }
    }

    for (index, receipt_val) in receipts.iter().enumerate() {
        let Some(receipt) = receipt_val.as_object() else {
            continue;
        };
        if !is_obs_spec(receipt.get("spec")) {
            continue;
        }
        let Some(body) = receipt.get("body").and_then(Value::as_object) else {
            continue;
        };
        if let Some(entries_val) = body.get("cross_layer_anchors").filter(|v| !v.is_null()) {
            let self_digest = receipt_digests.get(index).and_then(|d| d.as_deref());
            if !check_entries(entries_val, receipt.get("receipt_id"), self_digest) {
                return;
            }
        }
    }

    if !unobservable_anchors.is_empty() {
        result.summary.insert(
            "unobservable_anchors".to_string(),
            Value::Array(unobservable_anchors.into_iter().map(Value::String).collect()),
        );
    }
}

fn check_causal_relations(
    result: &mut VerifyResult,
    receipts: &[Value],
    receipt_digests: &[Option<String>],
    fail_fast: bool,
) {
    let mut prior_digests: BTreeSet<String> = BTreeSet::new();
    for (index, receipt_val) in receipts.iter().enumerate() {
        let Some(receipt) = receipt_val.as_object() else {
            continue;
        };
        let rid = receipt.get("receipt_id");
        if is_obs_spec(receipt.get("spec")) {
            if let Some(body) = receipt.get("body").and_then(Value::as_object) {
                if let Some(relations_val) = body.get("causal_relations").filter(|v| !v.is_null()) {
                    let Some(relations) = relations_val.as_array() else {
                        fatal(result, "malformed", "causal_relations must be a list", rid);
                        if stopped(result, fail_fast) {
                            return;
                        }
                        continue;
                    };
                    for entry_val in relations {
                        let Some(entry) = entry_val.as_object() else {
                            fatal(
                                result,
                                "malformed",
                                "causal_relations entry must be an object",
                                rid,
                            );
                            if stopped(result, fail_fast) {
                                return;
                            }
                            continue;
                        };
                        if !prefixed_hex(entry.get("ref"), "sha256:") {
                            fatal(
                                result,
                                "malformed",
                                "causal_relations ref must be a sha256 digest",
                                rid,
                            );
                            if stopped(result, fail_fast) {
                                return;
                            }
                            continue;
                        }
                        let reference = entry
                            .get("ref")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let relation = entry.get("relation").and_then(Value::as_str);
                        if !matches!(relation, Some("parent" | "supersedes" | "unknown")) {
                            fatal(
                                result,
                                "malformed",
                                "causal_relations relation is invalid",
                                rid,
                            );
                            if stopped(result, fail_fast) {
                                return;
                            }
                            continue;
                        }
                        if relation == Some("unknown") || !prior_digests.contains(reference) {
                            result
                                .insufficient_reasons
                                .push(format!("relation_unknown:{reference}"));
                        }
                    }
                }
            }
        }
        if let Some(Some(digest)) = receipt_digests.get(index) {
            prior_digests.insert(digest.clone());
        }
    }
}

/// Last-receipt-wins lookup by `receipt_id`, mirroring the Python dict build.
fn find_receipt_by_id<'a>(
    receipts: &'a [Value],
    target: Option<&Value>,
) -> Option<&'a Map<String, Value>> {
    let target = target.filter(|value| !value.is_null());
    let mut found = None;
    for receipt in receipts.iter().filter_map(Value::as_object) {
        let receipt_id = receipt.get("receipt_id").filter(|value| !value.is_null());
        if receipt_id == target {
            found = Some(receipt);
        }
    }
    found
}

fn build_summary(receipts: &[Value]) -> Map<String, Value> {
    let mut summary = Map::new();
    summary.insert("receipts".to_string(), Value::from(receipts.len()));
    summary.insert(
        "types".to_string(),
        Value::Array(
            receipts
                .iter()
                .filter_map(Value::as_object)
                .map(|record| record.get("type").cloned().unwrap_or(Value::Null))
                .collect(),
        ),
    );
    let mut issuers: BTreeSet<String> = BTreeSet::new();
    for record in receipts.iter().filter_map(Value::as_object) {
        if let Some(id) = record
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str)
        {
            issuers.insert(id.to_string());
        }
    }
    summary.insert(
        "issuers".to_string(),
        Value::Array(issuers.into_iter().map(Value::String).collect()),
    );
    summary.insert(
        "terminated".to_string(),
        Value::Bool(
            receipts
                .iter()
                .filter_map(Value::as_object)
                .any(|record| record.get("type").and_then(Value::as_str) == Some("task.termination")),
        ),
    );
    summary.insert(
        "settled".to_string(),
        Value::Bool(
            receipts
                .iter()
                .filter_map(Value::as_object)
                .any(|record| record.get("type").and_then(Value::as_str) == Some("settlement")),
        ),
    );
    summary
}

pub(crate) fn unsigned_view(receipt: &Map<String, Value>) -> Map<String, Value> {
    let mut view = receipt.clone();
    view.remove("sig");
    view
}

pub(crate) fn receipt_digest(receipt: &Map<String, Value>) -> Result<String, CanonError> {
    canonical_bytes(&Value::Object(unsigned_view(receipt))).map(|bytes| sha256_prefixed(&bytes))
}

fn seq_matches(value: Option<&Value>, index: usize) -> bool {
    match value {
        Some(Value::Number(number)) => {
            number.as_u64() == Some(index as u64) || number.as_i64() == Some(index as i64)
        }
        // Python's bool is an int subclass (`True == 1`).
        Some(Value::Bool(flag)) => usize::from(*flag) == index,
        _ => false,
    }
}

fn minor_units(amount: Option<&Map<String, Value>>) -> Option<i128> {
    match amount.and_then(|item| item.get("minor")) {
        None => Some(0),
        Some(value) => py_int(value),
    }
}

/// Python `int()` coercion for the shapes JSON can carry.
fn py_int(value: &Value) -> Option<i128> {
    match value {
        Value::Bool(flag) => Some(i128::from(*flag)),
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| number.to_string().parse::<i128>().ok()),
        Value::String(text) => text.trim().parse::<i128>().ok(),
        _ => None,
    }
}

/// Python `dict.get()` for equality comparisons: a missing key and an
/// explicit JSON `null` both read as absent (`None`).
fn py_get<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object.get(key).filter(|value| !value.is_null())
}

/// Python `==` for the JSON shapes: `True == 1`, `4 == 4.0`, recursive
/// container equality. Used by `check_chain_head` so the comparison matches
/// the reference implementation's `!=` exactly.
fn python_eq(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => python_value_eq(left, right),
        _ => false,
    }
}

fn python_value_eq(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(left), Value::Bool(right)) => left == right,
        (Value::Number(left), Value::Number(right)) => match (left.as_f64(), right.as_f64()) {
            (Some(left), Some(right)) => left == right,
            _ => left.to_string() == right.to_string(),
        },
        // Python's bool is an int subclass.
        (Value::Bool(flag), Value::Number(number)) | (Value::Number(number), Value::Bool(flag)) => {
            number.as_f64() == Some(f64::from(*flag))
        }
        (Value::String(left), Value::String(right)) => left == right,
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(a, b)| python_value_eq(a, b))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .get(key)
                        .is_some_and(|other| python_value_eq(value, other))
                })
        }
        _ => false,
    }
}

/// Python truthiness (`bool(value)`).
fn py_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64() != Some(0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// Python `repr()` for the value shapes that appear in verification details.
fn py_repr(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::String(text)) => quote_py_string(text),
        Some(Value::Array(items)) => {
            let parts: Vec<String> = items.iter().map(|item| py_repr(Some(item))).collect();
            format!("[{}]", parts.join(", "))
        }
        Some(Value::Object(map)) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", quote_py_string(key), py_repr(Some(item))))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_repr_value(value: &Value) -> String {
    py_repr(Some(value))
}

/// Python `str()` for the value shapes that appear in verification details.
fn py_str(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => py_repr(Some(other)),
    }
}

fn quote_py_string(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// RFC 3339 UTC with optional 1-3 fractional digits (`records._TIMESTAMP_RE`).
pub(crate) fn validate_timestamp(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .map(is_rfc3339_utc)
        .unwrap_or(false)
}

fn is_rfc3339_utc(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_digit = |index: usize| {
        bytes
            .get(index)
            .map(|byte| byte.is_ascii_digit())
            .unwrap_or(false)
    };
    if bytes.len() < 20 {
        return false;
    }
    if !(is_digit(0) && is_digit(1) && is_digit(2) && is_digit(3)) {
        return false;
    }
    if bytes[4] != b'-' || !(is_digit(5) && is_digit(6)) {
        return false;
    }
    if bytes[7] != b'-' || !(is_digit(8) && is_digit(9)) {
        return false;
    }
    if bytes[10] != b'T' || !(is_digit(11) && is_digit(12)) {
        return false;
    }
    if bytes[13] != b':' || !(is_digit(14) && is_digit(15)) {
        return false;
    }
    if bytes[16] != b':' || !(is_digit(17) && is_digit(18)) {
        return false;
    }
    let number = |start: usize, end: usize| -> u32 {
        bytes[start..end]
            .iter()
            .fold(0, |value, byte| value * 10 + u32::from(byte - b'0'))
    };
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    if year == 0
        || day == 0
        || day > days
        || number(11, 13) > 23
        || number(14, 16) > 59
        || number(17, 19) > 59
    {
        return false;
    }
    if bytes.len() == 20 {
        return bytes[19] == b'Z';
    }
    if bytes[19] != b'.' || bytes[bytes.len() - 1] != b'Z' {
        return false;
    }
    let fraction = &bytes[20..bytes.len() - 1];
    !fraction.is_empty() && fraction.len() <= 3 && fraction.iter().all(|byte| byte.is_ascii_digit())
}

/// Chronologically comparable UTC timestamp (fraction normalized to millis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Timestamp {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millis: u32,
}

pub(crate) fn parse_timestamp(text: &str) -> Option<Timestamp> {
    if !is_rfc3339_utc(text) {
        return None;
    }
    let part = |start: usize, end: usize| -> Option<u32> { text.get(start..end)?.parse().ok() };
    let millis = if text.as_bytes().get(19) == Some(&b'.') {
        let fraction = text.get(20..text.len().checked_sub(1)?)?;
        let mut value = fraction.parse::<u32>().ok()?;
        for _ in fraction.len()..3 {
            value = value.checked_mul(10)?;
        }
        value
    } else {
        0
    };
    Some(Timestamp {
        year: part(0, 4)?,
        month: part(5, 7)?,
        day: part(8, 10)?,
        hour: part(11, 13)?,
        minute: part(14, 16)?,
        second: part(17, 19)?,
        millis,
    })
}

/// Python `datetime.isoformat()` for a parsed UTC timestamp.
pub(crate) fn isoformat(timestamp: &Timestamp) -> String {
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        timestamp.year,
        timestamp.month,
        timestamp.day,
        timestamp.hour,
        timestamp.minute,
        timestamp.second
    );
    if timestamp.millis == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{:06}+00:00", timestamp.millis * 1000)
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::{parse_timestamp, validate_timestamp};
    use serde_json::Value;

    #[test]
    fn calendar_and_wire_spelling() {
        let cases: Value = serde_json::from_str(include_str!(
            "../fixtures/test-inputs/timestamp-boundaries.json"
        ))
        .unwrap();
        for value in cases["valid"].as_array().unwrap() {
            assert!(validate_timestamp(Some(value)), "{value:?}");
            assert!(
                parse_timestamp(value.as_str().unwrap()).is_some(),
                "{value:?}"
            );
        }
        for value in cases["invalid"].as_array().unwrap() {
            assert!(!validate_timestamp(Some(value)), "{value:?}");
            assert!(
                parse_timestamp(value.as_str().unwrap()).is_none(),
                "{value:?}"
            );
        }
        for value in [
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(2026),
            serde_json::json!({}),
            serde_json::json!([]),
        ] {
            assert!(!validate_timestamp(Some(&value)));
        }
    }

    #[test]
    fn is_backed_ref_rejects_self_backing_unless_anchored() {
        use super::is_backed_ref;
        use std::collections::BTreeSet;

        let r0 = format!("sha256:{}", "1".repeat(64));
        let r3 = format!("sha256:{}", "3".repeat(64));
        let sig_refs: BTreeSet<String> = [r0.clone(), r3.clone()].into_iter().collect();
        let empty_anchors: BTreeSet<String> = BTreeSet::new();
        let r3_anchored: BTreeSet<String> = [r3.clone()].into_iter().collect();

        // Missing or empty proof_ref is never backed.
        assert!(!is_backed_ref(None, Some(&r3), &sig_refs, &empty_anchors));
        assert!(!is_backed_ref(Some(""), Some(&r3), &sig_refs, &empty_anchors));
        // Self-backing is refused unless backed by an anchors[] entry.
        assert!(!is_backed_ref(Some(&r3), Some(&r3), &sig_refs, &empty_anchors));
        assert!(is_backed_ref(Some(&r3), Some(&r3), &sig_refs, &r3_anchored));
        // Distinct sig-verified receipt digest is accepted.
        assert!(is_backed_ref(Some(&r0), Some(&r3), &sig_refs, &empty_anchors));
        // Bundle-level (self_digest = None) accepts any sig-verified receipt digest.
        assert!(is_backed_ref(Some(&r0), None, &sig_refs, &empty_anchors));
    }
}
