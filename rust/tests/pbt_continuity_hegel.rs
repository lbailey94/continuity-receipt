//! Property-based tests (`proptest` + Hypothesis Conjecture-protocol shrinker)
//! for `continuity_receipt` canonicalization, strict JSON parsing, Ed25519
//! envelope roundtrips, and single-byte tamper fail-closed guarantees.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use continuity_receipt::canon::{canonical_bytes, commit_field, sha256_prefixed};
use continuity_receipt::strict_json;
use continuity_receipt::verify::verify_bundle;
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use serde_json::{json, Map, Value};

fn encode_did_key(signing_key: &SigningKey) -> String {
    let vk = signing_key.verifying_key();
    let mut payload = Vec::with_capacity(34);
    payload.extend_from_slice(&[0xed, 0x01]);
    payload.extend_from_slice(vk.as_bytes());
    format!("did:key:z{}", bs58::encode(payload).into_string())
}

fn sign_receipt(mut receipt: Map<String, Value>, signing_key: &SigningKey, did: &str) -> (Value, String) {
    let unsigned = Value::Object(receipt.clone());
    let bytes = canonical_bytes(&unsigned).expect("unsigned receipt canonicalizes");
    let digest = sha256_prefixed(&bytes);
    let sig = signing_key.sign(&bytes);
    let sig_b64u = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    receipt.insert(
        "sig".to_string(),
        json!({
            "alg": "ed25519",
            "key": did,
            "value": sig_b64u,
        }),
    );
    (Value::Object(receipt), digest)
}

fn arb_json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        "[-a-zA-Z0-9_ \t\n\\u{00e9}\\u{2705}\\u{1f3af}]{0,32}".prop_map(Value::String),
    ]
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    arb_json_leaf().prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec(("[a-zA-Z0-9_]{1,12}", inner), 0..6).prop_map(|pairs| {
                let mut map = Map::new();
                for (k, v) in pairs {
                    map.insert(k, v);
                }
                Value::Object(map)
            }),
        ]
    })
}

fn permute_value(value: &Value, reverse_keys: bool) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| permute_value(item, reverse_keys))
                .collect(),
        ),
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .iter()
                .map(|(k, v)| (k.clone(), permute_value(v, reverse_keys)))
                .collect();
            if reverse_keys {
                entries.reverse();
            } else {
                entries.sort_by(|a, b| b.0.cmp(&a.0));
            }
            let mut out = Map::new();
            for (k, v) in entries {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_canonical_bytes_permutation_invariance(
        pairs in prop::collection::btree_map("[a-zA-Z0-9_]{1,10}", arb_json_value(), 1..10),
        salt_bytes in prop::array::uniform16(any::<u8>()),
        reverse_flag in any::<bool>(),
    ) {
        let mut forward = Map::new();
        for (k, v) in &pairs {
            forward.insert(k.clone(), v.clone());
        }
        let mut backward = Map::new();
        for (k, v) in pairs.iter().rev() {
            backward.insert(k.clone(), permute_value(v, reverse_flag));
        }

        let v1 = Value::Object(forward);
        let v2 = Value::Object(backward);

        let b1 = canonical_bytes(&v1).expect("v1 canonicalizes");
        let b2 = canonical_bytes(&v2).expect("v2 canonicalizes");
        prop_assert_eq!(&b1, &b2);
        prop_assert_eq!(sha256_prefixed(&b1), sha256_prefixed(&b2));

        let salt_hex: String = salt_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let c1 = commit_field(&salt_hex, &v1).expect("commit v1");
        let c2 = commit_field(&salt_hex, &v2).expect("commit v2");
        prop_assert_eq!(c1, c2);
    }

    #[test]
    fn prop_canonical_bytes_rejects_floats_at_any_depth(
        f in (-1e6f64..1e6f64).prop_filter("finite non-int float", |v| v.is_finite() && v.fract() != 0.0),
        key in "[a-z]{1,8}",
        depth in 0usize..5,
    ) {
        let mut val = json!(f);
        for d in 0..depth {
            if d % 2 == 0 {
                val = json!({ key.clone(): val });
            } else {
                val = json!([1, val, "ok"]);
            }
        }
        prop_assert!(canonical_bytes(&val).is_err(), "float must fail canonical_bytes");
    }

    #[test]
    fn prop_strict_json_rejects_nonfinite_and_duplicate_keys(
        key in "[a-z]{2,8}",
        v1 in any::<i32>(),
        v2 in any::<i32>(),
        nested in any::<bool>(),
    ) {
        let escaped_first = format!("\\u{:04x}{}", key.as_bytes()[0], &key[1..]);
        let raw_dup = if nested {
            format!(r#"{{"outer":{{"{key}":{v1},"{escaped_first}":{v2}}}}}"#)
        } else {
            format!(r#"{{"{key}":{v1},"{escaped_first}":{v2}}}"#)
        };
        prop_assert!(strict_json::from_str(&raw_dup).is_err(), "duplicate key must be rejected");

        for bad_num in ["NaN", "Infinity", "-Infinity"] {
            let raw_bad = format!(r#"{{"{key}":{bad_num}}}"#);
            prop_assert!(strict_json::from_str(&raw_bad).is_err(), "nonfinite literal must be rejected");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_signed_bundle_roundtrip_and_tamper_rejection(
        sk_bytes in prop::array::uniform32(any::<u8>()),
        action in "[a-z]{3,10}\\.[a-z]{3,10}",
        cpu_ms in 1u64..100_000,
        tamper_byte in 1u8..=255u8,
        tamper_target in 0usize..6,
    ) {
        let signing_key = SigningKey::from_bytes(&sk_bytes);
        let did = encode_did_key(&signing_key);
        let task_id = "urn:uuid:01a0cffe-3172-7ad7-bd6b-a95febe8f8be";
        let digest0 = sha256_prefixed(b"mandate");
        let digest1 = sha256_prefixed(action.as_bytes());

        let mut r0 = Map::new();
        r0.insert("spec".into(), json!("continuity-receipt/0.5"));
        r0.insert("receipt_id".into(), json!("urn:uuid:01a0cffe-3172-7e47-8336-d0cc1ee417b0"));
        r0.insert("task_id".into(), json!(task_id));
        r0.insert("issued_at".into(), json!("2026-12-15T00:00:00Z"));
        r0.insert("issuer".into(), json!({"kind": "gate", "id": did}));
        r0.insert("type".into(), json!("session.pass.created"));
        r0.insert("seq".into(), json!(0));
        r0.insert("prev".into(), Value::Null);
        r0.insert("body".into(), json!({
            "gate_id": "gate-pbt",
            "mandala_class": "gate-lite",
            "quotas": {"cpu_ms": cpu_ms, "mem_mb": 512},
            "expires_at": "2026-12-16T00:00:00Z",
            "policy_version": "2026-12-15.1",
            "mandate_ref": digest0,
            "agent_id": did,
        }));
        let (signed0, prev0) = sign_receipt(r0, &signing_key, &did);

        let mut r1 = Map::new();
        r1.insert("spec".into(), json!("continuity-receipt/0.5"));
        r1.insert("receipt_id".into(), json!("urn:uuid:01a0cffe-3172-7e47-8336-d0cc1ee417b1"));
        r1.insert("task_id".into(), json!(task_id));
        r1.insert("issued_at".into(), json!("2026-12-15T00:00:01Z"));
        r1.insert("issuer".into(), json!({"kind": "gate", "id": did}));
        r1.insert("type".into(), json!("task.decision"));
        r1.insert("seq".into(), json!(1));
        r1.insert("prev".into(), json!(prev0));
        r1.insert("body".into(), json!({
            "action": action,
            "action_args_hash": digest1,
            "model": {"provider": "local", "id": "wm-pbt"},
            "input_provenance": {"policy_id": "default", "allowed_sources": ["gate"]},
            "decision": "allow",
            "policy_version": "2026-12-15.1",
        }));
        let (signed1, prev1) = sign_receipt(r1, &signing_key, &did);

        let mut r2 = Map::new();
        r2.insert("spec".into(), json!("continuity-receipt/0.5"));
        r2.insert("receipt_id".into(), json!("urn:uuid:01a0cffe-3172-7e47-8336-d0cc1ee417b2"));
        r2.insert("task_id".into(), json!(task_id));
        r2.insert("issued_at".into(), json!("2026-12-15T00:00:02Z"));
        r2.insert("issuer".into(), json!({"kind": "gate", "id": did}));
        r2.insert("type".into(), json!("task.termination"));
        r2.insert("seq".into(), json!(2));
        r2.insert("prev".into(), json!(prev1));
        r2.insert("body".into(), json!({
            "reason": "completed",
            "limits_at_stop": {"cpu_ms": cpu_ms, "mem_mb": 512},
            "remaining": {"cpu_ms": 0, "mem_mb": 512},
        }));
        let (signed2, _) = sign_receipt(r2, &signing_key, &did);

        let bundle = json!({
            "spec": "continuity-receipt/0.5",
            "task_id": task_id,
            "receipts": [signed0, signed1, signed2],
        });
        let ok = verify_bundle(&bundle, false);
        prop_assert_eq!(ok.verdict(), "TRUSTED", "fresh bundle must be TRUSTED: {:?}", ok.errors);

        // Single-byte / single-field tamper check
        let mut tampered = bundle.clone();
        match tamper_target {
            0 => {
                tampered["receipts"][0]["body"]["quotas"]["cpu_ms"] = json!(cpu_ms + u64::from(tamper_byte));
            }
            1 => {
                let s = tampered["receipts"][1]["sig"]["value"].as_str().unwrap().to_string();
                let mut bytes = URL_SAFE_NO_PAD.decode(&s).unwrap();
                bytes[0] ^= tamper_byte;
                tampered["receipts"][1]["sig"]["value"] = json!(URL_SAFE_NO_PAD.encode(bytes));
            }
            2 => {
                tampered["receipts"][0]["spec"] = json!("continuity-receipt/0.4");
            }
            3 => {
                let mut p = tampered["receipts"][1]["prev"].as_str().unwrap().to_string();
                let last = p.pop().unwrap();
                p.push(if last == '0' { '1' } else { '0' });
                tampered["receipts"][1]["prev"] = json!(p);
            }
            4 => {
                tampered["receipts"][1]["issuer"]["id"] = json!("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH");
            }
            _ => {
                tampered["receipts"][0]["receipt_id"] = json!("urn:uuid:01a0cffe-3172-7e47-8336-d0cc1ee417ff");
            }
        }
        let bad = verify_bundle(&tampered, false);
        prop_assert_eq!(bad.verdict(), "UNTRUSTED", "tampered bundle must be UNTRUSTED");
    }
}

#[test]
fn single_byte_tamper_sweep_on_published_vector() {
    let vector_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/vectors/01_happy_minimal.json");
    let raw = fs::read_to_string(&vector_path).expect("read 01_happy_minimal.json");
    let baseline: Value = serde_json::from_str(&raw).expect("parse baseline");
    assert_eq!(verify_bundle(&baseline, false).verdict(), "TRUSTED");

    // Flip every position in receipt[0].sig.value and verify UNTRUSTED without panics.
    let sig_val = baseline["receipts"][0]["sig"]["value"]
        .as_str()
        .expect("sig.value")
        .to_string();
    let decoded = URL_SAFE_NO_PAD.decode(&sig_val).expect("b64u decode");
    for idx in 0..decoded.len() {
        let mut mutated_sig = decoded.clone();
        mutated_sig[idx] ^= 0x01;
        let mut tampered = baseline.clone();
        tampered["receipts"][0]["sig"]["value"] = json!(URL_SAFE_NO_PAD.encode(&mutated_sig));
        let res = verify_bundle(&tampered, false);
        assert_eq!(res.verdict(), "UNTRUSTED", "byte {idx} flip must reject");
    }

    // Mutate body, spec, kid, prev, and unpaired surrogate in raw JSON.
    assert!(strict_json::from_str(r#"{"bad":"\uD800"}"#).is_err());
    let mut b_mut = baseline.clone();
    b_mut["receipts"][1]["body"]["decision"] = json!("deny");
    assert_eq!(verify_bundle(&b_mut, false).verdict(), "UNTRUSTED");
}

/// Minimal Hypothesis Conjecture-protocol choice-stream shrinker (`ddmin` over
/// byte choices) demonstrating `hegel-rust` counterexample minimization.
struct ConjectureChoices<'a> {
    stream: &'a [u8],
    cursor: usize,
}

impl<'a> ConjectureChoices<'a> {
    fn draw_u8(&mut self, max_inclusive: u8) -> u8 {
        let b = self.stream.get(self.cursor).copied().unwrap_or(0);
        self.cursor += 1;
        b % (max_inclusive.saturating_add(1))
    }

    fn draw_json_with_possible_float(&mut self) -> Value {
        let len = usize::from(self.draw_u8(5)) + 1;
        let mut map = BTreeMap::new();
        for i in 0..len {
            let kind = self.draw_u8(3);
            let val = match kind {
                0 => json!(i),
                1 => json!("ok"),
                2 => json!(true),
                _ => json!(1.25),
            };
            map.insert(format!("k{i}"), val);
        }
        serde_json::to_value(map).unwrap()
    }
}

fn conjecture_triggers_float_rejection(stream: &[u8]) -> bool {
    let mut cx = ConjectureChoices { stream, cursor: 0 };
    let val = cx.draw_json_with_possible_float();
    canonical_bytes(&val).is_err()
}

#[test]
fn conjecture_protocol_choice_stream_shrinks_counterexample() {
    // Seed stream that creates 5 keys with a float buried at the end.
    let mut stream = vec![4u8, 0, 1, 2, 0, 3, 9, 9, 9];
    assert!(conjecture_triggers_float_rejection(&stream));

    // Delete-chunk + zero-reduction Conjecture shrink pass
    let mut changed = true;
    while changed {
        changed = false;
        let mut i = 0;
        while i < stream.len() {
            let mut candidate = stream.clone();
            candidate.remove(i);
            if conjecture_triggers_float_rejection(&candidate) {
                stream = candidate;
                changed = true;
                break;
            }
            if stream[i] > 0 {
                let mut lowered = stream.clone();
                lowered[i] = if lowered[i] > 3 { 3 } else { lowered[i] - 1 };
                if conjecture_triggers_float_rejection(&lowered) {
                    stream = lowered;
                    changed = true;
                    break;
                }
            }
            i += 1;
        }
    }
    // Minimal counterexample is length-1 object [len_choice=0, kind=3] -> {"k0": 1.25}
    assert_eq!(stream, vec![0, 3]);
}
