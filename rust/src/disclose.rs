//! Selective disclosure tooling for Continuity Receipt bundles.
//!
//! Mirrors `continuity_receipt/disclose.py`: replace optional fields with
//! salted commitments, keep the salt+value map separate, and merge a map back
//! into a bundle for verification. Path grammar matches the verifier:
//! `receipts[i].body.<field>[.<nested>...]`.
//!
//! Redaction is an issuance-time act: the modified receipts (and everything
//! after them) are re-signed, so `redact` requires the issuer's signing key.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::canon::{canonical_bytes, commit_field, CanonError};
use crate::scitt::{compute_merkle_root_from_proof, merkle_leaf_hash, merkle_node_hash};
use crate::stiefel_ns3s::tombstone_ledger_digest_for_ids;
use crate::verify::{receipt_digest, required_field_for_path, unsigned_view};

/// Disclosure tooling failure (malformed path, required field, missing signer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscloseError(pub String);

impl fmt::Display for DiscloseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DiscloseError {}

impl From<CanonError> for DiscloseError {
    fn from(error: CanonError) -> Self {
        Self(error.0)
    }
}

fn malformed(path: &str) -> DiscloseError {
    DiscloseError(format!("malformed path: {path:?}"))
}

fn tokens(path: &str) -> Result<Vec<&str>, DiscloseError> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Err(malformed(path));
    }
    Ok(parts)
}

/// Parse one `name[123]` index token (`^([A-Za-z_][A-Za-z0-9_]*)\[(\d+)\]$`).
fn index_token(token: &str) -> Option<(&str, usize)> {
    let (name, rest) = token.split_once('[')?;
    let digits = rest.strip_suffix(']')?;
    let mut characters = name.chars();
    let first = characters.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !characters.all(|character| character.is_ascii_alphanumeric() || character == '_') {
        return None;
    }
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((name, digits.parse().ok()?))
}

fn descend<'a>(node: &'a Value, token: &str) -> Option<&'a Value> {
    match index_token(token) {
        Some((name, index)) => node.get(name)?.as_array()?.get(index),
        None => node.get(token),
    }
}

fn descend_mut<'a>(node: &'a mut Value, token: &str) -> Result<&'a mut Value, DiscloseError> {
    let missing = || DiscloseError(format!("path not found: {token}"));
    match index_token(token) {
        Some((name, index)) => node
            .get_mut(name)
            .and_then(Value::as_array_mut)
            .and_then(|array| array.get_mut(index))
            .ok_or_else(missing),
        None => node.get_mut(token).ok_or_else(missing),
    }
}

fn walk<'a>(node: &'a Value, path: &str) -> Result<&'a Value, DiscloseError> {
    let mut current = node;
    for token in tokens(path)? {
        current = descend(current, token)
            .ok_or_else(|| DiscloseError(format!("path not found: {path}")))?;
    }
    Ok(current)
}

fn set_value(node: &mut Value, path: &str, value: Value) -> Result<(), DiscloseError> {
    let parts = tokens(path)?;
    let (last, parents) = parts.split_last().expect("tokens are non-empty");
    let mut current = node;
    for token in parents {
        current = descend_mut(current, token)?;
    }
    match index_token(last) {
        Some((name, index)) => {
            let slot = current
                .get_mut(name)
                .and_then(Value::as_array_mut)
                .and_then(|array| array.get_mut(index))
                .ok_or_else(|| DiscloseError(format!("path not found: {path}")))?;
            *slot = value;
        }
        None => {
            let map = current
                .as_object_mut()
                .ok_or_else(|| DiscloseError(format!("path not found: {path}")))?;
            map.insert((*last).to_string(), value);
        }
    }
    Ok(())
}

fn receipt_index(path: &str) -> Result<usize, DiscloseError> {
    let parts = tokens(path)?;
    match index_token(parts[0]) {
        Some(("receipts", index)) => Ok(index),
        _ => Err(DiscloseError(format!(
            "path must start with receipts[i]: {path:?}"
        ))),
    }
}

/// `did:key` for an Ed25519 signing key (base58btc multicodec `0xed01`).
#[must_use]
pub fn did_from_signing_key(key: &SigningKey) -> String {
    let public = key.verifying_key().to_bytes();
    let mut multicodec = Vec::with_capacity(34);
    multicodec.extend_from_slice(&[0xed, 0x01]);
    multicodec.extend_from_slice(&public);
    format!("did:key:z{}", bs58::encode(multicodec).into_string())
}

fn random_salt_hex() -> Result<String, DiscloseError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| DiscloseError(format!("os randomness unavailable: {error}")))?;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

/// `records.sign_receipt`: sign the unsigned view, then append the signature.
fn sign_receipt(receipt: &Map<String, Value>, key: &SigningKey) -> Result<Value, DiscloseError> {
    let message = canonical_bytes(&Value::Object(unsigned_view(receipt)))?;
    let signature = key.sign(&message);
    let mut signed = receipt.clone();
    signed.insert(
        "sig".to_string(),
        serde_json::json!({
            "alg": "ed25519",
            "key": did_from_signing_key(key),
            "value": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }),
    );
    Ok(Value::Object(signed))
}

/// Rebuild `prev` links and signatures from `start` to the end of the chain.
fn resign_tail(bundle: &mut Value, start: usize, key: &SigningKey) -> Result<(), DiscloseError> {
    let did = did_from_signing_key(key);
    let receipts = bundle
        .get_mut("receipts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| DiscloseError("bundle has no receipts list".to_string()))?;
    let mut prev = if start > 0 {
        let previous = receipts
            .get(start - 1)
            .and_then(Value::as_object)
            .ok_or_else(|| DiscloseError("receipt is not an object".to_string()))?;
        Some(receipt_digest(previous)?)
    } else {
        None
    };
    for (index, slot) in receipts.iter_mut().enumerate().skip(start) {
        let mut receipt = std::mem::take(slot);
        let map = receipt
            .as_object_mut()
            .ok_or_else(|| DiscloseError("receipt is not an object".to_string()))?;
        let issuer = map
            .get("issuer")
            .and_then(Value::as_object)
            .and_then(|issuer| issuer.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if issuer.as_deref() != Some(did.as_str()) {
            return Err(DiscloseError(format!(
                "receipt {index} issuer {issuer:?} != signer {did:?}; cannot re-sign"
            )));
        }
        map.insert("seq".to_string(), serde_json::json!(index));
        map.insert(
            "prev".to_string(),
            prev.clone().map_or(Value::Null, Value::String),
        );
        map.remove("sig");
        *slot = sign_receipt(map, key)?;
        let updated = slot
            .as_object()
            .ok_or_else(|| DiscloseError("receipt is not an object".to_string()))?;
        prev = Some(receipt_digest(updated)?);
    }
    Ok(())
}

/// Replace each optional field with a commitment; return `(redacted, map)`.
///
/// `salts` supplies deterministic salts per path (tests and vectors); paths
/// absent from it get 16 random bytes, hex-encoded. `signer` is required when
/// any path is modified, because the redacted tail is re-signed.
pub fn redact(
    bundle: &Value,
    paths: &[String],
    salts: Option<&Map<String, Value>>,
    signer: Option<&SigningKey>,
) -> Result<(Value, Value), DiscloseError> {
    let mut redacted = bundle.clone();
    let receipts_snapshot: Vec<Value> = redacted
        .get("receipts")
        .and_then(Value::as_array)
        .ok_or_else(|| DiscloseError("bundle has no receipts list".to_string()))?
        .clone();
    let mut disclosure = Map::new();
    let mut modified: Vec<usize> = Vec::new();
    for path in paths {
        if required_field_for_path(path, &receipts_snapshot).is_some() {
            return Err(DiscloseError(format!(
                "required field cannot be redacted: {path}"
            )));
        }
        let value = walk(&redacted, path)?.clone();
        let salt = match salts
            .and_then(|map| map.get(path))
            .and_then(Value::as_str)
            .filter(|salt| !salt.is_empty())
        {
            Some(salt) => salt.to_string(),
            None => random_salt_hex()?,
        };
        let commit = commit_field(&salt, &value)?;
        set_value(
            &mut redacted,
            path,
            serde_json::json!({"redacted": true, "commit": commit}),
        )?;
        disclosure.insert(
            path.clone(),
            serde_json::json!({"salt": salt, "value": value}),
        );
        modified.push(receipt_index(path)?);
    }
    if !modified.is_empty() {
        let key = signer.ok_or_else(|| {
            DiscloseError(
                "redaction rewrites signed receipts; pass signer=(private_key, did)".to_string(),
            )
        })?;
        let start = *modified.iter().min().expect("modified is non-empty");
        resign_tail(&mut redacted, start, key)?;
    }
    Ok((redacted, Value::Object(disclosure)))
}

/// Merge a disclosure map into a bundle (`disclosure_map`), keeping entries
/// that were already attached.
pub fn attach(bundle: &Value, disclosure: &Value) -> Result<Value, DiscloseError> {
    let mut attached = bundle.clone();
    let mut merged = attached
        .get("disclosure_map")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(entries) = disclosure.as_object() {
        for (path, entry) in entries {
            merged.insert(path.clone(), entry.clone());
        }
    }
    let root = attached
        .as_object_mut()
        .ok_or_else(|| DiscloseError("bundle is not an object".to_string()))?;
    root.insert("disclosure_map".to_string(), Value::Object(merged));
    Ok(attached)
}

/// Build a package disclosing only the requested paths from a full map.
pub fn reveal(
    redacted: &Value,
    disclosure: &Value,
    paths: &[String],
) -> Result<Value, DiscloseError> {
    let map = disclosure
        .as_object()
        .ok_or_else(|| DiscloseError("disclosure map is not an object".to_string()))?;
    let missing: Vec<&String> = paths
        .iter()
        .filter(|path| !map.contains_key(*path))
        .collect();
    if !missing.is_empty() {
        return Err(DiscloseError(format!(
            "paths not in disclosure map: {missing:?}"
        )));
    }
    let mut subset = Map::new();
    for path in paths {
        if let Some(entry) = map.get(path) {
            subset.insert(path.clone(), entry.clone());
        }
    }
    attach(redacted, &Value::Object(subset))
}

fn is_sha256_prefixed(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_sha256_prefixed(s: &str) -> Result<[u8; 32], DiscloseError> {
    if !is_sha256_prefixed(s) {
        return Err(DiscloseError(format!("malformed sha256 digest: {s}")));
    }
    let hex = &s["sha256:".len()..];
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| DiscloseError("invalid hex in sha256 digest".to_string()))?;
    }
    Ok(out)
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// RFC 6962 salted per-field Merkle leaf hash binding `path` and its salted `commit`.
pub fn salted_merkle_leaf_hash(path: &str, commit: &str) -> Result<[u8; 32], DiscloseError> {
    if path.is_empty() || !is_sha256_prefixed(commit) {
        return Err(DiscloseError(
            "invalid path or commit for salted merkle leaf".to_string(),
        ));
    }
    let payload = canonical_bytes(&serde_json::json!({"commit": commit, "path": path}))?;
    Ok(merkle_leaf_hash(&payload))
}

fn build_merkle_proof_for_index(
    leaf_hashes: &[[u8; 32]],
    start: usize,
    end: usize,
    target: usize,
) -> ([u8; 32], Vec<String>) {
    let size = end - start;
    if size == 1 {
        return (leaf_hashes[start], Vec::new());
    }
    let mut k = 1usize;
    while k * 2 < size {
        k *= 2;
    }
    let mid = start + k;
    if target < mid {
        let (left_hash, mut path) = build_merkle_proof_for_index(leaf_hashes, start, mid, target);
        let (right_hash, _) = build_merkle_proof_for_index(leaf_hashes, mid, end, mid);
        path.push(format!("sha256:{}", hex_lower_32(&right_hash)));
        (merkle_node_hash(&left_hash, &right_hash), path)
    } else {
        let (left_hash, _) = build_merkle_proof_for_index(leaf_hashes, start, mid, start);
        let (right_hash, mut path) = build_merkle_proof_for_index(leaf_hashes, mid, end, target);
        path.push(format!("sha256:{}", hex_lower_32(&left_hash)));
        (merkle_node_hash(&left_hash, &right_hash), path)
    }
}

/// Build a salted per-field Merkle tree over `(path, commit)` pairs sorted by `path`.
pub fn build_salted_merkle_tree(
    leaves: &[(String, String)],
) -> Result<(String, BTreeMap<String, Value>), DiscloseError> {
    if leaves.is_empty() {
        return Err(DiscloseError(
            "cannot build salted merkle tree from empty leaves".to_string(),
        ));
    }
    let mut ordered = leaves.to_vec();
    ordered.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seen = BTreeSet::new();
    let mut leaf_hashes = Vec::with_capacity(ordered.len());
    for (path, commit) in &ordered {
        if !seen.insert(path.clone()) {
            return Err(DiscloseError(format!(
                "duplicate path in merkle tree: {path}"
            )));
        }
        leaf_hashes.push(salted_merkle_leaf_hash(path, commit)?);
    }

    let tree_size = ordered.len();
    let (root_bytes, _) = build_merkle_proof_for_index(&leaf_hashes, 0, tree_size, 0);
    let root_str = format!("sha256:{}", hex_lower_32(&root_bytes));
    let mut proofs = BTreeMap::new();
    for (idx, (path, _)) in ordered.iter().enumerate() {
        let (r, path_hashes) = build_merkle_proof_for_index(&leaf_hashes, 0, tree_size, idx);
        if r != root_bytes {
            return Err(DiscloseError(
                "merkle root mismatch during construction".to_string(),
            ));
        }
        proofs.insert(
            path.clone(),
            serde_json::json!({
                "merkle_root": root_str,
                "leaf_index": idx,
                "tree_size": tree_size,
                "merkle_path": path_hashes,
            }),
        );
    }
    Ok((root_str, proofs))
}

/// Verify a salted per-field Merkle inclusion proof.
#[must_use]
pub fn verify_salted_merkle_proof(
    path: &str,
    commit: &str,
    merkle_root: &str,
    leaf_index: u64,
    tree_size: u64,
    merkle_path: &[Value],
) -> bool {
    if !is_sha256_prefixed(merkle_root) {
        return false;
    }
    let Ok(leaf_hash) = salted_merkle_leaf_hash(path, commit) else {
        return false;
    };
    let mut path_hashes = Vec::with_capacity(merkle_path.len());
    for entry in merkle_path {
        let Some(s) = entry.as_str() else {
            return false;
        };
        let Ok(h) = decode_sha256_prefixed(s) else {
            return false;
        };
        path_hashes.push(h);
    }
    let Ok(computed) = compute_merkle_root_from_proof(&leaf_hash, leaf_index, tree_size, &path_hashes) else {
        return false;
    };
    format!("sha256:{}", hex_lower_32(&computed)) == merkle_root
}

/// Compute Law 7 NS3S v3 tombstone ledger digest over strictly sorted unique IDs.
pub fn tombstone_ledger_digest(revoked_vault_ids: &[u64]) -> Result<String, DiscloseError> {
    tombstone_ledger_digest_for_ids(revoked_vault_ids).map_err(|e| DiscloseError(e.to_string()))
}

/// Redact optional fields with salted per-field Merkle commitments and optional NS3S v3 tombstones.
pub fn merkle_redact(
    bundle: &Value,
    paths: &[String],
    salts: Option<&Map<String, Value>>,
    signer: Option<&SigningKey>,
    erased_paths: &[String],
    retained_paths: &[String],
    tombstone_vault_ids: Option<&[u64]>,
) -> Result<(Value, Value), DiscloseError> {
    let erased_set: BTreeSet<&str> = erased_paths.iter().map(String::as_str).collect();
    let retained_set: BTreeSet<&str> = retained_paths.iter().map(String::as_str).collect();
    if erased_set.intersection(&retained_set).next().is_some() {
        return Err(DiscloseError(
            "paths cannot be both erased and retained_under_obligation".to_string(),
        ));
    }

    let mut redacted = bundle.clone();
    let receipts_snapshot: Vec<Value> = redacted
        .get("receipts")
        .and_then(Value::as_array)
        .ok_or_else(|| DiscloseError("bundle has no receipts list".to_string()))?
        .clone();
    let mut disclosure = Map::new();
    let mut leaves: Vec<(String, String)> = Vec::new();
    let mut modified: Vec<usize> = Vec::new();

    for path in paths {
        if required_field_for_path(path, &receipts_snapshot).is_some() {
            return Err(DiscloseError(format!(
                "required field cannot be redacted: {path}"
            )));
        }
        let value = walk(&redacted, path)?.clone();
        let salt = match salts
            .and_then(|map| map.get(path))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(s) => s.to_string(),
            None => random_salt_hex()?,
        };
        let commit = commit_field(&salt, &value)?;
        leaves.push((path.clone(), commit));
        if !erased_set.contains(path.as_str()) {
            disclosure.insert(path.clone(), serde_json::json!({"salt": salt, "value": value}));
        }
        modified.push(receipt_index(path)?);
    }

    if !leaves.is_empty() {
        let (_, proofs) = build_salted_merkle_tree(&leaves)?;
        let tombstone_obj = if let Some(ids) = tombstone_vault_ids {
            let digest = tombstone_ledger_digest(ids)?;
            Some(serde_json::json!({
                "format": "ns3s/v3",
                "erasure_count": ids.len(),
                "revoked_vault_ids": ids,
                "ledger_digest": digest,
            }))
        } else {
            None
        };
        let mut erased_commits = Vec::new();
        for (path, commit) in &leaves {
            let mut node = proofs[path]
                .as_object()
                .cloned()
                .unwrap_or_default();
            node.insert("redacted".to_string(), Value::Bool(true));
            node.insert("commit".to_string(), Value::String(commit.clone()));
            if erased_set.contains(path.as_str()) {
                node.insert("erased".to_string(), Value::Bool(true));
                node.insert(
                    "erasure_disposition".to_string(),
                    Value::String("erased".to_string()),
                );
                erased_commits.push(Value::String(commit.clone()));
                if let Some(ref tobj) = tombstone_obj {
                    node.insert("tombstone".to_string(), tobj.clone());
                }
            } else if retained_set.contains(path.as_str()) {
                node.insert(
                    "erasure_disposition".to_string(),
                    Value::String("retained_under_obligation".to_string()),
                );
            }
            set_value(&mut redacted, path, Value::Object(node))?;
        }
        if !erased_set.is_empty() || tombstone_obj.is_some() {
            let mut sorted_erased: Vec<Value> = erased_set
                .iter()
                .map(|p| Value::String((*p).to_string()))
                .collect();
            sorted_erased.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            let mut ns3s_block = Map::new();
            ns3s_block.insert("format".to_string(), Value::String("ns3s/v3".to_string()));
            ns3s_block.insert("erased_commits".to_string(), Value::Array(erased_commits));
            ns3s_block.insert("erased_paths".to_string(), Value::Array(sorted_erased));
            if let Some(tobj) = tombstone_obj {
                if let Some(map) = tobj.as_object() {
                    for k in ["erasure_count", "revoked_vault_ids", "ledger_digest"] {
                        if let Some(v) = map.get(k) {
                            ns3s_block.insert(k.to_string(), v.clone());
                        }
                    }
                }
            }
            if let Some(root) = redacted.as_object_mut() {
                root.insert("ns3s_tombstones".to_string(), Value::Object(ns3s_block));
            }
        }
    }

    if !modified.is_empty() {
        let key = signer.ok_or_else(|| {
            DiscloseError(
                "redaction rewrites signed receipts; pass signer=(private_key, did)".to_string(),
            )
        })?;
        let start = *modified.iter().min().expect("modified is non-empty");
        resign_tail(&mut redacted, start, key)?;
    }
    Ok((redacted, Value::Object(disclosure)))
}

/// Deterministic 32-byte seed used by tests and vectors (never for production).
#[must_use]
pub fn deterministic_seed(label: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(format!("continuity-receipt/{label}").as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_tokens_match_python_grammar() {
        assert_eq!(index_token("receipts[12]"), Some(("receipts", 12)));
        assert_eq!(index_token("receipts[0]"), Some(("receipts", 0)));
        assert_eq!(index_token("_x[3]"), Some(("_x", 3)));
        assert_eq!(index_token("receipts[]"), None);
        assert_eq!(index_token("receipts[a]"), None);
        assert_eq!(index_token("9receipts[1]"), None);
        assert_eq!(index_token("receipts[1]x"), None);
        assert_eq!(index_token("receipts"), None);
    }

    #[test]
    fn malformed_paths_are_rejected() {
        assert!(tokens("").is_err());
        assert!(tokens("a..b").is_err());
        assert!(tokens(".a").is_err());
        assert_eq!(tokens("a.b[1].c").expect("valid").len(), 3);
    }

    #[test]
    fn deterministic_seed_matches_python_labels() {
        let key = SigningKey::from_bytes(&deterministic_seed("gate-1"));
        assert_eq!(
            did_from_signing_key(&key),
            "did:key:z6MkwSG2hFkD41K85fvQFtNGCZXYFUwEZDqrzahZvWHt5hm1"
        );
    }

    fn vector(name: &str) -> Value {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/vectors")
            .join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("cannot parse {}: {error}", path.display()))
    }

    fn gate_key() -> SigningKey {
        SigningKey::from_bytes(&deterministic_seed("gate-1"))
    }

    /// Vector 02 plus a benign optional field on the first receipt, re-signed
    /// so the whole chain can be re-signed from index 0.
    fn optional_note_bundle() -> Value {
        let mut bundle = vector("02_happy_full.json");
        bundle["receipts"][0]["body"]["note"] = serde_json::json!("synthetic-optional");
        resign_tail(&mut bundle, 0, &gate_key()).expect("setup re-sign");
        bundle
    }

    #[test]
    fn whole_chain_resign_after_first_receipt_redaction() {
        let bundle = optional_note_bundle();
        let original: Vec<String> = bundle["receipts"]
            .as_array()
            .expect("receipts")
            .iter()
            .map(|receipt| {
                receipt["sig"]["value"]
                    .as_str()
                    .expect("signature")
                    .to_string()
            })
            .collect();
        let salts: Map<String, Value> =
            [("receipts[0].body.note".to_string(), serde_json::json!("00"))]
                .into_iter()
                .collect();
        let (redacted, map) = redact(
            &bundle,
            &["receipts[0].body.note".to_string()],
            Some(&salts),
            Some(&gate_key()),
        )
        .expect("redaction succeeds");
        for index in 0..original.len() {
            assert_ne!(
                redacted["receipts"][index]["sig"]["value"]
                    .as_str()
                    .expect("signature"),
                original[index],
                "receipt {index} must be re-signed"
            );
        }
        let attached = attach(&redacted, &map).expect("attach");
        assert_eq!(
            crate::verify::verify_bundle(&attached, false).verdict(),
            "TRUSTED"
        );
    }

    #[test]
    fn reveal_withholds_unrequested_paths() {
        let bundle = optional_note_bundle();
        let salts: Map<String, Value> = [
            ("receipts[0].body.note".to_string(), serde_json::json!("00")),
            (
                "receipts[3].body.spec_ref".to_string(),
                serde_json::json!("11"),
            ),
        ]
        .into_iter()
        .collect();
        let (redacted, map) = redact(
            &bundle,
            &[
                "receipts[0].body.note".to_string(),
                "receipts[3].body.spec_ref".to_string(),
            ],
            Some(&salts),
            Some(&gate_key()),
        )
        .expect("redaction succeeds");
        let package = reveal(
            &redacted,
            &map,
            &["receipts[3].body.spec_ref".to_string()],
        )
        .expect("reveal");
        assert_eq!(
            crate::verify::verify_bundle(&package, false).verdict(),
            "PROVISIONAL",
            "a withheld path must stay PROVISIONAL"
        );
        let full = attach(&redacted, &map).expect("attach");
        assert_eq!(
            crate::verify::verify_bundle(&full, false).verdict(),
            "TRUSTED"
        );
    }
}
