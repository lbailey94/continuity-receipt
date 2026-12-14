//! Offline external revocation list loading and merging.
//!
//! Mirrors `continuity_receipt/revocations.py` (`REVOCATION_DISTRIBUTION.md`):
//! loads JSON revocation documents (`kind: "continuity-receipt-revocations"`,
//! `version: 1`, `statements: [...]`) up to 1 MiB using `strict_json`, merges
//! and canonically deduplicates statements, and returns structured error codes
//! (`revocations_unreachable`, `revocations_too_large`,
//! `bad_revocations_document`, `revocations_insecure_url`).

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;

use serde_json::Value;

use crate::canon::canonical_bytes;
use crate::strict_json;

pub const MAX_DOCUMENT_BYTES: usize = 1 << 20; // 1 MiB
pub const DOCUMENT_KIND: &str = "continuity-receipt-revocations";
pub const DOCUMENT_VERSION: u64 = 1;

/// External revocation list failure; `code` is machine-readable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationError {
    pub code: String,
    pub detail: String,
}

impl RevocationError {
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for RevocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for RevocationError {}

fn http_host(url: &str) -> &str {
    let rest = url.strip_prefix("http://").unwrap_or("");
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

fn read_source(source: &str) -> Result<Vec<u8>, RevocationError> {
    if source.starts_with("http://") {
        let host = http_host(source);
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Err(RevocationError::new(
                "revocations_insecure_url",
                format!("refusing plain http for non-loopback host: {source}"),
            ));
        }
        return Err(RevocationError::new(
            "revocations_unreachable",
            format!("cannot fetch {source}: offline verifier has no HTTP client"),
        ));
    }
    if source.starts_with("https://") {
        return Err(RevocationError::new(
            "revocations_unreachable",
            format!("cannot fetch {source}: offline verifier has no HTTP client"),
        ));
    }

    let file = File::open(source).map_err(|error| {
        RevocationError::new(
            "revocations_unreachable",
            format!("cannot read {source}: {error}"),
        )
    })?;
    let mut data = Vec::new();
    file.take((MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|error| {
            RevocationError::new(
                "revocations_unreachable",
                format!("cannot read {source}: {error}"),
            )
        })?;
    if data.len() > MAX_DOCUMENT_BYTES {
        return Err(RevocationError::new(
            "revocations_too_large",
            format!("document exceeds {MAX_DOCUMENT_BYTES} bytes"),
        ));
    }
    Ok(data)
}

/// Load and shape-check a revocation list document; returns `statements`.
pub fn load_statements(source: &str) -> Result<Vec<Value>, RevocationError> {
    let data = read_source(source)?;
    let text = std::str::from_utf8(&data).map_err(|error| {
        RevocationError::new(
            "bad_revocations_document",
            format!("{source} is not valid JSON: {error}"),
        )
    })?;
    let document = strict_json::from_str(text).map_err(|error| {
        RevocationError::new(
            "bad_revocations_document",
            format!("{source} is not valid JSON: {error}"),
        )
    })?;
    let Some(object) = document.as_object() else {
        return Err(RevocationError::new(
            "bad_revocations_document",
            "document is not an object",
        ));
    };
    if object.get("kind").and_then(Value::as_str) != Some(DOCUMENT_KIND) {
        return Err(RevocationError::new(
            "bad_revocations_document",
            format!(
                "kind must be {:?}, got {:?}",
                DOCUMENT_KIND,
                object.get("kind")
            ),
        ));
    }
    if object.get("version").and_then(Value::as_u64) != Some(DOCUMENT_VERSION) {
        return Err(RevocationError::new(
            "bad_revocations_document",
            format!(
                "version must be {DOCUMENT_VERSION}, got {:?}",
                object.get("version")
            ),
        ));
    }
    let Some(statements) = object.get("statements").and_then(Value::as_array) else {
        return Err(RevocationError::new(
            "bad_revocations_document",
            "statements must be a list",
        ));
    };
    Ok(statements.clone())
}

#[derive(Hash, PartialEq, Eq)]
enum Fingerprint {
    Canonical(Vec<u8>),
    Fallback(String),
}

/// Concatenate statement groups, dropping canonically identical duplicates.
///
/// Malformed entries are passed through untouched: rejecting them is the
/// verifier's fail-closed job (`bad_revocation`), not the loader's.
pub fn merge_statements<'a, I>(groups: I) -> Vec<Value>
where
    I: IntoIterator<Item = &'a [Value]>,
{
    let mut merged = Vec::new();
    let mut seen: HashSet<Fingerprint> = HashSet::new();
    for group in groups {
        for statement in group {
            if !statement.is_object() {
                merged.push(statement.clone());
                continue;
            }
            let fingerprint = match canonical_bytes(statement) {
                Ok(bytes) => Fingerprint::Canonical(bytes),
                Err(_) => Fingerprint::Fallback(statement.to_string()),
            };
            if seen.insert(fingerprint) {
                merged.push(statement.clone());
            }
        }
    }
    merged
}

/// Load and canonically merge statements from one or more local revocation files.
pub fn load_and_merge(sources: &[String]) -> Result<Vec<Value>, RevocationError> {
    let mut loaded = Vec::with_capacity(sources.len());
    for source in sources {
        loaded.push(load_statements(source)?);
    }
    Ok(merge_statements(loaded.iter().map(Vec::as_slice)))
}
