//! Deterministic CBOR (RFC 8949 §4.2) and SCITT `COSE_Sign1` (RFC 9052/9597/9942/9943).
//!
//! Zero extra crate dependencies: reuses `sha2`, `ed25519-dalek` (via `didkey`),
//! and `base64` already in `Cargo.toml`.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::didkey;
use crate::mldsa87;
use crate::slhdsa128s;

pub const MEDIA_TYPE_SIGNED_STATEMENT: &str = "application/scitt-statement+cose";
pub const MEDIA_TYPE_SCITT_RECEIPT: &str = "application/scitt-receipt+cose";
pub const MEDIA_TYPE_JSON: &str = "application/json";

pub const COSE_SIGN1_TAG: u64 = 18;
pub const HDR_ALG: i64 = 1;
pub const HDR_CONTENT_TYPE: i64 = 3;
pub const HDR_KID: i64 = 4;
pub const HDR_CWT_CLAIMS: i64 = 15;
pub const HDR_VDP: i64 = 396;

pub const CWT_ISS: i64 = 1;
pub const CWT_SUB: i64 = 2;
pub const CWT_IAT: i64 = 6;

pub const VDP_TREE_SIZE: i64 = -1;
pub const VDP_LEAF_INDEX: i64 = -2;
pub const VDP_INCLUSION_PATH: i64 = -3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Bool(bool),
    Null,
}

impl CborValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(u) => i64::try_from(*u).ok(),
            Self::Negative(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }
}

pub fn map_get_int(entries: &[(CborValue, CborValue)], key: i64) -> Option<&CborValue> {
    entries.iter().find_map(|(k, v)| {
        if k.as_i64() == Some(key) {
            Some(v)
        } else {
            None
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborError(pub String);

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CborError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseVerifyResult {
    pub valid: bool,
    pub alg: Option<String>,
    pub cose_alg: Option<i64>,
    pub kid: Option<String>,
    pub content_type: Option<String>,
    pub cwt_claims: BTreeMap<i64, String>,
    pub payload_digest: Option<String>,
    pub merkle_root: Option<String>,
    pub tree_size: Option<u64>,
    pub leaf_index: Option<u64>,
    pub errors: Vec<String>,
}

impl CoseVerifyResult {
    fn empty() -> Self {
        Self {
            valid: false,
            alg: None,
            cose_alg: None,
            kid: None,
            content_type: None,
            cwt_claims: BTreeMap::new(),
            payload_digest: None,
            merkle_root: None,
            tree_size: None,
            leaf_index: None,
            errors: Vec::new(),
        }
    }
}

fn encode_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | (arg as u8));
    } else if arg <= 0xff {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= 0xffff_ffff {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

pub fn cbor_encode(value: &CborValue) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_into(value, &mut out)?;
    Ok(out)
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        CborValue::Unsigned(u) => encode_head(0, *u, out),
        CborValue::Negative(n) => {
            if *n >= 0 {
                return Err(CborError(format!("non-negative CBOR Negative variant: {n}")));
            }
            let encoded = u64::try_from(-1 - *n)
                .map_err(|_| CborError("CBOR negative integer out of 64-bit range".to_string()))?;
            encode_head(1, encoded, out);
        }
        CborValue::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            let b = s.as_bytes();
            encode_head(3, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out)?;
            }
        }
        CborValue::Map(entries) => {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                pairs.push((cbor_encode(k)?, cbor_encode(v)?));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for i in 1..pairs.len() {
                if pairs[i].0 == pairs[i - 1].0 {
                    return Err(CborError("duplicate CBOR map key".to_string()));
                }
            }
            encode_head(5, pairs.len() as u64, out);
            for (ek, ev) in pairs {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Tag(tag, inner) => {
            encode_head(6, *tag, out);
            encode_into(inner, out)?;
        }
        CborValue::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        CborValue::Null => out.push(0xf6),
    }
    Ok(())
}

fn read_arg(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, CborError> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            if *pos + 1 > data.len() {
                return Err(CborError("truncated CBOR 1-byte argument".to_string()));
            }
            let val = data[*pos] as u64;
            *pos += 1;
            if val < 24 {
                return Err(CborError("non-minimal CBOR 1-byte integer".to_string()));
            }
            Ok(val)
        }
        25 => {
            if *pos + 2 > data.len() {
                return Err(CborError("truncated CBOR 2-byte argument".to_string()));
            }
            let val = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            if val <= 0xff {
                return Err(CborError("non-minimal CBOR 2-byte integer".to_string()));
            }
            Ok(val)
        }
        26 => {
            if *pos + 4 > data.len() {
                return Err(CborError("truncated CBOR 4-byte argument".to_string()));
            }
            let val = u32::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
            ]) as u64;
            *pos += 4;
            if val <= 0xffff {
                return Err(CborError("non-minimal CBOR 4-byte integer".to_string()));
            }
            Ok(val)
        }
        27 => {
            if *pos + 8 > data.len() {
                return Err(CborError("truncated CBOR 8-byte argument".to_string()));
            }
            let val = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            if val <= 0xffff_ffff {
                return Err(CborError("non-minimal CBOR 8-byte integer".to_string()));
            }
            Ok(val)
        }
        _ => Err(CborError(format!("unsupported CBOR additional info: {ai}"))),
    }
}

fn decode_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<CborValue, CborError> {
    if depth > 64 {
        return Err(CborError("CBOR nesting depth exceeded".to_string()));
    }
    if *pos >= data.len() {
        return Err(CborError("unexpected end of CBOR input".to_string()));
    }
    let initial = data[*pos];
    *pos += 1;
    let major = initial >> 5;
    let ai = initial & 0x1f;

    if major == 7 {
        return match ai {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            _ => Err(CborError(format!("unsupported CBOR simple/float value: ai={ai}"))),
        };
    }

    let arg = read_arg(data, pos, ai)?;
    match major {
        0 => Ok(CborValue::Unsigned(arg)),
        1 => Ok(CborValue::Negative(-1 - (arg as i128))),
        2 => {
            let len = usize::try_from(arg).map_err(|_| CborError("byte string too large".to_string()))?;
            if *pos + len > data.len() {
                return Err(CborError("truncated CBOR byte string".to_string()));
            }
            let slice = data[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(CborValue::Bytes(slice))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| CborError("text string too large".to_string()))?;
            if *pos + len > data.len() {
                return Err(CborError("truncated CBOR text string".to_string()));
            }
            let s = std::str::from_utf8(&data[*pos..*pos + len])
                .map_err(|_| CborError("invalid UTF-8 in CBOR text string".to_string()))?
                .to_string();
            *pos += len;
            Ok(CborValue::Text(s))
        }
        4 => {
            let count = usize::try_from(arg).map_err(|_| CborError("array too large".to_string()))?;
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(decode_item(data, pos, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let count = usize::try_from(arg).map_err(|_| CborError("map too large".to_string()))?;
            let mut entries = Vec::with_capacity(count.min(1024));
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..count {
                let k_start = *pos;
                let key = decode_item(data, pos, depth + 1)?;
                let key_bytes = &data[k_start..*pos];
                if let Some(prev) = prev_key {
                    if key_bytes == prev {
                        return Err(CborError("duplicate CBOR map key".to_string()));
                    }
                    if key_bytes < prev {
                        return Err(CborError("non-canonical CBOR map key order".to_string()));
                    }
                }
                prev_key = Some(key_bytes);
                let val = decode_item(data, pos, depth + 1)?;
                entries.push((key, val));
            }
            Ok(CborValue::Map(entries))
        }
        6 => {
            let inner = decode_item(data, pos, depth + 1)?;
            Ok(CborValue::Tag(arg, Box::new(inner)))
        }
        _ => Err(CborError(format!("unknown CBOR major type: {major}"))),
    }
}

pub fn cbor_decode(data: &[u8]) -> Result<CborValue, CborError> {
    let mut pos = 0;
    let value = decode_item(data, &mut pos, 0)?;
    if pos != data.len() {
        return Err(CborError(format!("trailing CBOR bytes: {}", data.len() - pos)));
    }
    Ok(value)
}

/// Strict Core Deterministic Encoding (CDE / dCBOR, RFC 8949 §4.2) decoder.
///
/// Rejects:
/// - indefinite-length items (additional info 31)
/// - non-shortest integer/argument encodings
/// - duplicate map keys
/// - non-canonical map key ordering (must be strictly ascending bytewise encoded order)
/// - trailing bytes after the top-level CBOR item
/// - unsupported simple/float values outside `{false, true, null}`
/// - invalid UTF-8 text strings
pub fn cbor_decode_strict_cde(data: &[u8]) -> Result<CborValue, CborError> {
    let value = cbor_decode(data)?;
    // Verify canonical round-trip byte identity (catches any subtle encoding ambiguity).
    let reencoded = cbor_encode(&value)?;
    if reencoded.as_slice() != data {
        return Err(CborError("non-canonical CDE/dCBOR encoding".to_string()));
    }
    Ok(value)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn merkle_leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn compute_merkle_root_from_proof(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    inclusion_path: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if tree_size < 1 {
        return Err("tree_size must be >= 1".to_string());
    }
    if leaf_index >= tree_size {
        return Err("leaf_index must satisfy 0 <= leaf_index < tree_size".to_string());
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;
    for p in inclusion_path {
        if sn == 0 {
            return Err("inclusion_path has extra elements".to_string());
        }
        if (fn_ & 1) == 1 || fn_ == sn {
            r = merkle_node_hash(p, &r);
            while fn_ != 0 && (fn_ & 1) == 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("inclusion_path is incomplete for tree_size".to_string());
    }
    Ok(r)
}

fn sig_structure(protected_bstr: &[u8], payload_bstr: &[u8], external_aad: &[u8]) -> Result<Vec<u8>, CborError> {
    cbor_encode(&CborValue::Array(vec![
        CborValue::Text("Signature1".to_string()),
        CborValue::Bytes(protected_bstr.to_vec()),
        CborValue::Bytes(external_aad.to_vec()),
        CborValue::Bytes(payload_bstr.to_vec()),
    ]))
}

type CoseSign1Parts = (
    Vec<u8>,
    Vec<(CborValue, CborValue)>,
    Vec<u8>,
    Vec<u8>,
    Vec<(CborValue, CborValue)>,
);

fn unwrap_cose_sign1(cose_bytes: &[u8]) -> Result<CoseSign1Parts, CborError> {
    let obj = cbor_decode(cose_bytes)?;
    let CborValue::Tag(tag, inner) = obj else {
        return Err(CborError("expected CBOR tag 18 (COSE_Sign1)".to_string()));
    };
    if tag != COSE_SIGN1_TAG {
        return Err(CborError("expected CBOR tag 18 (COSE_Sign1)".to_string()));
    }
    let CborValue::Array(arr) = *inner else {
        return Err(CborError("COSE_Sign1 must be a 4-element array".to_string()));
    };
    if arr.len() != 4 {
        return Err(CborError("COSE_Sign1 must be a 4-element array".to_string()));
    }
    let mut iter = arr.into_iter();
    let CborValue::Bytes(protected_bstr) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 protected header must be bstr".to_string()));
    };
    let CborValue::Map(unprotected) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 unprotected header must be map".to_string()));
    };
    let CborValue::Bytes(payload_bstr) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 payload must be bstr".to_string()));
    };
    let CborValue::Bytes(sig_bytes) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 signature must be bstr".to_string()));
    };
    let protected_map = if protected_bstr.is_empty() {
        Vec::new()
    } else {
        match cbor_decode(&protected_bstr)? {
            CborValue::Map(m) => m,
            _ => return Err(CborError("COSE_Sign1 decoded protected header must be map".to_string())),
        }
    };
    Ok((protected_bstr, unprotected, payload_bstr, sig_bytes, protected_map))
}

fn verify_envelope(
    cose_bytes: &[u8],
    expected_issuer_did: Option<&str>,
    external_aad: &[u8],
    mldsa87_provider: Option<&dyn mldsa87::MlDsa87Provider>,
    mldsa87_public_key: Option<&[u8]>,
    slhdsa128s_provider: Option<&dyn slhdsa128s::SlhDsa128sProvider>,
    slhdsa128s_public_key: Option<&[u8]>,
) -> (CoseVerifyResult, Vec<(CborValue, CborValue)>, Vec<u8>) {
    let mut res = CoseVerifyResult::empty();
    let (protected_bstr, unprotected, payload_bstr, sig_bytes, protected_map) =
        match unwrap_cose_sign1(cose_bytes) {
            Ok(parts) => parts,
            Err(err) => {
                res.errors.push(format!("cbor_invalid:{err}"));
                return (res, Vec::new(), Vec::new());
            }
        };

    res.payload_digest = Some(format!("sha256:{}", hex_lower(&sha256_bytes(&payload_bstr))));

    let Some(cose_alg) = map_get_int(&protected_map, HDR_ALG).and_then(CborValue::as_i64) else {
        res.errors.push("missing_or_invalid_alg".to_string());
        return (res, unprotected, payload_bstr);
    };
    res.cose_alg = Some(cose_alg);

    let alg_name = if cose_alg == slhdsa128s::SLH_DSA_SHA2_128S_COSE_ALG {
        slhdsa128s::SLH_DSA_SHA2_128S_ALG_NAME
    } else if let Some(name) = didkey::cose_id_to_sig_alg(cose_alg) {
        name
    } else {
        res.errors.push(format!("unknown_algorithm:{cose_alg}"));
        return (res, unprotected, payload_bstr);
    };
    res.alg = Some(alg_name.to_string());
    let use_mldsa87 = alg_name == mldsa87::ML_DSA_87_ALG_NAME
        && (mldsa87_provider.is_some() || mldsa87_public_key.is_some());
    let use_slhdsa128s = alg_name == slhdsa128s::SLH_DSA_SHA2_128S_ALG_NAME
        && (slhdsa128s_provider.is_some() || slhdsa128s_public_key.is_some());
    if !didkey::ENABLED_SIG_ALGS.contains(&alg_name) && !use_mldsa87 && !use_slhdsa128s {
        res.errors.push(format!("algorithm_not_enabled:{alg_name}"));
        return (res, unprotected, payload_bstr);
    }

    if let Some(cty_val) = map_get_int(&protected_map, HDR_CONTENT_TYPE) {
        let Some(cty) = cty_val.as_text() else {
            res.errors.push("invalid_content_type".to_string());
            return (res, unprotected, payload_bstr);
        };
        res.content_type = Some(cty.to_string());
    }

    let Some(kid_raw) = map_get_int(&protected_map, HDR_KID).and_then(CborValue::as_bytes) else {
        res.errors.push("missing_or_invalid_kid".to_string());
        return (res, unprotected, payload_bstr);
    };
    let Ok(kid_did) = std::str::from_utf8(kid_raw) else {
        res.errors.push("invalid_kid_utf8".to_string());
        return (res, unprotected, payload_bstr);
    };
    let kid_did = kid_did.to_string();
    res.kid = Some(kid_did.clone());

    if let Some(cwt_val) = map_get_int(&protected_map, HDR_CWT_CLAIMS) {
        let Some(cwt_map) = cwt_val.as_map() else {
            res.errors.push("invalid_cwt_claims".to_string());
            return (res, unprotected, payload_bstr);
        };
        for (k, v) in cwt_map {
            if let Some(ki) = k.as_i64() {
                if let Some(s) = v.as_text() {
                    res.cwt_claims.insert(ki, s.to_string());
                } else if let Some(n) = v.as_i64() {
                    res.cwt_claims.insert(ki, n.to_string());
                }
            }
        }
        if let Some(iss) = map_get_int(cwt_map, CWT_ISS).and_then(CborValue::as_text) {
            if iss != kid_did {
                res.errors.push("cwt_iss_kid_mismatch".to_string());
                return (res, unprotected, payload_bstr);
            }
        }
    }

    if let Some(expected) = expected_issuer_did {
        if kid_did != expected {
            res.errors.push("kid_mismatch".to_string());
            return (res, unprotected, payload_bstr);
        }
    }

    let to_sign = match sig_structure(&protected_bstr, &payload_bstr, external_aad) {
        Ok(b) => b,
        Err(err) => {
            res.errors.push(format!("cbor_invalid:{err}"));
            return (res, unprotected, payload_bstr);
        }
    };
    if use_mldsa87 {
        let Some(pk) = mldsa87_public_key else {
            res.errors.push("missing_mldsa87_public_key".to_string());
            return (res, unprotected, payload_bstr);
        };
        match mldsa87::verify_mldsa87_bound(mldsa87_provider, &kid_did, pk, &to_sign, &sig_bytes) {
            Ok(true) => res.valid = true,
            Ok(false) => res.errors.push("bad_signature".to_string()),
            Err(err) => res.errors.push(err.to_string()),
        }
        return (res, unprotected, payload_bstr);
    }
    if use_slhdsa128s {
        let Some(pk) = slhdsa128s_public_key else {
            res.errors.push("missing_slhdsa128s_public_key".to_string());
            return (res, unprotected, payload_bstr);
        };
        match slhdsa128s::verify_slhdsa128s_bound(
            slhdsa128s_provider,
            &kid_did,
            pk,
            &to_sign,
            &sig_bytes,
        ) {
            Ok(true) => res.valid = true,
            Ok(false) => res.errors.push("bad_signature".to_string()),
            Err(err) => res.errors.push(err.to_string()),
        }
        return (res, unprotected, payload_bstr);
    }
    let sig_b64u = URL_SAFE_NO_PAD.encode(&sig_bytes);
    match didkey::verify_with_alg(alg_name, &kid_did, &to_sign, &sig_b64u) {
        Ok(true) => {
            res.valid = true;
        }
        Ok(false) => {
            res.errors.push("bad_signature".to_string());
        }
        Err(didkey::AlgDispatchError::NotEnabled { alg, .. }) => {
            res.errors.push(format!("algorithm_not_enabled:{alg}"));
        }
        Err(didkey::AlgDispatchError::Unknown { alg }) => {
            res.errors.push(format!("unknown_algorithm:{alg}"));
        }
    }
    (res, unprotected, payload_bstr)
}

#[derive(Debug, Clone, Copy)]
pub struct CoseStatementMetadata<'a> {
    pub content_type: &'a str,
    pub sub: Option<&'a str>,
    pub iat: i64,
    pub external_aad: &'a [u8],
}

impl Default for CoseStatementMetadata<'_> {
    fn default() -> Self {
        Self {
            content_type: MEDIA_TYPE_JSON,
            sub: None,
            iat: 0,
            external_aad: &[],
        }
    }
}

pub fn emit_cose_sign1_statement_mldsa87(
    payload_bytes: &[u8],
    seed: &[u8],
    public_key: &[u8],
    mldsa87_provider: Option<&dyn mldsa87::MlDsa87Provider>,
    meta: &CoseStatementMetadata<'_>,
) -> Result<Vec<u8>, String> {
    let kid_did = mldsa87::mldsa87_kid_from_pubkey(public_key).map_err(|e| e.to_string())?;
    let mut cwt = vec![(CborValue::Unsigned(CWT_ISS as u64), CborValue::Text(kid_did.clone()))];
    if let Some(sub_val) = meta.sub {
        cwt.push((CborValue::Unsigned(CWT_SUB as u64), CborValue::Text(sub_val.to_string())));
    }
    if meta.iat != 0 {
        let iat_val = if meta.iat >= 0 {
            CborValue::Unsigned(meta.iat as u64)
        } else {
            CborValue::Negative(meta.iat as i128)
        };
        cwt.push((CborValue::Unsigned(CWT_IAT as u64), iat_val));
    }
    let protected_map = CborValue::Map(vec![
        (
            CborValue::Unsigned(HDR_ALG as u64),
            CborValue::Negative(mldsa87::ML_DSA_87_COSE_ALG as i128),
        ),
        (
            CborValue::Unsigned(HDR_CONTENT_TYPE as u64),
            CborValue::Text(meta.content_type.to_string()),
        ),
        (
            CborValue::Unsigned(HDR_KID as u64),
            CborValue::Bytes(kid_did.into_bytes()),
        ),
        (
            CborValue::Unsigned(HDR_CWT_CLAIMS as u64),
            CborValue::Map(cwt),
        ),
    ]);
    let protected_bstr = cbor_encode(&protected_map).map_err(|e| e.to_string())?;
    let to_sign =
        sig_structure(&protected_bstr, payload_bytes, meta.external_aad).map_err(|e| e.to_string())?;
    let sig_bytes =
        mldsa87::sign_mldsa87(mldsa87_provider, seed, &to_sign).map_err(|e| e.to_string())?;
    cbor_encode(&CborValue::Tag(
        COSE_SIGN1_TAG,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bstr),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(payload_bytes.to_vec()),
            CborValue::Bytes(sig_bytes),
        ])),
    ))
    .map_err(|e| e.to_string())
}

pub fn verify_cose_sign1_statement(
    cose_bytes: &[u8],
    expected_issuer_did: Option<&str>,
    external_aad: &[u8],
) -> CoseVerifyResult {
    let (res, _, _) =
        verify_envelope(cose_bytes, expected_issuer_did, external_aad, None, None, None, None);
    res
}

pub fn verify_cose_sign1_statement_with_provider(
    cose_bytes: &[u8],
    expected_issuer_did: Option<&str>,
    external_aad: &[u8],
    mldsa87_provider: Option<&dyn mldsa87::MlDsa87Provider>,
    mldsa87_public_key: Option<&[u8]>,
) -> CoseVerifyResult {
    let (res, _, _) = verify_envelope(
        cose_bytes,
        expected_issuer_did,
        external_aad,
        mldsa87_provider,
        mldsa87_public_key,
        None,
        None,
    );
    res
}

pub fn emit_cose_sign1_statement_slhdsa128s(
    payload_bytes: &[u8],
    seed: &[u8],
    public_key: &[u8],
    slhdsa128s_provider: Option<&dyn slhdsa128s::SlhDsa128sProvider>,
    meta: &CoseStatementMetadata<'_>,
) -> Result<Vec<u8>, String> {
    let kid_did = slhdsa128s::slhdsa128s_kid_from_pubkey(public_key).map_err(|e| e.to_string())?;
    let mut cwt = vec![(CborValue::Unsigned(CWT_ISS as u64), CborValue::Text(kid_did.clone()))];
    if let Some(sub_val) = meta.sub {
        cwt.push((CborValue::Unsigned(CWT_SUB as u64), CborValue::Text(sub_val.to_string())));
    }
    if meta.iat != 0 {
        let iat_val = if meta.iat >= 0 {
            CborValue::Unsigned(meta.iat as u64)
        } else {
            CborValue::Negative(meta.iat as i128)
        };
        cwt.push((CborValue::Unsigned(CWT_IAT as u64), iat_val));
    }
    let protected_map = CborValue::Map(vec![
        (
            CborValue::Unsigned(HDR_ALG as u64),
            CborValue::Negative(slhdsa128s::SLH_DSA_SHA2_128S_COSE_ALG as i128),
        ),
        (
            CborValue::Unsigned(HDR_CONTENT_TYPE as u64),
            CborValue::Text(meta.content_type.to_string()),
        ),
        (
            CborValue::Unsigned(HDR_KID as u64),
            CborValue::Bytes(kid_did.into_bytes()),
        ),
        (
            CborValue::Unsigned(HDR_CWT_CLAIMS as u64),
            CborValue::Map(cwt),
        ),
    ]);
    let protected_bstr = cbor_encode(&protected_map).map_err(|e| e.to_string())?;
    let to_sign =
        sig_structure(&protected_bstr, payload_bytes, meta.external_aad).map_err(|e| e.to_string())?;
    let sig_bytes = slhdsa128s::sign_slhdsa128s(slhdsa128s_provider, seed, &to_sign)
        .map_err(|e| e.to_string())?;
    cbor_encode(&CborValue::Tag(
        COSE_SIGN1_TAG,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bstr),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(payload_bytes.to_vec()),
            CborValue::Bytes(sig_bytes),
        ])),
    ))
    .map_err(|e| e.to_string())
}

pub fn verify_cose_sign1_statement_slhdsa128s(
    cose_bytes: &[u8],
    expected_issuer_did: Option<&str>,
    external_aad: &[u8],
    slhdsa128s_provider: Option<&dyn slhdsa128s::SlhDsa128sProvider>,
    slhdsa128s_public_key: Option<&[u8]>,
) -> CoseVerifyResult {
    let (res, _, _) = verify_envelope(
        cose_bytes,
        expected_issuer_did,
        external_aad,
        None,
        None,
        slhdsa128s_provider,
        slhdsa128s_public_key,
    );
    res
}

/// Dual-layer F1' SCITT bundle: hot `ML-DSA-87` COSE_Sign1 statement (`alg=-50`)
/// + cold archival `SLH-DSA-SHA2-128s` COSE_Sign1 seal (`alg=-61`) over the statement bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F1PrimeScittBundle {
    pub statement_cose: Vec<u8>,
    pub archival_seal_cose: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F1PrimeScittVerifyResult {
    pub valid: bool,
    pub hot_result: CoseVerifyResult,
    pub archival_result: CoseVerifyResult,
    pub errors: Vec<String>,
}

pub fn emit_f1_prime_scitt_bundle(
    payload_bytes: &[u8],
    mldsa87_seed: &[u8],
    mldsa87_public_key: &[u8],
    slhdsa128s_seed: &[u8],
    slhdsa128s_public_key: &[u8],
    meta: &CoseStatementMetadata<'_>,
) -> Result<F1PrimeScittBundle, String> {
    let statement_cose = emit_cose_sign1_statement_mldsa87(
        payload_bytes,
        mldsa87_seed,
        mldsa87_public_key,
        None,
        meta,
    )?;
    let archival_meta = CoseStatementMetadata {
        content_type: MEDIA_TYPE_SIGNED_STATEMENT,
        sub: meta.sub,
        iat: meta.iat,
        external_aad: meta.external_aad,
    };
    let archival_seal_cose = emit_cose_sign1_statement_slhdsa128s(
        &statement_cose,
        slhdsa128s_seed,
        slhdsa128s_public_key,
        None,
        &archival_meta,
    )?;
    Ok(F1PrimeScittBundle {
        statement_cose,
        archival_seal_cose,
    })
}

pub fn verify_f1_prime_scitt_bundle(
    bundle: &F1PrimeScittBundle,
    mldsa87_public_key: &[u8],
    slhdsa128s_public_key: &[u8],
    external_aad: &[u8],
) -> F1PrimeScittVerifyResult {
    let hot_result = verify_cose_sign1_statement_with_provider(
        &bundle.statement_cose,
        None,
        external_aad,
        None,
        Some(mldsa87_public_key),
    );
    let archival_result = verify_cose_sign1_statement_slhdsa128s(
        &bundle.archival_seal_cose,
        None,
        external_aad,
        None,
        Some(slhdsa128s_public_key),
    );
    let mut errors = Vec::new();
    for err in &hot_result.errors {
        errors.push(format!("hot:{err}"));
    }
    for err in &archival_result.errors {
        errors.push(format!("archival:{err}"));
    }
    // Verify the archival COSE_Sign1 payload digest matches SHA-256 of the hot statement_cose bytes.
    let expected_stmt_digest = format!("sha256:{}", hex_lower(&sha256_bytes(&bundle.statement_cose)));
    let digest_match = archival_result.payload_digest.as_deref() == Some(expected_stmt_digest.as_str());
    if !digest_match {
        errors.push("archival_statement_digest_mismatch".to_string());
    }
    let valid = hot_result.valid && archival_result.valid && digest_match;
    F1PrimeScittVerifyResult {
        valid,
        hot_result,
        archival_result,
        errors,
    }
}

pub fn verify_scitt_receipt(
    receipt_cose_bytes: &[u8],
    statement_cose_bytes: &[u8],
    ts_pubkey_did: &str,
    external_aad: &[u8],
) -> CoseVerifyResult {
    verify_scitt_receipt_with_provider(
        receipt_cose_bytes,
        statement_cose_bytes,
        ts_pubkey_did,
        external_aad,
        None,
        None,
    )
}

pub fn verify_scitt_receipt_with_provider(
    receipt_cose_bytes: &[u8],
    statement_cose_bytes: &[u8],
    ts_pubkey_did: &str,
    external_aad: &[u8],
    mldsa87_provider: Option<&dyn mldsa87::MlDsa87Provider>,
    mldsa87_public_key: Option<&[u8]>,
) -> CoseVerifyResult {
    let (mut res, unprotected, payload_bstr) = verify_envelope(
        receipt_cose_bytes,
        Some(ts_pubkey_did),
        external_aad,
        mldsa87_provider,
        mldsa87_public_key,
        None,
        None,
    );
    if !res.valid {
        return res;
    }
    res.valid = false;

    if payload_bstr.len() != 32 {
        res.errors.push("invalid_merkle_root_length".to_string());
        return res;
    }
    let Some(vdp_map) = map_get_int(&unprotected, HDR_VDP).and_then(CborValue::as_map) else {
        res.errors.push("missing_vdp".to_string());
        return res;
    };
    let Some(tree_size_i) = map_get_int(vdp_map, VDP_TREE_SIZE).and_then(CborValue::as_i64) else {
        res.errors.push("invalid_vdp_tree_size".to_string());
        return res;
    };
    if tree_size_i < 1 {
        res.errors.push("invalid_vdp_tree_size".to_string());
        return res;
    }
    let tree_size = tree_size_i as u64;

    let Some(leaf_index_i) = map_get_int(vdp_map, VDP_LEAF_INDEX).and_then(CborValue::as_i64) else {
        res.errors.push("invalid_vdp_leaf_index".to_string());
        return res;
    };
    if leaf_index_i < 0 || (leaf_index_i as u64) >= tree_size {
        res.errors.push("invalid_vdp_leaf_index".to_string());
        return res;
    }
    let leaf_index = leaf_index_i as u64;

    let Some(path_arr) = map_get_int(vdp_map, VDP_INCLUSION_PATH).and_then(CborValue::as_array)
    else {
        res.errors.push("invalid_vdp_inclusion_path".to_string());
        return res;
    };
    let mut path_hashes: Vec<[u8; 32]> = Vec::with_capacity(path_arr.len());
    for item in path_arr {
        let Some(bytes) = item.as_bytes() else {
            res.errors.push("invalid_inclusion_proof:element_not_bytes".to_string());
            return res;
        };
        if bytes.len() != 32 {
            res.errors.push("invalid_inclusion_proof:element_not_32_bytes".to_string());
            return res;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(bytes);
        path_hashes.push(h);
    }

    res.tree_size = Some(tree_size);
    res.leaf_index = Some(leaf_index);

    let leaf_hash = merkle_leaf_hash(statement_cose_bytes);
    let computed = match compute_merkle_root_from_proof(&leaf_hash, leaf_index, tree_size, &path_hashes) {
        Ok(root) => root,
        Err(err) => {
            res.errors.push(format!("invalid_inclusion_proof:{err}"));
            return res;
        }
    };
    if computed.as_slice() != payload_bstr.as_slice() {
        res.errors.push("merkle_root_mismatch".to_string());
        return res;
    }
    res.merkle_root = Some(format!("sha256:{}", hex_lower(&computed)));
    res.valid = true;
    res
}

// ---------------------------------------------------------------------------
// Wave 3 Frontier A: Strict Detached F1' SCITT + x402 Settlement Binding (CDE)
// ---------------------------------------------------------------------------

pub const X402_SCITT_DOMAIN_SEP: &str = "cpr:x402:scitt:v1";

/// Validate a 32-byte transaction hash hex string (`0x`-prefixed optional, 64 hex chars).
/// Rejects arbitrary unverified 64-hex strings unless `proof_verified == true`.
pub fn validate_x402_tx_hash_hex(tx_hash_hex: &str, proof_verified: bool) -> Result<[u8; 32], String> {
    if !proof_verified {
        return Err("x402_tx_hash_unverified".to_string());
    }
    let clean = tx_hash_hex
        .strip_prefix("0x")
        .or_else(|| tx_hash_hex.strip_prefix("0X"))
        .unwrap_or(tx_hash_hex);
    if clean.len() != 64 {
        return Err("x402_tx_hash_invalid_length".to_string());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(clean.as_bytes()[2 * i])
            .ok_or_else(|| "x402_tx_hash_invalid_hex".to_string())?;
        let lo = hex_nibble(clean.as_bytes()[2 * i + 1])
            .ok_or_else(|| "x402_tx_hash_invalid_hex".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    if out.iter().all(|&b| b == 0) {
        return Err("x402_tx_hash_zero".to_string());
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_eth_address_lower(addr: &str) -> Result<String, String> {
    let clean = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))
        .ok_or_else(|| "x402_asset_missing_0x_prefix".to_string())?;
    if clean.len() != 40 || !clean.bytes().all(|b| hex_nibble(b).is_some()) {
        return Err("x402_asset_invalid_address".to_string());
    }
    Ok(format!("0x{}", clean.to_ascii_lowercase()))
}

/// Strict `x402` settlement binding committed into COSE `external_aad` using deterministic CBOR (CDE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X402SettlementBinding {
    pub domain_sep: String,
    pub x402_network: String,
    pub x402_asset: String,
    pub x402_tx_hash: [u8; 32],
    pub tx_hash_verified: bool,
    pub payer: String,
    pub pay_to: String,
    pub value: u128,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: [u8; 32],
    pub payment_response_present: bool,
}

impl X402SettlementBinding {
    /// Validate all settlement invariants and encode as deterministic CBOR (CDE) `external_aad`.
    pub fn encode_x402_external_aad_cde(
        &self,
        payload_sha256: &[u8; 32],
        allowlisted_contracts: &[&str],
    ) -> Result<Vec<u8>, String> {
        if self.domain_sep.is_empty() {
            return Err("x402_missing_domain_sep".to_string());
        }
        if !self.payment_response_present {
            return Err("x402_missing_payment_response".to_string());
        }
        if !self.tx_hash_verified {
            return Err("x402_tx_hash_unverified".to_string());
        }
        if self.x402_tx_hash.iter().all(|&b| b == 0) {
            return Err("x402_tx_hash_zero".to_string());
        }
        // Validate CAIP-2 network identifier (e.g. "eip155:8453")
        let mut net_parts = self.x402_network.split(':');
        let ns = net_parts.next().unwrap_or("");
        let ref_id = net_parts.next().unwrap_or("");
        if ns.is_empty() || ref_id.is_empty() || net_parts.next().is_some() {
            return Err("x402_invalid_caip2_network".to_string());
        }
        // Normalize asset contract address to lowercase 0x-hex and enforce allowlist
        let asset_norm = normalize_eth_address_lower(&self.x402_asset)?;
        let allowed = allowlisted_contracts
            .iter()
            .filter_map(|c| normalize_eth_address_lower(c).ok())
            .any(|c| c == asset_norm);
        if !allowed {
            return Err(format!("x402_asset_not_allowlisted:{asset_norm}"));
        }
        let payer_norm = normalize_eth_address_lower(&self.payer)?;
        let pay_to_norm = normalize_eth_address_lower(&self.pay_to)?;
        if self.value == 0 {
            return Err("x402_value_zero".to_string());
        }
        if self.valid_before <= self.valid_after {
            return Err("x402_invalid_validity_window".to_string());
        }
        if self.nonce.iter().all(|&b| b == 0) {
            return Err("x402_nonce_zero".to_string());
        }

        let map = CborValue::Map(vec![
            (
                CborValue::Text("domain_sep".to_string()),
                CborValue::Text(self.domain_sep.clone()),
            ),
            (
                CborValue::Text("nonce".to_string()),
                CborValue::Bytes(self.nonce.to_vec()),
            ),
            (
                CborValue::Text("pay_to".to_string()),
                CborValue::Text(pay_to_norm),
            ),
            (
                CborValue::Text("payer".to_string()),
                CborValue::Text(payer_norm),
            ),
            (
                CborValue::Text("payload_sha256".to_string()),
                CborValue::Bytes(payload_sha256.to_vec()),
            ),
            (
                CborValue::Text("payment_response_present".to_string()),
                CborValue::Bool(self.payment_response_present),
            ),
            (
                CborValue::Text("valid_after".to_string()),
                CborValue::Unsigned(self.valid_after),
            ),
            (
                CborValue::Text("valid_before".to_string()),
                CborValue::Unsigned(self.valid_before),
            ),
            (
                CborValue::Text("value".to_string()),
                CborValue::Bytes(self.value.to_be_bytes().to_vec()),
            ),
            (
                CborValue::Text("x402_asset".to_string()),
                CborValue::Text(asset_norm),
            ),
            (
                CborValue::Text("x402_network".to_string()),
                CborValue::Text(self.x402_network.clone()),
            ),
            (
                CborValue::Text("x402_tx_hash".to_string()),
                CborValue::Bytes(self.x402_tx_hash.to_vec()),
            ),
        ]);
        cbor_encode(&map).map_err(|e| e.to_string())
    }
}

/// Replay guard rejecting reused 32-byte `x402` settlement nonces.
#[derive(Debug, Clone, Default)]
pub struct NonceReplayGuard {
    seen: std::collections::HashSet<[u8; 32]>,
}

impl NonceReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, nonce: &[u8; 32]) -> bool {
        self.seen.contains(nonce)
    }

    pub fn check_and_insert(&mut self, nonce: &[u8; 32]) -> Result<(), String> {
        if !self.seen.insert(*nonce) {
            return Err("x402_nonce_replayed".to_string());
        }
        Ok(())
    }
}

fn sig_structure_detached(protected_bstr: &[u8], external_aad: &[u8]) -> Result<Vec<u8>, CborError> {
    cbor_encode(&CborValue::Array(vec![
        CborValue::Text("Signature1".to_string()),
        CborValue::Bytes(protected_bstr.to_vec()),
        CborValue::Bytes(external_aad.to_vec()),
        CborValue::Bytes(Vec::new()),
    ]))
}

fn unwrap_cose_sign1_detached_strict(
    cose_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<(CborValue, CborValue)>, Vec<u8>, Vec<(CborValue, CborValue)>), CborError> {
    let obj = cbor_decode_strict_cde(cose_bytes)?;
    let CborValue::Tag(tag, inner) = obj else {
        return Err(CborError("expected CBOR tag 18 (#6.18 COSE_Sign1)".to_string()));
    };
    if tag != COSE_SIGN1_TAG {
        return Err(CborError(format!("expected CBOR tag 18 (#6.18), got tag {tag}")));
    }
    let CborValue::Array(arr) = *inner else {
        return Err(CborError("COSE_Sign1 must be a 4-element array".to_string()));
    };
    if arr.len() != 4 {
        return Err(CborError("COSE_Sign1 must be a 4-element array".to_string()));
    }
    let mut iter = arr.into_iter();
    let CborValue::Bytes(protected_bstr) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 protected header must be bstr".to_string()));
    };
    let CborValue::Map(unprotected) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 unprotected header must be map".to_string()));
    };
    if !matches!(iter.next().unwrap(), CborValue::Null) {
        return Err(CborError("detached COSE_Sign1 payload slot must be null".to_string()));
    }
    let CborValue::Bytes(sig_bytes) = iter.next().unwrap() else {
        return Err(CborError("COSE_Sign1 signature must be bstr".to_string()));
    };
    let protected_map = if protected_bstr.is_empty() {
        Vec::new()
    } else {
        match cbor_decode_strict_cde(&protected_bstr)? {
            CborValue::Map(m) => m,
            _ => return Err(CborError("COSE_Sign1 decoded protected header must be map".to_string())),
        }
    };
    Ok((protected_bstr, unprotected, sig_bytes, protected_map))
}

/// Emit a detached dual-layer F1' SCITT bundle:
/// - Hot `ML-DSA-87` COSE_Sign1 (`#6.18`, `alg=-50`, `payload = null` on wire) with raw payload
///   SHA-256 bound inside CDE-encoded `external_aad` (via [`X402SettlementBinding`]).
/// - Cold archival `SLH-DSA-SHA2-128s` COSE_Sign1 (`#6.18`, `alg=-61`) sealing `statement_cose`.
pub fn emit_f1_prime_detached_scitt_bundle(
    raw_payload: &[u8],
    mldsa87_seed: &[u8],
    mldsa87_public_key: &[u8],
    slhdsa128s_seed: &[u8],
    slhdsa128s_public_key: &[u8],
    binding: &X402SettlementBinding,
    allowlisted_contracts: &[&str],
    content_type: &str,
    sub: Option<&str>,
    iat: i64,
) -> Result<F1PrimeScittBundle, String> {
    let payload_sha256 = sha256_bytes(raw_payload);
    let external_aad = binding.encode_x402_external_aad_cde(&payload_sha256, allowlisted_contracts)?;

    let kid_did = mldsa87::mldsa87_kid_from_pubkey(mldsa87_public_key).map_err(|e| e.to_string())?;
    let mut cwt = vec![(CborValue::Unsigned(CWT_ISS as u64), CborValue::Text(kid_did.clone()))];
    if let Some(sub_val) = sub {
        cwt.push((CborValue::Unsigned(CWT_SUB as u64), CborValue::Text(sub_val.to_string())));
    }
    if iat != 0 {
        let iat_val = if iat >= 0 {
            CborValue::Unsigned(iat as u64)
        } else {
            CborValue::Negative(iat as i128)
        };
        cwt.push((CborValue::Unsigned(CWT_IAT as u64), iat_val));
    }
    let protected_map = CborValue::Map(vec![
        (
            CborValue::Unsigned(HDR_ALG as u64),
            CborValue::Negative(mldsa87::ML_DSA_87_COSE_ALG as i128),
        ),
        (
            CborValue::Unsigned(HDR_CONTENT_TYPE as u64),
            CborValue::Text(content_type.to_string()),
        ),
        (
            CborValue::Unsigned(HDR_KID as u64),
            CborValue::Bytes(kid_did.into_bytes()),
        ),
        (
            CborValue::Unsigned(HDR_CWT_CLAIMS as u64),
            CborValue::Map(cwt),
        ),
    ]);
    let protected_bstr = cbor_encode(&protected_map).map_err(|e| e.to_string())?;
    let to_sign = sig_structure_detached(&protected_bstr, &external_aad).map_err(|e| e.to_string())?;
    let sig_bytes = mldsa87::sign_mldsa87(None, mldsa87_seed, &to_sign).map_err(|e| e.to_string())?;
    let statement_cose = cbor_encode(&CborValue::Tag(
        COSE_SIGN1_TAG,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bstr),
            CborValue::Map(Vec::new()),
            CborValue::Null,
            CborValue::Bytes(sig_bytes),
        ])),
    ))
    .map_err(|e| e.to_string())?;

    let archival_meta = CoseStatementMetadata {
        content_type: MEDIA_TYPE_SIGNED_STATEMENT,
        sub,
        iat,
        external_aad: &external_aad,
    };
    let archival_seal_cose = emit_cose_sign1_statement_slhdsa128s(
        &statement_cose,
        slhdsa128s_seed,
        slhdsa128s_public_key,
        None,
        &archival_meta,
    )?;
    Ok(F1PrimeScittBundle {
        statement_cose,
        archival_seal_cose,
    })
}

/// Strictly verify a detached dual-layer F1' SCITT bundle with CDE/dCBOR enforcement,
/// mandatory `#6.18` tag, `payload = null`, `x402` settlement binding in `external_aad`,
/// and nonce replay protection.
pub fn verify_f1_prime_detached_scitt_bundle(
    bundle: &F1PrimeScittBundle,
    raw_payload: &[u8],
    mldsa87_public_key: &[u8],
    slhdsa128s_public_key: &[u8],
    binding: &X402SettlementBinding,
    allowlisted_contracts: &[&str],
    nonce_guard: &mut NonceReplayGuard,
) -> F1PrimeScittVerifyResult {
    let mut hot_result = CoseVerifyResult::empty();
    let mut archival_result = CoseVerifyResult::empty();
    let mut errors = Vec::new();

    if nonce_guard.contains(&binding.nonce) {
        errors.push("x402_nonce_replayed".to_string());
        return F1PrimeScittVerifyResult {
            valid: false,
            hot_result,
            archival_result,
            errors,
        };
    }

    let payload_sha256 = sha256_bytes(raw_payload);
    let external_aad = match binding.encode_x402_external_aad_cde(&payload_sha256, allowlisted_contracts) {
        Ok(aad) => aad,
        Err(e) => {
            errors.push(e);
            return F1PrimeScittVerifyResult {
                valid: false,
                hot_result,
                archival_result,
                errors,
            };
        }
    };

    // Strict CDE + #6.18 + payload==Null check on hot detached COSE_Sign1
    let (protected_bstr, _unprotected, sig_bytes, protected_map) =
        match unwrap_cose_sign1_detached_strict(&bundle.statement_cose) {
            Ok(parts) => parts,
            Err(e) => {
                let msg = format!("hot:cbor_invalid:{e}");
                hot_result.errors.push(e.to_string());
                errors.push(msg);
                return F1PrimeScittVerifyResult {
                    valid: false,
                    hot_result,
                    archival_result,
                    errors,
                };
            }
        };

    hot_result.payload_digest = Some(format!("sha256:{}", hex_lower(&payload_sha256)));
    let cose_alg = map_get_int(&protected_map, HDR_ALG).and_then(CborValue::as_i64);
    hot_result.cose_alg = cose_alg;
    if cose_alg != Some(mldsa87::ML_DSA_87_COSE_ALG) {
        let msg = "hot:unexpected_alg".to_string();
        hot_result.errors.push("unexpected_alg".to_string());
        errors.push(msg);
        return F1PrimeScittVerifyResult {
            valid: false,
            hot_result,
            archival_result,
            errors,
        };
    }
    hot_result.alg = Some(mldsa87::ML_DSA_87_ALG_NAME.to_string());

    if let Some(cty) = map_get_int(&protected_map, HDR_CONTENT_TYPE).and_then(CborValue::as_text) {
        hot_result.content_type = Some(cty.to_string());
    }
    let Some(kid_raw) = map_get_int(&protected_map, HDR_KID).and_then(CborValue::as_bytes) else {
        hot_result.errors.push("missing_or_invalid_kid".to_string());
        errors.push("hot:missing_or_invalid_kid".to_string());
        return F1PrimeScittVerifyResult {
            valid: false,
            hot_result,
            archival_result,
            errors,
        };
    };
    let Ok(kid_did) = std::str::from_utf8(kid_raw) else {
        hot_result.errors.push("invalid_kid_utf8".to_string());
        errors.push("hot:invalid_kid_utf8".to_string());
        return F1PrimeScittVerifyResult {
            valid: false,
            hot_result,
            archival_result,
            errors,
        };
    };
    hot_result.kid = Some(kid_did.to_string());

    let to_sign = match sig_structure_detached(&protected_bstr, &external_aad) {
        Ok(b) => b,
        Err(e) => {
            hot_result.errors.push(e.to_string());
            errors.push(format!("hot:cbor_invalid:{e}"));
            return F1PrimeScittVerifyResult {
                valid: false,
                hot_result,
                archival_result,
                errors,
            };
        }
    };
    match mldsa87::verify_mldsa87_bound(None, kid_did, mldsa87_public_key, &to_sign, &sig_bytes) {
        Ok(true) => hot_result.valid = true,
        Ok(false) => {
            hot_result.errors.push("bad_signature".to_string());
            errors.push("hot:bad_signature".to_string());
        }
        Err(e) => {
            hot_result.errors.push(e.to_string());
            errors.push(format!("hot:{e}"));
        }
    }

    // Strict CDE check on archival envelope bytes before cryptographic verification
    if let Err(e) = cbor_decode_strict_cde(&bundle.archival_seal_cose) {
        archival_result.errors.push(e.to_string());
        errors.push(format!("archival:cbor_invalid:{e}"));
        return F1PrimeScittVerifyResult {
            valid: false,
            hot_result,
            archival_result,
            errors,
        };
    }
    archival_result = verify_cose_sign1_statement_slhdsa128s(
        &bundle.archival_seal_cose,
        None,
        &external_aad,
        None,
        Some(slhdsa128s_public_key),
    );
    for err in &archival_result.errors {
        errors.push(format!("archival:{err}"));
    }

    let expected_stmt_digest = format!("sha256:{}", hex_lower(&sha256_bytes(&bundle.statement_cose)));
    let digest_match = archival_result.payload_digest.as_deref() == Some(expected_stmt_digest.as_str());
    if !digest_match {
        errors.push("archival_statement_digest_mismatch".to_string());
    }

    let valid = hot_result.valid && archival_result.valid && digest_match;
    if valid {
        if let Err(e) = nonce_guard.check_and_insert(&binding.nonce) {
            errors.push(e);
            return F1PrimeScittVerifyResult {
                valid: false,
                hot_result,
                archival_result,
                errors,
            };
        }
    }

    F1PrimeScittVerifyResult {
        valid,
        hot_result,
        archival_result,
        errors,
    }
}
