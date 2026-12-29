#![forbid(unsafe_code)]

//! Law 7 Stiefel `.ns3s` O(1) unlearning vault ledger and bounded binary codec.
//!
//! Implements symmetric int8 Stiefel LoRA vaults (`StiefelInt8Vault`) with
//! PaLoRA `1 / sqrt(r_eff)` pacing, an insertion-order-preserving slab ledger
//! (`StiefelVaultLedger`) with O(1) tombstone revocation (`(0, 0)` exact
//! zero-residual unlearning), bounded `NS3S` v1/v2 codecs, and a CPR
//! revocation-statement bridge (`apply_revocation_statements`).

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use serde_json::{json, Value};

use crate::canon::{canonical_bytes, sha256_prefixed};
use crate::verify::verify_revocation_statements;

/// Magic header for legacy monolithic `NS3S` v1 sidecars (`NS3S\x01\x00\x00\x00`).
pub const NS3S_MAGIC_V1: &[u8; 8] = b"NS3S\x01\x00\x00\x00";

/// Magic header for per-vault `NS3S` v2 sidecars (`NS3S\x02\x00\x00\x00`).
/// Note: v2 omits `revoked_ids`; use `NS3S` v3 when persistent Law 7 tombstones are required.
pub const NS3S_MAGIC_V2: &[u8; 8] = b"NS3S\x02\x00\x00\x00";

/// Magic header for per-vault `NS3S` v3 sidecars (`NS3S\x03\x00\x00\x00`) with persistent Law 7 tombstones.
pub const NS3S_MAGIC_V3: &[u8; 8] = b"NS3S\x03\x00\x00\x00";

/// Maximum serialized byte budget allowed for any single vault record (16 MiB).
pub const MAX_VAULT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized byte budget allowed for an entire `.ns3s` sidecar (64 MiB).
pub const MAX_SIDECAR_BYTES: usize = 64 * 1024 * 1024;

/// Maximum UTF-8 byte length for a layer name.
pub const MAX_LAYER_NAME_BYTES: usize = 4096;

/// Minimum encoded byte size of a single `NS3S` v1 layer entry.
const MIN_V1_LAYER_BYTES: usize = 4 + 4 + 4 + 4;

/// Minimum encoded byte size of a single `NS3S` v2 vault record.
const MIN_V2_RECORD_BYTES: usize = 8 + 4 + 4 + 4 + 4 + 4;

/// Errors returned by Stiefel vault construction, inference, codec, and CPR revocation bridging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StiefelError {
    InvalidMagic,
    UnexpectedEof,
    TrailingBytes(usize),
    SidecarTooLarge {
        size: usize,
        max: usize,
    },
    VaultTooLarge {
        size: usize,
        max: usize,
    },
    InvalidUtf8LayerName,
    InvalidDimension(&'static str),
    DimensionOverflow(&'static str),
    DimensionMismatch {
        layer: String,
        expected_in: usize,
        got_in: usize,
        expected_out: usize,
        got_out: usize,
    },
    NonFiniteScale {
        field: &'static str,
        index: usize,
    },
    VaultInvariant(&'static str),
    DuplicateVaultLayer {
        vault_id: u64,
        layer_name: String,
    },
    InvalidRevocationStatement(String),
}

impl fmt::Display for StiefelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid NS3S magic header"),
            Self::UnexpectedEof => write!(f, "unexpected end of NS3S input"),
            Self::TrailingBytes(n) => write!(f, "unexpected {n} trailing bytes in NS3S input"),
            Self::SidecarTooLarge { size, max } => {
                write!(f, "NS3S sidecar size {size} exceeds max {max} bytes")
            }
            Self::VaultTooLarge { size, max } => {
                write!(f, "NS3S vault size {size} exceeds max {max} bytes")
            }
            Self::InvalidUtf8LayerName => write!(f, "NS3S layer name is not valid UTF-8"),
            Self::InvalidDimension(msg) => write!(f, "invalid Stiefel dimension: {msg}"),
            Self::DimensionOverflow(msg) => write!(f, "Stiefel dimension overflow: {msg}"),
            Self::DimensionMismatch {
                layer,
                expected_in,
                got_in,
                expected_out,
                got_out,
            } => write!(
                f,
                "dimension mismatch on layer {layer:?}: expected ({expected_in} -> {expected_out}), got ({got_in} -> {got_out})"
            ),
            Self::NonFiniteScale { field, index } => {
                write!(f, "non-finite float in {field} at index {index}")
            }
            Self::VaultInvariant(msg) => write!(f, "Stiefel vault invariant violated: {msg}"),
            Self::DuplicateVaultLayer {
                vault_id,
                layer_name,
            } => write!(
                f,
                "duplicate active entry for vault_id={vault_id} layer={layer_name:?}"
            ),
            Self::InvalidRevocationStatement(msg) => {
                write!(f, "invalid CPR revocation statement: {msg}")
            }
        }
    }
}

impl std::error::Error for StiefelError {}

/// Symmetric int8 quantized Stiefel subspace vault for a named layer.
#[derive(Debug, Clone, PartialEq)]
pub struct StiefelInt8Vault {
    pub vault_id: u64,
    pub layer_name: String,
    pub d_out: usize,
    pub d_in: usize,
    pub rank: usize,
    /// Uniform energy-balanced singular gain paced by PaLoRA `1 / sqrt(r_eff)`.
    pub balanced_gain: f32,
    /// Per-rank effective singular gains (`len == rank`).
    pub s_fp32: Vec<f32>,
    /// Per-rank symmetric int8 quantization scales for `U` (`len == rank`).
    pub u_scales: Vec<f32>,
    /// Per-rank symmetric int8 quantization scales for `V` (`len == rank`).
    pub v_scales: Vec<f32>,
    /// Row-contiguous `[rank, d_out]` quantized left factor `U`.
    pub u_i8: Vec<i8>,
    /// Row-contiguous `[rank, d_in]` quantized right factor `V`.
    pub v_i8: Vec<i8>,
}

impl StiefelInt8Vault {
    /// Construct a symmetric int8 vault from orthonormal factor columns `U` and `V`
    /// with PaLoRA `1 / sqrt(r_eff)` singular gain pacing.
    #[allow(clippy::too_many_arguments)]
    pub fn from_orthonormal_factors(
        vault_id: u64,
        layer_name: impl Into<String>,
        d_out: usize,
        d_in: usize,
        u_cols: &[Vec<f64>],
        v_cols: &[Vec<f64>],
        base_gain: f64,
        r_eff: usize,
    ) -> Result<Self, StiefelError> {
        let layer_name = layer_name.into();
        if layer_name.len() > MAX_LAYER_NAME_BYTES {
            return Err(StiefelError::InvalidDimension(
                "layer_name exceeds MAX_LAYER_NAME_BYTES",
            ));
        }
        if d_out == 0 || d_in == 0 {
            return Err(StiefelError::InvalidDimension(
                "d_out and d_in must be non-zero",
            ));
        }
        if u_cols.len() != v_cols.len() {
            return Err(StiefelError::InvalidDimension(
                "u_cols and v_cols must have identical rank",
            ));
        }
        if !base_gain.is_finite() {
            return Err(StiefelError::NonFiniteScale {
                field: "base_gain",
                index: 0,
            });
        }
        let rank = u_cols.len();
        let u_total = rank
            .checked_mul(d_out)
            .ok_or(StiefelError::DimensionOverflow("rank * d_out"))?;
        let v_total = rank
            .checked_mul(d_in)
            .ok_or(StiefelError::DimensionOverflow("rank * d_in"))?;

        let mut u_i8 = Vec::with_capacity(u_total);
        let mut u_scales = Vec::with_capacity(rank);
        let mut v_i8 = Vec::with_capacity(v_total);
        let mut v_scales = Vec::with_capacity(rank);

        for k in 0..rank {
            if u_cols[k].len() != d_out {
                return Err(StiefelError::InvalidDimension(
                    "u_cols column length does not match d_out",
                ));
            }
            if v_cols[k].len() != d_in {
                return Err(StiefelError::InvalidDimension(
                    "v_cols column length does not match d_in",
                ));
            }

            let mut umax = 1e-8_f64;
            for (idx, &val) in u_cols[k].iter().enumerate() {
                if !val.is_finite() {
                    return Err(StiefelError::NonFiniteScale {
                        field: "u_cols",
                        index: k * d_out + idx,
                    });
                }
                umax = umax.max(val.abs());
            }
            let usc = (umax / 127.0) as f32;
            if !usc.is_finite() || usc <= 0.0 {
                return Err(StiefelError::NonFiniteScale {
                    field: "u_scales",
                    index: k,
                });
            }
            u_scales.push(usc);
            for &val in &u_cols[k] {
                let q = (val / f64::from(usc)).round().clamp(-127.0, 127.0) as i8;
                u_i8.push(q);
            }

            let mut vmax = 1e-8_f64;
            for (idx, &val) in v_cols[k].iter().enumerate() {
                if !val.is_finite() {
                    return Err(StiefelError::NonFiniteScale {
                        field: "v_cols",
                        index: k * d_in + idx,
                    });
                }
                vmax = vmax.max(val.abs());
            }
            let vsc = (vmax / 127.0) as f32;
            if !vsc.is_finite() || vsc <= 0.0 {
                return Err(StiefelError::NonFiniteScale {
                    field: "v_scales",
                    index: k,
                });
            }
            v_scales.push(vsc);
            for &val in &v_cols[k] {
                let q = (val / f64::from(vsc)).round().clamp(-127.0, 127.0) as i8;
                v_i8.push(q);
            }
        }

        // PaLoRA rank-aware pacing: scale update inversely by sqrt(r_eff).
        let balanced_gain = (base_gain / (r_eff.max(1) as f64).sqrt()) as f32;
        if !balanced_gain.is_finite() {
            return Err(StiefelError::NonFiniteScale {
                field: "balanced_gain",
                index: 0,
            });
        }
        let s_fp32 = vec![balanced_gain; rank];

        let vault = Self {
            vault_id,
            layer_name,
            d_out,
            d_in,
            rank,
            balanced_gain,
            s_fp32,
            u_scales,
            v_scales,
            u_i8,
            v_i8,
        };
        vault.validate()?;
        Ok(vault)
    }

    /// Validate structural invariants, checked buffer sizes, and finite scale floats.
    pub fn validate(&self) -> Result<(), StiefelError> {
        if self.layer_name.len() > MAX_LAYER_NAME_BYTES {
            return Err(StiefelError::InvalidDimension(
                "layer_name exceeds MAX_LAYER_NAME_BYTES",
            ));
        }
        if self.d_out == 0 || self.d_in == 0 {
            return Err(StiefelError::InvalidDimension(
                "d_out and d_in must be non-zero",
            ));
        }
        if !self.balanced_gain.is_finite() {
            return Err(StiefelError::NonFiniteScale {
                field: "balanced_gain",
                index: 0,
            });
        }
        if self.s_fp32.len() != self.rank {
            return Err(StiefelError::VaultInvariant("s_fp32 length != rank"));
        }
        if self.u_scales.len() != self.rank {
            return Err(StiefelError::VaultInvariant("u_scales length != rank"));
        }
        if self.v_scales.len() != self.rank {
            return Err(StiefelError::VaultInvariant("v_scales length != rank"));
        }

        let u_expected = self
            .rank
            .checked_mul(self.d_out)
            .ok_or(StiefelError::DimensionOverflow("rank * d_out"))?;
        let v_expected = self
            .rank
            .checked_mul(self.d_in)
            .ok_or(StiefelError::DimensionOverflow("rank * d_in"))?;
        if self.u_i8.len() != u_expected {
            return Err(StiefelError::VaultInvariant("u_i8 length != rank * d_out"));
        }
        if self.v_i8.len() != v_expected {
            return Err(StiefelError::VaultInvariant("v_i8 length != rank * d_in"));
        }

        for (index, &val) in self.s_fp32.iter().enumerate() {
            if !val.is_finite() {
                return Err(StiefelError::NonFiniteScale {
                    field: "s_fp32",
                    index,
                });
            }
        }
        for (index, &val) in self.u_scales.iter().enumerate() {
            if !val.is_finite() {
                return Err(StiefelError::NonFiniteScale {
                    field: "u_scales",
                    index,
                });
            }
        }
        for (index, &val) in self.v_scales.iter().enumerate() {
            if !val.is_finite() {
                return Err(StiefelError::NonFiniteScale {
                    field: "v_scales",
                    index,
                });
            }
        }

        let payload_bytes = checked_v2_record_bytes(
            self.layer_name.len(),
            self.d_out,
            self.d_in,
            self.rank,
        )?;
        if payload_bytes > MAX_VAULT_BYTES {
            return Err(StiefelError::VaultTooLarge {
                size: payload_bytes,
                max: MAX_VAULT_BYTES,
            });
        }

        Ok(())
    }

    /// Accumulate this vault's `f32` residual `out += U * diag(s * u_scale * v_scale) * V^T * x`.
    pub fn apply_delta_f32(&self, x: &[f32], out: &mut [f32]) -> Result<(), StiefelError> {
        if x.len() != self.d_in || out.len() != self.d_out {
            return Err(StiefelError::DimensionMismatch {
                layer: self.layer_name.clone(),
                expected_in: self.d_in,
                got_in: x.len(),
                expected_out: self.d_out,
                got_out: out.len(),
            });
        }

        for k in 0..self.rank {
            let v_row = &self.v_i8[k * self.d_in..(k + 1) * self.d_in];
            let mut dot = 0.0_f32;
            for (&xv, &vi) in x.iter().zip(v_row.iter()) {
                dot += xv * f32::from(vi);
            }
            let coeff = dot * self.v_scales[k] * self.s_fp32[k] * self.u_scales[k];
            if coeff != 0.0 {
                let u_row = &self.u_i8[k * self.d_out..(k + 1) * self.d_out];
                for (o, &ui) in out.iter_mut().zip(u_row.iter()) {
                    *o += coeff * f32::from(ui);
                }
            }
        }
        Ok(())
    }

    /// Quantized in-memory payload size in bytes.
    #[must_use]
    pub fn storage_bytes(&self) -> usize {
        self.rank * (self.d_out + self.d_in + 12) + 4 + self.layer_name.len()
    }
}

/// Slab-tombstone Stiefel vault ledger with O(1) revocation and insertion-order
/// preservation for bit-identical `(0, 0)` zero-residual unlearning.
#[derive(Debug, Default, Clone)]
pub struct StiefelVaultLedger {
    slots: Vec<Option<StiefelInt8Vault>>,
    id_to_slots: HashMap<u64, Vec<usize>>,
    layer_to_slots: HashMap<String, Vec<usize>>,
    revoked_ids: BTreeSet<u64>,
}

impl StiefelVaultLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a validated vault into the ledger.
    pub fn push(&mut self, vault: StiefelInt8Vault) -> Result<(), StiefelError> {
        vault.validate()?;
        if self.revoked_ids.contains(&vault.vault_id) {
            return Err(StiefelError::VaultInvariant(
                "cannot insert previously revoked vault_id",
            ));
        }
        if let Some(existing_slots) = self.id_to_slots.get(&vault.vault_id) {
            for &idx in existing_slots {
                if let Some(existing) = &self.slots[idx] {
                    if existing.layer_name == vault.layer_name {
                        return Err(StiefelError::DuplicateVaultLayer {
                            vault_id: vault.vault_id,
                            layer_name: vault.layer_name,
                        });
                    }
                }
            }
        }

        let vault_id = vault.vault_id;
        let layer_name = vault.layer_name.clone();
        let idx = self.slots.len();
        self.slots.push(Some(vault));
        self.id_to_slots.entry(vault_id).or_default().push(idx);
        self.layer_to_slots.entry(layer_name).or_default().push(idx);
        Ok(())
    }

    /// O(1) slab-tombstone revocation of `vault_id`.
    ///
    /// Returns `true` if the vault was active and is now revoked, or `false` if
    /// `vault_id` was absent or already revoked. Remaining vaults preserve their
    /// original slot order so floating-point accumulation is bit-identical to a
    /// ledger that never contained the revoked vault.
    pub fn revoke(&mut self, vault_id: u64) -> bool {
        let Some(indices) = self.id_to_slots.remove(&vault_id) else {
            return false;
        };
        for idx in indices {
            self.slots[idx] = None;
        }
        self.revoked_ids.insert(vault_id);
        true
    }

    /// Returns `true` iff `vault_id` is currently active in the ledger (O(1)).
    #[must_use]
    pub fn contains(&self, vault_id: u64) -> bool {
        self.id_to_slots.contains_key(&vault_id)
    }

    /// Returns the number of currently active distinct `vault_id`s (O(1)).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.id_to_slots.len()
    }

    /// Returns the number of distinct tombstoned (revoked) `vault_id`s.
    #[must_use]
    pub fn revoked_count(&self) -> usize {
        self.revoked_ids.len()
    }

    /// Returns the sorted list of distinct tombstoned (revoked) `vault_id`s.
    #[must_use]
    pub fn revoked_vault_ids(&self) -> Vec<u64> {
        self.revoked_ids.iter().copied().collect()
    }

    /// Compute the deterministic `sha256:<64hex>` Law 7 tombstone ledger digest
    /// over canonical JSON `{"erasure_count": <revoked_count>, "revoked_vault_ids": [...]}`.
    #[must_use]
    pub fn tombstone_ledger_digest(&self) -> String {
        tombstone_ledger_digest_for_ids(&self.revoked_vault_ids())
            .expect("BTreeSet-derived revoked_vault_ids are strictly sorted and unique")
    }

    /// Verify a CPR `state.commitment` receipt body against this ledger's Law 7
    /// erasure count and tombstone digest, failing closed on mismatch or resurrection.
    pub fn verify_state_commitment_erasure(&self, body: &Value) -> Result<(), StiefelError> {
        let obj = body.as_object().ok_or(StiefelError::VaultInvariant(
            "state.commitment body must be a JSON object",
        ))?;
        let count = obj
            .get("erasure_count")
            .and_then(Value::as_u64)
            .ok_or(StiefelError::VaultInvariant(
                "missing or invalid erasure_count in state.commitment",
            ))?;
        if count != self.revoked_count() as u64 {
            return Err(StiefelError::VaultInvariant(
                "erasure_count mismatch with tombstone ledger",
            ));
        }
        let digest = obj
            .get("erased_ids_digest")
            .and_then(Value::as_str)
            .ok_or(StiefelError::VaultInvariant(
                "missing or invalid erased_ids_digest in state.commitment",
            ))?;
        if digest != self.tombstone_ledger_digest() {
            return Err(StiefelError::VaultInvariant(
                "erased_ids_digest mismatch with tombstone ledger",
            ));
        }
        Ok(())
    }

    /// Accumulate all active vaults targeting `layer` into `out`.
    pub fn apply_delta_f32(
        &self,
        layer: &str,
        x: &[f32],
        out: &mut [f32],
    ) -> Result<(), StiefelError> {
        let Some(slot_indices) = self.layer_to_slots.get(layer) else {
            return Ok(());
        };

        // Fail-closed validation pass before mutating `out`.
        for &idx in slot_indices {
            if let Some(vault) = &self.slots[idx] {
                if x.len() != vault.d_in || out.len() != vault.d_out {
                    return Err(StiefelError::DimensionMismatch {
                        layer: vault.layer_name.clone(),
                        expected_in: vault.d_in,
                        got_in: x.len(),
                        expected_out: vault.d_out,
                        got_out: out.len(),
                    });
                }
            }
        }

        for &idx in slot_indices {
            if let Some(vault) = &self.slots[idx] {
                vault.apply_delta_f32(x, out)?;
            }
        }
        Ok(())
    }

    /// Encode all active vaults in the ledger into bounded `NS3S` v2 framing.
    ///
    /// Note: v2 preserves backward compatibility and does **not** serialize
    /// `revoked_ids`. Callers requiring persistent Law 7 tombstone digests
    /// across reload must use [`Self::encode_ns3s_v3`].
    pub fn encode_ns3s_v2(&self) -> Result<Vec<u8>, StiefelError> {
        self.encode_ns3s_with_magic(NS3S_MAGIC_V2, false)
    }

    /// Encode all active vaults and sorted Law 7 `revoked_ids` tombstones into
    /// bounded `NS3S` v3 framing (`NS3S\x03\x00\x00\x00`).
    pub fn encode_ns3s_v3(&self) -> Result<Vec<u8>, StiefelError> {
        self.encode_ns3s_with_magic(NS3S_MAGIC_V3, true)
    }

    fn encode_ns3s_with_magic(
        &self,
        magic: &[u8; 8],
        include_revoked: bool,
    ) -> Result<Vec<u8>, StiefelError> {
        let active_vaults: Vec<&StiefelInt8Vault> =
            self.slots.iter().filter_map(Option::as_ref).collect();

        let n_records = u32::try_from(active_vaults.len())
            .map_err(|_| StiefelError::DimensionOverflow("n_records exceeds u32::MAX"))?;
        let n_revoked = if include_revoked {
            u32::try_from(self.revoked_ids.len())
                .map_err(|_| StiefelError::DimensionOverflow("n_revoked exceeds u32::MAX"))?
        } else {
            0
        };

        let mut total_bytes: usize = if include_revoked { 16 } else { 12 };
        if include_revoked {
            let revoked_bytes = self
                .revoked_ids
                .len()
                .checked_mul(8)
                .ok_or(StiefelError::DimensionOverflow("revoked_ids byte size"))?;
            total_bytes = total_bytes
                .checked_add(revoked_bytes)
                .ok_or(StiefelError::DimensionOverflow("total sidecar bytes"))?;
            if total_bytes > MAX_SIDECAR_BYTES {
                return Err(StiefelError::SidecarTooLarge {
                    size: total_bytes,
                    max: MAX_SIDECAR_BYTES,
                });
            }
        }
        for vault in &active_vaults {
            vault.validate()?;
            let rec_bytes = checked_v2_record_bytes(
                vault.layer_name.len(),
                vault.d_out,
                vault.d_in,
                vault.rank,
            )?;
            if rec_bytes > MAX_VAULT_BYTES {
                return Err(StiefelError::VaultTooLarge {
                    size: rec_bytes,
                    max: MAX_VAULT_BYTES,
                });
            }
            total_bytes = total_bytes
                .checked_add(rec_bytes)
                .ok_or(StiefelError::DimensionOverflow("total sidecar bytes"))?;
            if total_bytes > MAX_SIDECAR_BYTES {
                return Err(StiefelError::SidecarTooLarge {
                    size: total_bytes,
                    max: MAX_SIDECAR_BYTES,
                });
            }
        }

        let mut buf = Vec::with_capacity(total_bytes);
        buf.extend_from_slice(magic);
        buf.extend_from_slice(&n_records.to_le_bytes());
        if include_revoked {
            buf.extend_from_slice(&n_revoked.to_le_bytes());
        }

        for vault in active_vaults {
            let name_bytes = vault.layer_name.as_bytes();
            let name_len = u32::try_from(name_bytes.len())
                .map_err(|_| StiefelError::DimensionOverflow("layer_name len exceeds u32::MAX"))?;
            let d_out = u32::try_from(vault.d_out)
                .map_err(|_| StiefelError::DimensionOverflow("d_out exceeds u32::MAX"))?;
            let d_in = u32::try_from(vault.d_in)
                .map_err(|_| StiefelError::DimensionOverflow("d_in exceeds u32::MAX"))?;
            let rank = u32::try_from(vault.rank)
                .map_err(|_| StiefelError::DimensionOverflow("rank exceeds u32::MAX"))?;

            buf.extend_from_slice(&vault.vault_id.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(&d_out.to_le_bytes());
            buf.extend_from_slice(&d_in.to_le_bytes());
            buf.extend_from_slice(&rank.to_le_bytes());
            buf.extend_from_slice(&vault.balanced_gain.to_le_bytes());
            for &val in &vault.s_fp32 {
                buf.extend_from_slice(&val.to_le_bytes());
            }
            for &val in &vault.u_scales {
                buf.extend_from_slice(&val.to_le_bytes());
            }
            for &val in &vault.v_scales {
                buf.extend_from_slice(&val.to_le_bytes());
            }
            for &val in &vault.u_i8 {
                buf.push(val as u8);
            }
            for &val in &vault.v_i8 {
                buf.push(val as u8);
            }
        }

        if include_revoked {
            for &id in &self.revoked_ids {
                buf.extend_from_slice(&id.to_le_bytes());
            }
        }

        Ok(buf)
    }

    /// Decode `NS3S` v1, v2, or v3 bytes based on the 8-byte magic header.
    pub fn decode_ns3s(bytes: &[u8]) -> Result<Self, StiefelError> {
        if bytes.len() > MAX_SIDECAR_BYTES {
            return Err(StiefelError::SidecarTooLarge {
                size: bytes.len(),
                max: MAX_SIDECAR_BYTES,
            });
        }
        if bytes.len() < 8 {
            return Err(StiefelError::UnexpectedEof);
        }
        let magic = &bytes[..8];
        if magic == NS3S_MAGIC_V1 {
            Self::decode_ns3s_v1(bytes)
        } else if magic == NS3S_MAGIC_V2 {
            Self::decode_ns3s_v2(bytes)
        } else if magic == NS3S_MAGIC_V3 {
            Self::decode_ns3s_v3(bytes)
        } else {
            Err(StiefelError::InvalidMagic)
        }
    }

    /// Decode legacy `NS3S` v1 (`NS3S\x01\x00\x00\x00`) into a ledger under monolithic `vault_id = 0`.
    pub fn decode_ns3s_v1(bytes: &[u8]) -> Result<Self, StiefelError> {
        if bytes.len() > MAX_SIDECAR_BYTES {
            return Err(StiefelError::SidecarTooLarge {
                size: bytes.len(),
                max: MAX_SIDECAR_BYTES,
            });
        }
        let mut cursor = ByteCursor::new(bytes);
        let magic = cursor.read_array::<8>()?;
        if &magic != NS3S_MAGIC_V1 {
            return Err(StiefelError::InvalidMagic);
        }
        let _n_vaults = cursor.read_u32_le()?;
        let n_layers = cursor.read_u32_le()? as usize;

        let min_needed = n_layers
            .checked_mul(MIN_V1_LAYER_BYTES)
            .ok_or(StiefelError::DimensionOverflow("n_layers * min_layer_bytes"))?;
        if min_needed > cursor.remaining() {
            return Err(StiefelError::UnexpectedEof);
        }

        let mut ledger = Self::new();
        for _ in 0..n_layers {
            let name_len = cursor.read_u32_le()? as usize;
            if name_len > MAX_LAYER_NAME_BYTES {
                return Err(StiefelError::InvalidDimension(
                    "layer_name exceeds MAX_LAYER_NAME_BYTES",
                ));
            }
            let name_bytes = cursor.read_slice(name_len)?;
            let layer_name = std::str::from_utf8(name_bytes)
                .map_err(|_| StiefelError::InvalidUtf8LayerName)?
                .to_string();

            let d_out = cursor.read_u32_le()? as usize;
            let d_in = cursor.read_u32_le()? as usize;
            let rank = cursor.read_u32_le()? as usize;
            if d_out == 0 || d_in == 0 {
                return Err(StiefelError::InvalidDimension(
                    "d_out and d_in must be non-zero",
                ));
            }

            let record_bytes = checked_v1_layer_bytes(name_len, d_out, d_in, rank)?;
            if record_bytes > MAX_VAULT_BYTES {
                return Err(StiefelError::VaultTooLarge {
                    size: record_bytes,
                    max: MAX_VAULT_BYTES,
                });
            }
            let payload_remaining = checked_v1_payload_bytes(d_out, d_in, rank)?;
            if payload_remaining > cursor.remaining() {
                return Err(StiefelError::UnexpectedEof);
            }

            let s_fp32 = cursor.read_finite_f32_vec(rank, "s_fp32")?;
            let u_scales = cursor.read_finite_f32_vec(rank, "u_scales")?;
            let v_scales = cursor.read_finite_f32_vec(rank, "v_scales")?;
            let u_i8 = cursor.read_i8_vec(rank * d_out)?;
            let v_i8 = cursor.read_i8_vec(rank * d_in)?;

            let balanced_gain = s_fp32.first().copied().unwrap_or(0.0);
            let vault = StiefelInt8Vault {
                vault_id: 0,
                layer_name,
                d_out,
                d_in,
                rank,
                balanced_gain,
                s_fp32,
                u_scales,
                v_scales,
                u_i8,
                v_i8,
            };
            ledger.push(vault)?;
        }

        if cursor.remaining() != 0 {
            return Err(StiefelError::TrailingBytes(cursor.remaining()));
        }
        Ok(ledger)
    }

    /// Decode `NS3S` v2 (`NS3S\x02\x00\x00\x00`) per-vault records preserving discrete `vault_id`s.
    pub fn decode_ns3s_v2(bytes: &[u8]) -> Result<Self, StiefelError> {
        if bytes.len() > MAX_SIDECAR_BYTES {
            return Err(StiefelError::SidecarTooLarge {
                size: bytes.len(),
                max: MAX_SIDECAR_BYTES,
            });
        }
        let mut cursor = ByteCursor::new(bytes);
        let magic = cursor.read_array::<8>()?;
        if &magic != NS3S_MAGIC_V2 {
            return Err(StiefelError::InvalidMagic);
        }
        let n_records = cursor.read_u32_le()? as usize;
        let ledger = Self::decode_v2_records(&mut cursor, n_records)?;
        if cursor.remaining() != 0 {
            return Err(StiefelError::TrailingBytes(cursor.remaining()));
        }
        Ok(ledger)
    }

    /// Decode `NS3S` v3 (`NS3S\x03\x00\x00\x00`) preserving active vaults and sorted Law 7 tombstones.
    pub fn decode_ns3s_v3(bytes: &[u8]) -> Result<Self, StiefelError> {
        if bytes.len() > MAX_SIDECAR_BYTES {
            return Err(StiefelError::SidecarTooLarge {
                size: bytes.len(),
                max: MAX_SIDECAR_BYTES,
            });
        }
        let mut cursor = ByteCursor::new(bytes);
        let magic = cursor.read_array::<8>()?;
        if &magic != NS3S_MAGIC_V3 {
            return Err(StiefelError::InvalidMagic);
        }
        let n_records = cursor.read_u32_le()? as usize;
        let n_revoked = cursor.read_u32_le()? as usize;
        let revoked_bytes = n_revoked
            .checked_mul(8)
            .ok_or(StiefelError::DimensionOverflow("n_revoked * 8"))?;
        if revoked_bytes > cursor.remaining() {
            return Err(StiefelError::UnexpectedEof);
        }
        let mut ledger = Self::decode_v2_records(&mut cursor, n_records)?;
        if revoked_bytes > cursor.remaining() {
            return Err(StiefelError::UnexpectedEof);
        }
        let mut prev: Option<u64> = None;
        for _ in 0..n_revoked {
            let id = cursor.read_u64_le()?;
            if prev.is_some_and(|p| id <= p) {
                return Err(StiefelError::VaultInvariant(
                    "revoked_vault_ids in NS3S v3 must be strictly sorted and unique",
                ));
            }
            if ledger.id_to_slots.contains_key(&id) {
                return Err(StiefelError::VaultInvariant(
                    "revoked_vault_id collides with active vault in NS3S v3",
                ));
            }
            prev = Some(id);
            ledger.revoked_ids.insert(id);
        }
        if cursor.remaining() != 0 {
            return Err(StiefelError::TrailingBytes(cursor.remaining()));
        }
        Ok(ledger)
    }

    fn decode_v2_records(
        cursor: &mut ByteCursor<'_>,
        n_records: usize,
    ) -> Result<Self, StiefelError> {
        let min_needed = n_records
            .checked_mul(MIN_V2_RECORD_BYTES)
            .ok_or(StiefelError::DimensionOverflow("n_records * min_record_bytes"))?;
        if min_needed > cursor.remaining() {
            return Err(StiefelError::UnexpectedEof);
        }

        let mut ledger = Self::new();
        for _ in 0..n_records {
            let vault_id = cursor.read_u64_le()?;
            let name_len = cursor.read_u32_le()? as usize;
            if name_len > MAX_LAYER_NAME_BYTES {
                return Err(StiefelError::InvalidDimension(
                    "layer_name exceeds MAX_LAYER_NAME_BYTES",
                ));
            }
            let name_bytes = cursor.read_slice(name_len)?;
            let layer_name = std::str::from_utf8(name_bytes)
                .map_err(|_| StiefelError::InvalidUtf8LayerName)?
                .to_string();

            let d_out = cursor.read_u32_le()? as usize;
            let d_in = cursor.read_u32_le()? as usize;
            let rank = cursor.read_u32_le()? as usize;
            if d_out == 0 || d_in == 0 {
                return Err(StiefelError::InvalidDimension(
                    "d_out and d_in must be non-zero",
                ));
            }

            let balanced_gain = cursor.read_finite_f32("balanced_gain", 0)?;

            let record_bytes = checked_v2_record_bytes(name_len, d_out, d_in, rank)?;
            if record_bytes > MAX_VAULT_BYTES {
                return Err(StiefelError::VaultTooLarge {
                    size: record_bytes,
                    max: MAX_VAULT_BYTES,
                });
            }
            let payload_remaining = checked_v1_payload_bytes(d_out, d_in, rank)?;
            if payload_remaining > cursor.remaining() {
                return Err(StiefelError::UnexpectedEof);
            }

            let s_fp32 = cursor.read_finite_f32_vec(rank, "s_fp32")?;
            let u_scales = cursor.read_finite_f32_vec(rank, "u_scales")?;
            let v_scales = cursor.read_finite_f32_vec(rank, "v_scales")?;
            let u_i8 = cursor.read_i8_vec(rank * d_out)?;
            let v_i8 = cursor.read_i8_vec(rank * d_in)?;

            let vault = StiefelInt8Vault {
                vault_id,
                layer_name,
                d_out,
                d_in,
                rank,
                balanced_gain,
                s_fp32,
                u_scales,
                v_scales,
                u_i8,
                v_i8,
            };
            ledger.push(vault)?;
        }
        Ok(ledger)
    }
}

/// Verify CPR revocation statements fail-closed and revoke any referenced Stiefel vault IDs
/// (`vault_id`, `stiefel_vault_id`, `vault_ids`, `stiefel_vault_ids`) in `O(1)` per vault.
///
/// Returns the number of active vaults newly revoked.
pub fn apply_revocation_statements(
    ledger: &mut StiefelVaultLedger,
    statements: &[Value],
) -> Result<usize, StiefelError> {
    if statements.is_empty() {
        return Ok(0);
    }

    let (_verified_keys, errors) = verify_revocation_statements(statements);
    if let Some(first_err) = errors.into_iter().next() {
        return Err(StiefelError::InvalidRevocationStatement(format!(
            "{}: {}",
            first_err.code, first_err.detail
        )));
    }

    // Extract and validate all vault IDs before mutating the ledger.
    let mut target_ids = Vec::new();
    for statement in statements {
        let Some(obj) = statement.as_object() else {
            return Err(StiefelError::InvalidRevocationStatement(
                "revocation statement must be a JSON object".to_string(),
            ));
        };
        collect_vault_ids_from_map(obj, &mut target_ids)?;
        if let Some(stiefel_sub) = obj.get("stiefel") {
            let Some(sub_obj) = stiefel_sub.as_object() else {
                return Err(StiefelError::InvalidRevocationStatement(
                    "stiefel field must be a JSON object".to_string(),
                ));
            };
            collect_vault_ids_from_map(sub_obj, &mut target_ids)?;
        }
    }

    let mut revoked_count = 0usize;
    for vault_id in target_ids {
        if ledger.revoke(vault_id) {
            revoked_count += 1;
        }
    }
    Ok(revoked_count)
}

/// Compute the deterministic `sha256:<64hex>` Law 7 NS3S v3 tombstone ledger digest
/// over strictly sorted unique `revoked_vault_ids`.
pub fn tombstone_ledger_digest_for_ids(revoked_ids: &[u64]) -> Result<String, StiefelError> {
    let mut prev: Option<u64> = None;
    for &vid in revoked_ids {
        if let Some(p) = prev {
            if vid <= p {
                return Err(StiefelError::VaultInvariant(
                    "revoked_vault_ids must be strictly sorted and unique",
                ));
            }
        }
        prev = Some(vid);
    }
    let payload = json!({
        "erasure_count": revoked_ids.len() as u64,
        "revoked_vault_ids": revoked_ids,
    });
    let bytes = canonical_bytes(&payload)
        .map_err(|_| StiefelError::VaultInvariant("tombstone ledger payload canonicalization failed"))?;
    Ok(sha256_prefixed(&bytes))
}

fn collect_vault_ids_from_map(
    obj: &serde_json::Map<String, Value>,
    out: &mut Vec<u64>,
) -> Result<(), StiefelError> {
    for key in ["vault_id", "stiefel_vault_id"] {
        if let Some(val) = obj.get(key) {
            let id = val.as_u64().ok_or_else(|| {
                StiefelError::InvalidRevocationStatement(format!(
                    "{key} must be an unsigned 64-bit integer"
                ))
            })?;
            out.push(id);
        }
    }
    for key in ["vault_ids", "stiefel_vault_ids"] {
        if let Some(val) = obj.get(key) {
            let arr = val.as_array().ok_or_else(|| {
                StiefelError::InvalidRevocationStatement(format!("{key} must be an array"))
            })?;
            for item in arr {
                let id = item.as_u64().ok_or_else(|| {
                    StiefelError::InvalidRevocationStatement(format!(
                        "{key} entries must be unsigned 64-bit integers"
                    ))
                })?;
                out.push(id);
            }
        }
    }
    Ok(())
}

fn checked_v1_payload_bytes(d_out: usize, d_in: usize, rank: usize) -> Result<usize, StiefelError> {
    let scale_bytes = rank
        .checked_mul(12)
        .ok_or(StiefelError::DimensionOverflow("rank * 12"))?;
    let u_bytes = rank
        .checked_mul(d_out)
        .ok_or(StiefelError::DimensionOverflow("rank * d_out"))?;
    let v_bytes = rank
        .checked_mul(d_in)
        .ok_or(StiefelError::DimensionOverflow("rank * d_in"))?;
    scale_bytes
        .checked_add(u_bytes)
        .and_then(|acc| acc.checked_add(v_bytes))
        .ok_or(StiefelError::DimensionOverflow("payload byte size"))
}

fn checked_v1_layer_bytes(
    name_len: usize,
    d_out: usize,
    d_in: usize,
    rank: usize,
) -> Result<usize, StiefelError> {
    let payload = checked_v1_payload_bytes(d_out, d_in, rank)?;
    MIN_V1_LAYER_BYTES
        .checked_add(name_len)
        .and_then(|acc| acc.checked_add(payload))
        .ok_or(StiefelError::DimensionOverflow("v1 layer byte size"))
}

fn checked_v2_record_bytes(
    name_len: usize,
    d_out: usize,
    d_in: usize,
    rank: usize,
) -> Result<usize, StiefelError> {
    let payload = checked_v1_payload_bytes(d_out, d_in, rank)?;
    MIN_V2_RECORD_BYTES
        .checked_add(name_len)
        .and_then(|acc| acc.checked_add(payload))
        .ok_or(StiefelError::DimensionOverflow("v2 record byte size"))
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], StiefelError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(StiefelError::DimensionOverflow("cursor offset"))?;
        if end > self.bytes.len() {
            return Err(StiefelError::UnexpectedEof);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], StiefelError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u32_le(&mut self) -> Result<u32, StiefelError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, StiefelError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_finite_f32(&mut self, field: &'static str, index: usize) -> Result<f32, StiefelError> {
        let val = f32::from_le_bytes(self.read_array::<4>()?);
        if !val.is_finite() {
            return Err(StiefelError::NonFiniteScale { field, index });
        }
        Ok(val)
    }

    fn read_finite_f32_vec(
        &mut self,
        count: usize,
        field: &'static str,
    ) -> Result<Vec<f32>, StiefelError> {
        let byte_len = count
            .checked_mul(4)
            .ok_or(StiefelError::DimensionOverflow("f32 vec byte len"))?;
        if byte_len > self.remaining() {
            return Err(StiefelError::UnexpectedEof);
        }
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            out.push(self.read_finite_f32(field, index)?);
        }
        Ok(out)
    }

    fn read_i8_vec(&mut self, count: usize) -> Result<Vec<i8>, StiefelError> {
        let slice = self.read_slice(count)?;
        Ok(slice.iter().map(|&b| b as i8).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palora_pacing_and_symmetric_quantization() {
        let u_cols = vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]];
        let v_cols = vec![vec![0.5, -0.5, 0.5, -0.5], vec![0.5, 0.5, -0.5, -0.5]];
        let vault = StiefelInt8Vault::from_orthonormal_factors(
            7,
            "blk0.attn_q",
            4,
            4,
            &u_cols,
            &v_cols,
            2.0,
            4,
        )
        .expect("build vault");

        // PaLoRA pacing: base_gain / sqrt(r_eff) = 2.0 / sqrt(4) = 1.0
        assert_eq!(vault.balanced_gain, 1.0_f32);
        assert_eq!(vault.s_fp32, vec![1.0_f32, 1.0_f32]);
        assert_eq!(vault.u_i8[0], 127);
        assert_eq!(vault.u_i8[1], 0);
        assert_eq!(vault.v_i8[0], 127);
        assert_eq!(vault.v_i8[1], -127);
    }

    #[test]
    fn checked_byte_bounds_catch_u32_max_overflow() {
        let err = checked_v2_record_bytes(16, u32::MAX as usize, u32::MAX as usize, u32::MAX as usize)
            .expect_err("must catch overflow");
        assert!(matches!(err, StiefelError::DimensionOverflow(_)));
    }

    #[test]
    fn cursor_rejects_short_buffer() {
        let mut cursor = ByteCursor::new(&[1, 2, 3]);
        assert_eq!(cursor.read_u32_le(), Err(StiefelError::UnexpectedEof));
    }
}
