"""Read-only `.ns3s` v3 binary header and Law 7 tombstone ledger verifier.

Mirrors the wire format, bounds, invariants, and canonical tombstone digest
defined in `rust/src/stiefel_ns3s.rs` without external dependencies.
"""

from __future__ import annotations

import math
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canon import canonical_bytes, sha256_prefixed

NS3S_MAGIC_V1: bytes = b"NS3S\x01\x00\x00\x00"
NS3S_MAGIC_V2: bytes = b"NS3S\x02\x00\x00\x00"
NS3S_MAGIC_V3: bytes = b"NS3S\x03\x00\x00\x00"

MAX_VAULT_BYTES: int = 16 * 1024 * 1024
MAX_SIDECAR_BYTES: int = 64 * 1024 * 1024
MAX_LAYER_NAME_BYTES: int = 4096

MIN_V2_RECORD_BYTES: int = 8 + 4 + 4 + 4 + 4 + 4
_HEADER_V3_BYTES: int = 8 + 4 + 4
_U64_MAX: int = (1 << 64) - 1

_U32_LE = struct.Struct("<I")
_U64_LE = struct.Struct("<Q")
_F32_LE = struct.Struct("<f")


class Ns3sError(ValueError):
    """Fail-closed error raised when parsing or verifying an `.ns3s` v3 sidecar."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class Ns3sVaultHeader:
    """Read-only metadata for a single active vault record in an `.ns3s` v3 sidecar."""

    vault_id: int
    layer_name: str
    d_out: int
    d_in: int
    rank: int
    balanced_gain: float
    record_bytes: int


@dataclass(frozen=True)
class Ns3sV3Summary:
    """Parsed and validated summary of a read-only `.ns3s` v3 sidecar."""

    version: int
    byte_length: int
    n_records: int
    n_revoked: int
    active_vaults: tuple[Ns3sVaultHeader, ...]
    active_vault_ids: tuple[int, ...]
    revoked_vault_ids: tuple[int, ...]
    tombstone_ledger_digest: str


class _ByteCursor:
    __slots__ = ("_buf", "_pos", "_len")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._buf = memoryview(data)
        self._pos = 0
        self._len = len(self._buf)

    @property
    def remaining(self) -> int:
        return self._len - self._pos

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or n > self.remaining:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        end = self._pos + n
        out = self._buf[self._pos:end].tobytes()
        self._pos = end
        return out

    def read_u32_le(self) -> int:
        if self.remaining < 4:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        val = _U32_LE.unpack_from(self._buf, self._pos)[0]
        self._pos += 4
        return int(val)

    def read_u64_le(self) -> int:
        if self.remaining < 8:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        val = _U64_LE.unpack_from(self._buf, self._pos)[0]
        self._pos += 8
        return int(val)

    def read_finite_f32(self, field: str, index: int) -> float:
        if self.remaining < 4:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        val = float(_F32_LE.unpack_from(self._buf, self._pos)[0])
        self._pos += 4
        if not math.isfinite(val):
            raise Ns3sError(
                "non_finite_scale",
                f"non-finite float in {field} at index {index}",
            )
        return val

    def validate_finite_f32_vec(self, count: int, field: str) -> None:
        byte_len = count * 4
        if byte_len > self.remaining:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        for index in range(count):
            self.read_finite_f32(field, index)

    def skip_bytes(self, count: int) -> None:
        if count < 0 or count > self.remaining:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")
        self._pos += count


def _payload_bytes(d_out: int, d_in: int, rank: int) -> int:
    return rank * 12 + rank * d_out + rank * d_in


def tombstone_ledger_digest(revoked_vault_ids: Sequence[int]) -> str:
    """Compute the deterministic Law 7 tombstone ledger digest.

    Matches `StiefelVaultLedger::tombstone_ledger_digest` in Rust:
    `sha256:` over canonical JSON `{"erasure_count": <n>, "revoked_vault_ids": [...]}`.
    """
    ids: list[int] = []
    prev: int | None = None
    for raw in revoked_vault_ids:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise Ns3sError("invalid_revoked_id", "revoked_vault_id must be an integer")
        if raw < 0 or raw > _U64_MAX:
            raise Ns3sError("invalid_revoked_id", f"revoked_vault_id out of u64 range: {raw}")
        if prev is not None and raw <= prev:
            raise Ns3sError(
                "vault_invariant",
                "revoked_vault_ids in NS3S v3 must be strictly sorted and unique",
            )
        prev = raw
        ids.append(raw)

    payload = {
        "erasure_count": len(ids),
        "revoked_vault_ids": ids,
    }
    return sha256_prefixed(canonical_bytes(payload))


def parse_ns3s_v3(data: bytes | bytearray | memoryview) -> Ns3sV3Summary:
    """Parse and validate an `.ns3s` v3 sidecar in read-only mode."""
    mv = memoryview(data)
    total_len = len(mv)
    if total_len > MAX_SIDECAR_BYTES:
        raise Ns3sError(
            "sidecar_too_large",
            f"NS3S sidecar size {total_len} exceeds max {MAX_SIDECAR_BYTES} bytes",
        )
    if total_len < 8:
        raise Ns3sError("unexpected_eof", "unexpected end of NS3S input")

    cursor = _ByteCursor(mv)
    magic = cursor.read_bytes(8)
    if magic != NS3S_MAGIC_V3:
        raise Ns3sError("invalid_magic", "invalid NS3S v3 magic header")
    if total_len < _HEADER_V3_BYTES:
        raise Ns3sError("unexpected_eof", "unexpected end of NS3S v3 header")

    n_records = cursor.read_u32_le()
    n_revoked = cursor.read_u32_le()

    revoked_bytes = n_revoked * 8
    if revoked_bytes > cursor.remaining:
        raise Ns3sError("unexpected_eof", "truncated NS3S v3 revoked_vault_ids section")

    min_needed = n_records * MIN_V2_RECORD_BYTES
    if min_needed > cursor.remaining:
        raise Ns3sError("unexpected_eof", "truncated NS3S v3 vault records section")

    active_vaults: list[Ns3sVaultHeader] = []
    active_ids: set[int] = set()
    seen_pairs: set[tuple[int, str]] = set()

    for _ in range(n_records):
        vault_id = cursor.read_u64_le()
        name_len = cursor.read_u32_le()
        if name_len > MAX_LAYER_NAME_BYTES:
            raise Ns3sError(
                "invalid_dimension",
                "layer_name exceeds MAX_LAYER_NAME_BYTES",
            )
        name_bytes = cursor.read_bytes(name_len)
        try:
            layer_name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Ns3sError(
                "invalid_utf8_layer_name",
                "NS3S layer name is not valid UTF-8",
            ) from exc

        d_out = cursor.read_u32_le()
        d_in = cursor.read_u32_le()
        rank = cursor.read_u32_le()
        if d_out == 0 or d_in == 0:
            raise Ns3sError("invalid_dimension", "d_out and d_in must be non-zero")

        balanced_gain = cursor.read_finite_f32("balanced_gain", 0)

        payload_len = _payload_bytes(d_out, d_in, rank)
        record_bytes = MIN_V2_RECORD_BYTES + name_len + payload_len
        if record_bytes > MAX_VAULT_BYTES:
            raise Ns3sError(
                "vault_too_large",
                f"NS3S vault size {record_bytes} exceeds max {MAX_VAULT_BYTES} bytes",
            )
        if payload_len > cursor.remaining:
            raise Ns3sError("unexpected_eof", "unexpected end of NS3S vault payload")

        cursor.validate_finite_f32_vec(rank, "s_fp32")
        cursor.validate_finite_f32_vec(rank, "u_scales")
        cursor.validate_finite_f32_vec(rank, "v_scales")
        cursor.skip_bytes(rank * d_out)
        cursor.skip_bytes(rank * d_in)

        pair = (vault_id, layer_name)
        if pair in seen_pairs:
            raise Ns3sError(
                "duplicate_vault_layer",
                f"duplicate active entry for vault_id={vault_id} layer={layer_name!r}",
            )
        seen_pairs.add(pair)
        active_ids.add(vault_id)
        active_vaults.append(
            Ns3sVaultHeader(
                vault_id=vault_id,
                layer_name=layer_name,
                d_out=d_out,
                d_in=d_in,
                rank=rank,
                balanced_gain=balanced_gain,
                record_bytes=record_bytes,
            )
        )

    if revoked_bytes > cursor.remaining:
        raise Ns3sError("unexpected_eof", "truncated NS3S v3 revoked_vault_ids section")

    revoked_ids: list[int] = []
    prev_id: int | None = None
    for _ in range(n_revoked):
        vid = cursor.read_u64_le()
        if prev_id is not None and vid <= prev_id:
            raise Ns3sError(
                "vault_invariant",
                "revoked_vault_ids in NS3S v3 must be strictly sorted and unique",
            )
        if vid in active_ids:
            raise Ns3sError(
                "vault_invariant",
                "revoked_vault_id collides with active vault in NS3S v3",
            )
        prev_id = vid
        revoked_ids.append(vid)

    if cursor.remaining != 0:
        raise Ns3sError(
            "trailing_bytes",
            f"unexpected {cursor.remaining} trailing bytes in NS3S input",
        )

    digest = tombstone_ledger_digest(revoked_ids)
    return Ns3sV3Summary(
        version=3,
        byte_length=total_len,
        n_records=n_records,
        n_revoked=n_revoked,
        active_vaults=tuple(active_vaults),
        active_vault_ids=tuple(sorted(active_ids)),
        revoked_vault_ids=tuple(revoked_ids),
        tombstone_ledger_digest=digest,
    )


def parse_ns3s_v3_file(path: str | Path) -> Ns3sV3Summary:
    """Read and parse an `.ns3s` v3 file with a bounded read."""
    p = Path(path)
    with p.open("rb") as fh:
        data = fh.read(MAX_SIDECAR_BYTES + 1)
    if len(data) > MAX_SIDECAR_BYTES:
        raise Ns3sError(
            "sidecar_too_large",
            f"NS3S sidecar size exceeds max {MAX_SIDECAR_BYTES} bytes",
        )
    return parse_ns3s_v3(data)


def verify_state_commitment_erasure(
    summary: Ns3sV3Summary,
    body: Mapping[str, Any],
) -> None:
    """Verify a CPR `state.commitment` body against the sidecar's Law 7 tombstone ledger."""
    if not isinstance(body, Mapping):
        raise Ns3sError(
            "vault_invariant",
            "state.commitment body must be a JSON object",
        )
    count = body.get("erasure_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise Ns3sError(
            "vault_invariant",
            "missing or invalid erasure_count in state.commitment",
        )
    if count != summary.n_revoked:
        raise Ns3sError(
            "erasure_count_mismatch",
            f"erasure_count mismatch with tombstone ledger: expected {summary.n_revoked}, got {count}",
        )
    digest = body.get("erased_ids_digest")
    if not isinstance(digest, str):
        raise Ns3sError(
            "vault_invariant",
            "missing or invalid erased_ids_digest in state.commitment",
        )
    if digest != summary.tombstone_ledger_digest:
        raise Ns3sError(
            "tombstone_digest_mismatch",
            "erased_ids_digest mismatch with tombstone ledger",
        )


def verify_ns3s_v3(
    data: bytes | bytearray | memoryview,
    *,
    expected_digest: str | None = None,
    expected_erasure_count: int | None = None,
    state_commitment: Mapping[str, Any] | None = None,
) -> Ns3sV3Summary:
    """Parse an `.ns3s` v3 sidecar and verify optional Law 7 expectations."""
    summary = parse_ns3s_v3(data)
    if expected_erasure_count is not None:
        if (
            isinstance(expected_erasure_count, bool)
            or not isinstance(expected_erasure_count, int)
            or expected_erasure_count < 0
        ):
            raise Ns3sError(
                "vault_invariant",
                "expected_erasure_count must be a non-negative integer",
            )
        if summary.n_revoked != expected_erasure_count:
            raise Ns3sError(
                "erasure_count_mismatch",
                f"expected erasure_count {expected_erasure_count}, got {summary.n_revoked}",
            )
    if expected_digest is not None:
        if not isinstance(expected_digest, str) or summary.tombstone_ledger_digest != expected_digest:
            raise Ns3sError(
                "tombstone_digest_mismatch",
                "tombstone_ledger_digest does not match expected digest",
            )
    if state_commitment is not None:
        verify_state_commitment_erasure(summary, state_commitment)
    return summary


def verify_ns3s_v3_file(
    path: str | Path,
    *,
    expected_digest: str | None = None,
    expected_erasure_count: int | None = None,
    state_commitment: Mapping[str, Any] | None = None,
) -> Ns3sV3Summary:
    """Read and verify an `.ns3s` v3 file against optional Law 7 expectations."""
    summary = parse_ns3s_v3_file(path)
    if expected_erasure_count is not None:
        if (
            isinstance(expected_erasure_count, bool)
            or not isinstance(expected_erasure_count, int)
            or expected_erasure_count < 0
        ):
            raise Ns3sError(
                "vault_invariant",
                "expected_erasure_count must be a non-negative integer",
            )
        if summary.n_revoked != expected_erasure_count:
            raise Ns3sError(
                "erasure_count_mismatch",
                f"expected erasure_count {expected_erasure_count}, got {summary.n_revoked}",
            )
    if expected_digest is not None:
        if not isinstance(expected_digest, str) or summary.tombstone_ledger_digest != expected_digest:
            raise Ns3sError(
                "tombstone_digest_mismatch",
                "tombstone_ledger_digest does not match expected digest",
            )
    if state_commitment is not None:
        verify_state_commitment_erasure(summary, state_commitment)
    return summary


__all__ = [
    "NS3S_MAGIC_V1",
    "NS3S_MAGIC_V2",
    "NS3S_MAGIC_V3",
    "MAX_VAULT_BYTES",
    "MAX_SIDECAR_BYTES",
    "MAX_LAYER_NAME_BYTES",
    "MIN_V2_RECORD_BYTES",
    "Ns3sError",
    "Ns3sVaultHeader",
    "Ns3sV3Summary",
    "tombstone_ledger_digest",
    "parse_ns3s_v3",
    "parse_ns3s_v3_file",
    "verify_state_commitment_erasure",
    "verify_ns3s_v3",
    "verify_ns3s_v3_file",
]
