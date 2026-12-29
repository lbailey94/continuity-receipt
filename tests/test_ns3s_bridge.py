"""Cross-language parity tests for the read-only `.ns3s` v3 Python bridge."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from continuity_receipt.ns3s import (
    MAX_LAYER_NAME_BYTES,
    NS3S_MAGIC_V2,
    NS3S_MAGIC_V3,
    Ns3sError,
    parse_ns3s_v3,
    parse_ns3s_v3_file,
    tombstone_ledger_digest,
    verify_ns3s_v3,
    verify_ns3s_v3_file,
    verify_state_commitment_erasure,
)

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors" / "ns3s"


def _load_manifest() -> dict:
    return json.loads((VECTORS_DIR / "manifest.json").read_text(encoding="utf-8"))


def test_golden_rust_ns3s_v3_manifest_parity() -> None:
    manifest = _load_manifest()
    assert manifest["format"] == "ns3s-v3-fixtures/1"

    for entry in manifest["fixtures"]:
        path = VECTORS_DIR / entry["file"]
        raw = path.read_bytes()

        if entry["expect_ok"]:
            summary = parse_ns3s_v3(raw)
            file_summary = parse_ns3s_v3_file(path)
            assert summary == file_summary
            assert summary.version == 3
            assert summary.byte_length == entry["byte_length"]
            assert summary.n_records == entry["n_records"]
            assert summary.n_revoked == entry["n_revoked"]
            assert [str(v) for v in summary.active_vault_ids] == entry["active_vault_ids"]
            assert [str(v) for v in summary.revoked_vault_ids] == entry["revoked_vault_ids"]
            assert summary.tombstone_ledger_digest == entry["tombstone_ledger_digest"]

            assert len(summary.active_vaults) == len(entry["active_vaults"])
            for got_vault, exp_vault in zip(summary.active_vaults, entry["active_vaults"]):
                assert str(got_vault.vault_id) == exp_vault["vault_id"]
                assert got_vault.layer_name == exp_vault["layer_name"]
                assert got_vault.d_out == exp_vault["d_out"]
                assert got_vault.d_in == exp_vault["d_in"]
                assert got_vault.rank == exp_vault["rank"]
                assert got_vault.balanced_gain == pytest.approx(exp_vault["balanced_gain"])

            # Verify Law 7 digest + state.commitment binding
            verified = verify_ns3s_v3(
                raw,
                expected_digest=entry["tombstone_ledger_digest"],
                expected_erasure_count=entry["n_revoked"],
                state_commitment={
                    "erasure_count": entry["n_revoked"],
                    "erased_ids_digest": entry["tombstone_ledger_digest"],
                },
            )
            assert verified == summary
            assert (
                verify_ns3s_v3_file(
                    path,
                    expected_digest=entry["tombstone_ledger_digest"],
                    expected_erasure_count=entry["n_revoked"],
                )
                == summary
            )
        else:
            with pytest.raises(Ns3sError) as exc_info:
                parse_ns3s_v3(raw)
            assert exc_info.value.code == entry["expected_error_code"]


def test_ns3s_v3_tombstone_digest_mismatch_and_commitment_failures() -> None:
    manifest = _load_manifest()
    active_entry = next(
        f for f in manifest["fixtures"] if f["file"] == "valid_active_and_tombstones.ns3s"
    )
    raw = (VECTORS_DIR / active_entry["file"]).read_bytes()
    summary = parse_ns3s_v3(raw)

    bad_digest = "sha256:" + ("0" * 64)
    with pytest.raises(Ns3sError, match="tombstone_digest_mismatch"):
        verify_ns3s_v3(raw, expected_digest=bad_digest)

    with pytest.raises(Ns3sError, match="erasure_count_mismatch"):
        verify_ns3s_v3(raw, expected_erasure_count=99)

    with pytest.raises(Ns3sError, match="tombstone_digest_mismatch"):
        verify_state_commitment_erasure(
            summary,
            {
                "erasure_count": active_entry["n_revoked"],
                "erased_ids_digest": bad_digest,
            },
        )

    with pytest.raises(Ns3sError, match="erasure_count_mismatch"):
        verify_state_commitment_erasure(
            summary,
            {
                "erasure_count": active_entry["n_revoked"] + 1,
                "erased_ids_digest": active_entry["tombstone_ledger_digest"],
            },
        )

    with pytest.raises(Ns3sError, match="vault_invariant"):
        verify_state_commitment_erasure(
            summary,
            {
                "erasure_count": True,
                "erased_ids_digest": active_entry["tombstone_ledger_digest"],
            },
        )


def test_ns3s_v3_bounds_and_hostile_inputs() -> None:
    # Empty input
    with pytest.raises(Ns3sError, match="unexpected_eof"):
        parse_ns3s_v3(b"")

    # Huge n_revoked header -> fails closed without allocating
    huge_revoked = NS3S_MAGIC_V3 + struct.pack("<II", 0, 0xFFFF_FFFF)
    with pytest.raises(Ns3sError, match="unexpected_eof"):
        parse_ns3s_v3(huge_revoked)

    # Huge n_records header -> fails closed without allocating
    huge_records = NS3S_MAGIC_V3 + struct.pack("<II", 0xFFFF_FFFF, 0)
    with pytest.raises(Ns3sError, match="unexpected_eof"):
        parse_ns3s_v3(huge_records)

    # Non-finite balanced_gain (NaN) -> fails closed
    layer = b"blk0"
    nan_vault = (
        NS3S_MAGIC_V3
        + struct.pack("<II", 1, 0)
        + struct.pack("<QI", 7, len(layer))
        + layer
        + struct.pack("<III", 2, 2, 0)
        + struct.pack("<f", float("nan"))
    )
    with pytest.raises(Ns3sError, match="non_finite_scale"):
        parse_ns3s_v3(nan_vault)

    # Layer name > MAX_LAYER_NAME_BYTES
    oversize_name = (
        NS3S_MAGIC_V3
        + struct.pack("<II", 1, 0)
        + struct.pack("<QI", 7, MAX_LAYER_NAME_BYTES + 1)
        + b"a" * 32
    )
    with pytest.raises(Ns3sError, match="invalid_dimension"):
        parse_ns3s_v3(oversize_name)

    # Wrong magic (v2)
    with pytest.raises(Ns3sError, match="invalid_magic"):
        parse_ns3s_v3(NS3S_MAGIC_V2 + struct.pack("<I", 0))

    # Tombstone digest rejects unsorted / negative / bool
    with pytest.raises(Ns3sError, match="vault_invariant"):
        tombstone_ledger_digest([5, 1])
    with pytest.raises(Ns3sError, match="invalid_revoked_id"):
        tombstone_ledger_digest([-1])
    with pytest.raises(Ns3sError, match="invalid_revoked_id"):
        tombstone_ledger_digest([True])  # type: ignore[list-item]
