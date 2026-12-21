#!/usr/bin/env python3
"""Offline verifier for the Predge x ERC-8004 public interoperability fixture.

Zero network calls and zero live secrets/pilot keys required.
Verifies:
  1. Predge Ed25519 attestation & envelope signatures against predge_keys.json
  2. Task-hash binding between Predge verdict content_hash and ERC-8004 request
  3. Continuity-Receipt bundle verdict (TRUSTED) via continuity_receipt.verify_bundle
  4. ERC-8004 positive (200 ACCEPT) and negative control (422 task_mismatch) responses
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from continuity_receipt import verify_bundle  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    Ed25519PublicKey = None

HERE = Path(__file__).resolve().parent


def canonical_predge_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_predge_offline(verdict: dict, keys_doc: dict) -> str:
    att = verdict["attestation"]
    kid = att["kid"]
    assert att["version"] == "predge-attest-v2", f"Unexpected version: {att['version']}"
    assert att["algorithm"] == "ed25519", f"Unexpected algorithm: {att['algorithm']}"

    key_entry = next((k for k in keys_doc["keys"] if k["kid"] == kid), None)
    assert key_entry is not None, f"Unknown kid: {kid}"
    assert key_entry.get("active") is True and key_entry.get("status") == "active"

    rebuilt = canonical_predge_json(att["payload"])
    assert rebuilt == att["canonical"], "Canonical payload mismatch"
    canon_sha256 = hashlib.sha256(att["canonical"].encode("utf-8")).hexdigest()
    assert att["content_hash"] == canon_sha256, "content_hash mismatch"

    if Ed25519PublicKey is not None:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_entry["public_key"]))
        pub.verify(bytes.fromhex(att["signature"]), f"predge-attest-v2\n{canon_sha256}".encode("utf-8"))
        env_sig_hex = att.get("envelope_signature")
        if env_sig_hex:
            env_without = {k: v for k, v in att.items() if k != "envelope_signature"}
            env_sha = hashlib.sha256(canonical_predge_json(env_without).encode("utf-8")).hexdigest()
            pub.verify(bytes.fromhex(env_sig_hex), f"predge-attest-v2\n{env_sha}".encode("utf-8"))
        print(f"ok  predge_verdict: ed25519 attestation+envelope verified offline (kid={kid})")
    else:
        print(f"ok  predge_verdict: canonical content_hash verified (install cryptography for sig verify)")
    return canon_sha256


def main() -> int:
    keys_doc = json.loads((HERE / "predge_keys.json").read_text(encoding="utf-8"))
    verdict = json.loads((HERE / "predge_verdict_vrd_0LVR6O9oUHQpKYs6hNACmMK1.json").read_text(encoding="utf-8"))
    req = json.loads((HERE / "erc8004_validate_request.json").read_text(encoding="utf-8"))
    resp_200 = json.loads((HERE / "erc8004_validate_response_200.json").read_text(encoding="utf-8"))
    resp_422 = json.loads((HERE / "erc8004_validate_response_422.json").read_text(encoding="utf-8"))

    content_hash = verify_predge_offline(verdict, keys_doc)

    expected_task_hash = f"0x{content_hash}"
    assert req["task_hash"] == expected_task_hash, f"task_hash mismatch: {req['task_hash']} != {expected_task_hash}"
    print(f"ok  task_hash bound: {req['task_hash']}")

    cr_result = verify_bundle(req["bundle"])
    assert cr_result.verdict == "TRUSTED", f"Expected TRUSTED, got {cr_result.verdict}: {cr_result.codes()}"
    print(f"ok  erc8004_validate_request.bundle: {cr_result.verdict} codes={','.join(cr_result.codes()) or '-'}")

    assert resp_200["outcome"] == 1 and resp_200["outcome_label"] == "ACCEPT"
    assert resp_200["cr_verdict"] == "TRUSTED" and resp_200["checks"]["task_bound"] is True
    assert resp_200["request_id"] == req["request_id"]
    print(f"ok  erc8004_validate_response_200: ACCEPT (task_bound=True)")

    assert resp_422["outcome"] == 0 and resp_422["outcome_label"] == "REJECT"
    assert resp_422["error"] == "task_mismatch" and resp_422["checks"]["task_bound"] is False
    print(f"ok  erc8004_validate_response_422: REJECT (error=task_mismatch)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
