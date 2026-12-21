# Example 05: Predge x ERC-8004 Round-Trip Interoperability Fixture

Public, offline-verifiable interoperability fixture binding a signed Predge
`predge-attest-v2` verdict (`vrd_0LVR6O9oUHQpKYs6hNACmMK1`) to a
`continuity-receipt` bundle and ERC-8004 validation request/response pair.

No live secrets, API keys, pilot keys, or network calls are required.

## Files

- `predge_keys.json` — Public Ed25519 keys published by `predge.io` (`predge-attest-v1`).
- `predge_verdict_vrd_0LVR6O9oUHQpKYs6hNACmMK1.json` — Signed verdict record (`delivered`, `kid=998912866a4361a5`).
- `erc8004_validate_request.json` — ERC-8004 validation request with `task_hash` bound to the Predge `content_hash`.
- `erc8004_validate_response_200.json` — Positive validation response (`outcome=1`, `ACCEPT`, `task_bound=true`).
- `erc8004_validate_response_422.json` — Negative control response (`outcome=0`, `REJECT`, `error=task_mismatch`).
- `ROUNDTRIP_SUMMARY.json` — Sanitized summary of digests and verification results.
- `verify_example.py` — Offline verifier (zero network calls).

## Run Offline Verification

```bash
python3 examples/05_predge_erc8004_roundtrip/verify_example.py
```
