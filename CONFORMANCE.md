# Verifier conformance and capability disclosure

Machine-readable companion:
[`verifier-capabilities.json`](verifier-capabilities.json). This page
explains what the reference implementation checks, what its verdicts mean,
and what it deliberately does not do. It is an implementation disclosure, not
a spec: `SPEC.md` is normative. For the rule-by-rule audit surface — every
normative requirement mapped to a check in both implementations and to its
vectors — see [`CONFORMANCE_TABLE.md`](CONFORMANCE_TABLE.md).

## Supported spec versions

`continuity-receipt/0.1` through `continuity-receipt/0.5` (0.5 published
2026-09-30; tooling 0.5.1). `continuity-receipt/0.6` is accepted as an
experimental development candidate, not a published spec
(`schema/continuity-receipt-0.6.schema.json`, `CONFORMANCE_TABLE.md` §G). Unknown versions are refused (`version_unsupported`)
rather than guessed at. Each receipt carries its own `spec` and is verified
under that version's rules; mixed-version bundles are legal (SPEC §10).

## Checks, in deterministic 15-stage order (exhaustive audit mode vs `--fail-fast`)

Both reference verifiers (`continuity_receipt/verify.py` and `rust/src/verify.rs`)
execute the following **15 stages** in fixed sequence. In default exhaustive
audit mode (`fail_fast=false`), every stage runs and appends failures to
`errors[]` in deterministic stage/index order (`expected_codes`). In
`--fail-fast` mode (`fail_fast=true`), verification aborts on the first fatal
error (`len(errors) == 1`, equal to `primary_code` / `expected_code`), records
`summary["fail_fast"] = true`, populates parseable summary fields, and returns
`UNTRUSTED`.

1. **Envelope preflight & input limits** (and `eval_time` RFC 3339 UTC
   validation when `--eval-time` is supplied) — bundle object check, nesting
   depth `<= 64`, bundle `spec` support, non-empty `receipts`, receipt count
   `<= 10,000` (CLI also enforces strict JSON duplicate-member checks and
   `<= 8 MiB`).
2. **Whole-shape validation** — receipt/body/issuer/disclosure_map/chain_head
   objects, `anchors` list & entries, `revocations` list & entries.
3. **Per-receipt validation loop** (index `0..N-1`) — per-receipt `spec`,
   `task_id`, `type` + spec gate (emits `unknown_type` and skips digest/sig,
   triggering `chain_break` on the next receipt), required & 0.5/0.6 body
   checks, `issued_at` RFC 3339 UTC (plus `after_eval_time:<receipt_id>` when
   `issued_at > eval_time`), `seq`/`prev`/canonical digest, and Ed25519 issuer
   signature.
4. **Cross-record consistency** — `session.pass.created` present, decision
   policy version == pass policy version, settlement `<= spend_cap`, delivery
   before gated settlement, and `task.termination` present.
5. **Agreement binding** — 0.3 `offer_ref` resolution, `offer_id`/`terms_hash`
   equality, `valid_until` expiry; 0.4+ `offeree` signer/offer checks,
   accept-after-offer chronology, bound `agreement_ref` resolution,
   chronology, and issuer; completeness (`agreement_unreferenced`,
   `missing_agreement_ref` -> `PROVISIONAL`).
6. **Authority binding (0.6)** — `authority_ref` resolution, effective-time
   chronology, signer == `grant.agent`, `expires_at` window, unreferenced grants
   (`authority_unreferenced` -> `PROVISIONAL`).
7. **Redactions and erasure** — required fields may not be redacted
   (`redacted_required`); disclosed commitments checked (`commit_mismatch`);
   undisclosed redactions are `PROVISIONAL`; `erased: true` payloads are
   `INSUFFICIENT_EVIDENCE`.
8. **Counterparty attestations** — Ed25519 over `attestation_view` (`bad_attestation`);
   per-receipt results recorded in `summary.attestations`.
9. **Provenance form** — `observed_sources_hash` form (`sha256:` or
   `merkle-sha256:`).
10. **Revocations** — bundle statements plus external lists (0.3 tooling;
    `--revocations`), merged and deduplicated; all statement signatures
    verified fail-closed (`bad_revocation`); under `--eval-time`, filtered to
    `revoked_at <= eval_time` (recording `revocations_applied` and
    `revocations_total` in `summary.evaluation`); a receipt issued at or after
    an applied revocation fails `key_revoked`.
11. **Anchors** — digest binding and declared type only (`anchor_invalid`, or
    `anchor_missing` under `--require-anchor`). Proof verification is the
    companion tool's job (`continuity-receipt-anchor`).
12. **Chain head (0.6)** — optional bundle-level `chain_head` sequence,
    receipt ID, and digest commitment (`head_mismatch`), plus optional
    `anchored` validation (`head_anchor_invalid` / `head_anchor_missing`).
13. **Negative scope & contradiction gating (0.6; pre-wired for 0.7 candidate)** — optional
    `body.negative_scope` (`unchecked[]`, `claims[]`). Rejects
    `unchecked` entries asserting verified statuses or `claims` marked
    `verified` that contradict `unchecked` (`claim_contradiction`, evaluated
    across all issuers fail-closed). Requires `proof_ref` to resolve to an
    `anchors[].hash` entry with non-empty `anchor` metadata or a **distinct**
    signature-verified receipt digest (self-backing rejected unless anchored;
    `unbacked_verification_claim`). Records valid `unchecked` items in
    `summary.unobservable_claims`. Structural resolution only — cryptographic
    anchor proof verification lives in `anchor.py` / `scitt_cose.py` /
    `verification.py` / `pacmi.py`. `continuity-receipt/0.7` is not yet in
    `SUPPORTED_SPECS`.
14. **Cross-layer anchors (0.6; pre-wired for 0.7 candidate)** — optional `cross_layer_anchors[]` on
    bundle or receipt `body` (`anchor_invalid` on malformed entries).
    `binding_mode == "declared_only"` records `summary.unobservable_anchors`
    (and `cross_layer_anchor_unverified:<layer>:<ref>` under
    `--require-anchor`); `proof_attached` / `verifier_receipt_bound` require a
    resolving `proof_ref` (same non-self-backing rule for receipt-level
    entries; `unbacked_verification_claim`).
15. **Causal relations (0.6; pre-wired for 0.7 candidate)** — optional `body.causal_relations[]`
    (`malformed` on invalid shape). Emits `relation_unknown:<ref>`
    (`INSUFFICIENT_EVIDENCE`) when `relation == "unknown"` or when a
    `parent`/`supersedes` ref is absent from prior receipt digests.

### Snapshot replay (`--eval-time`) and multi-code vectors

- **`--eval-time <RFC3339-UTC>`:** validates `eval_time` (`malformed` if
  invalid), records `summary["evaluation"] = {"eval_time": eval_time}` (plus
  `revocations_applied` and `revocations_total` when revocations are checked),
  filters verified revocation statements to `revoked_at <= eval_time` while
  still verifying all statement signatures fail-closed, and appends
  `after_eval_time:<receipt_id>` to `insufficient_reasons` for any receipt
  issued after `eval_time`.
- **Manifest error expectations:** `vectors/manifest*.json` retain
  `expected_code` and carry `primary_code` (equal to `expected_code`) and
  `expected_codes` (the exact ordered multiset emitted in exhaustive mode; `[]`
  for non-`UNTRUSTED`). Seven corpus vectors emit multiple ordered codes:
  `03_tampered_body` (`bad_signature`, `chain_break`),
  `14a_revoked_key` (`key_revoked` x4),
  `17b_offeree_mismatch` (`offeree_mismatch`, `agreement_issuer_mismatch`),
  `22f_legacy_state_type` (`unknown_type`, `chain_break`),
  `24c_authority_before_grant` (`authority_before_grant` x2),
  `24e_authority_agent_mismatch` (`authority_agent_mismatch` x2), and
  `24g_legacy_authority_type` (`unknown_type`, `chain_break`).

## Verification receipts (companion, version 1)

`continuity_receipt.verification` verifies the signed records the hosted
service (and any other verifier) issues about a verification run — see
`VERIFICATION_RECEIPTS.md` for the wire format and semantics. A receipt
records the **full result** (verdict, errors, provisional/insufficient
reasons, summary), not just the verdict. Checks: document shape,
`kind`/`version`, verdict enum, RFC 3339 `verified_at`, `sha256:` digest
shape, `error_codes`/`errors`/reason-list/summary shapes, `error_codes`
consistency with `errors`, verdict consistency with the reason lists
(`verdict_mismatch`), `sig.key == issuer` + Ed25519 signature over the
canonical view minus `sig`; optional bundle digest match
(`bundle_digest_mismatch`); optional issuer-revocation check (`key_revoked`,
statements in the bundle shape). CLI: `continuity-receipt-verify-receipt`
(`--digest` prints the receipt digest for anchoring); vectors:
`vectors/verification/` (21 cases).
A valid receipt proves that a signer made an internally consistent, signed
statement about a bundle digest at a time — it does **not** recompute the
verification result. To check a recorded result, re-run the bundle verifier
over the bundle and compare (`VERIFICATION_RECEIPTS.md` §What it proves).

## Conformance referee (hosted service)

`POST /conformance` on the hosted API grades a verifier's outputs over the
pinned corpus and returns a signed **conformance report**
(`kind: continuity-receipt-conformance`, version 1). Submissions carry
implementation metadata plus per-vector outputs — bundles
(`{verdict, codes}`) and verification receipts (`{valid, errors}`) — and are
built with `tools/conformance_submit.py` (`--python`, `--rust-bin`, or
`--js`); the referee never executes submitted code. The report binds the submission and the corpus manifests by
digest, records per-corpus matches/mismatches, and carries a verdict
(`CONFORMANT` / `PARTIAL` / `NONCONFORMANT`) signed by the service's
`did:key` (canonical view minus `sig`, the same rule as verification
receipts). Verify a report with
`python3 tools/conformance_submit.py --verify-report report.json`; endpoint
contract in the service docs (`api.whitemagic.dev/docs`).

## Verdicts

| Verdict | Meaning |
|---|---|
| `TRUSTED` | every check passed |
| `PROVISIONAL` | structure intact; optional evidence missing (`anchor_missing`, `redacted_without_disclosure:<path>`) |
| `INSUFFICIENT_EVIDENCE` | cannot verify (e.g. `erased_content:<path>`); not the same as false |
| `UNTRUSTED` | a checked claim failed (bad signature, chain break, cap exceeded, revocation, missing termination) |

## Error codes

**Bundle verification:** `malformed`, `unknown_type`, `bad_signature`,
`chain_break`, `task_mismatch`, `policy_mismatch`, `cap_exceeded`,
`delivery_before_settlement`, `missing_termination`, `anchor_invalid`,
`head_mismatch`, `head_anchor_invalid`, `redacted_required`,
`commit_mismatch`, `version_unsupported`,
`bad_attestation`, `bad_revocation`, `key_revoked`, `provenance_invalid`,
`offer_mismatch`, `offer_expired`, `offeree_mismatch`, `accept_before_offer`,
`agreement_before_accept`, `agreement_issuer_mismatch`, `too_many_receipts`,
`nesting_too_deep`, `bundle_too_large`. The 0.6 candidate adds
`authority_before_grant`, `authority_agent_mismatch`, `authority_expired`,
`head_mismatch`, `head_anchor_invalid`, `claim_contradiction`, and
`unbacked_verification_claim`.

**PROVISIONAL reasons (bundle):** `anchor_missing`,
`redacted_without_disclosure:<path>`, `agreement_unreferenced:<path>`,
`missing_agreement_ref:<path>`. The 0.6 candidate adds
`authority_unreferenced:<path>`, `head_anchor_missing`, and
`cross_layer_anchor_unverified:<layer>:<ref>`.
**INSUFFICIENT_EVIDENCE reasons (bundle):** `erased_content:<path>`,
`missing_offer:<receipt_id>`, `missing_agreement:<receipt_id>`,
`after_eval_time:<receipt_id>` (under `--eval-time`). The 0.6
candidate adds `missing_authority:<receipt_id>` and `relation_unknown:<ref>`.

**Revocation lists (CLI):** `bad_revocations_document`,
`revocations_unreachable`, `revocations_insecure_url`,
`revocations_too_large`.

**Anchor tool:** statuses `verified` / `unverified` / `mismatch` / `invalid`
with codes including `anchor_verified`, `anchor_unverified`,
`anchor_pending`, `header_mismatch`, `digest_mismatch`,
`anchor_binding_mismatch`, `unsupported_op`; the full list is in the
`continuity_receipt/anchor.py` docstring.

**Verification receipts:** `not_an_object`, `bad_kind`, `bad_version`,
`bad_verdict`, `bad_verified_at`, `bad_bundle_digest`, `bad_error_codes`,
`bad_errors`, `bad_provisional_reasons`, `bad_insufficient_reasons`,
`bad_summary`, `error_codes_mismatch`, `verdict_mismatch`,
`bad_signature_shape`, `bad_signature`, `bundle_digest_mismatch`,
`key_revoked`.

## Reproduce

```bash
python3 -m unittest discover -s tests -v          # unit + real-fixture tests
python3 tools/differential_vectors.py             # Python vs Rust over all bundle vectors
python3 tools/differential_verification_receipts.py  # Python vs Rust over all receipt vectors
python3 tools/hostile_input_probe.py --require-parity  # structured outcomes + parity
cargo test --manifest-path rust/Cargo.toml        # Rust second implementation
```

CI runs these (plus the disclosure and anchor differentials);
`vectors/manifest.json` pins the conformance verdicts,
`vectors/verification/manifest.json` pins the verification-receipt cases,
`vectors/anchor/` pins the anchor tool against real OpenTimestamps proofs, and
`CONFORMANCE_TABLE.md` maps every rule to its checks and vectors.

## Out of scope — do not infer

- **Issuer honesty.** Receipts attest what was recorded, not that the record
  is true.
- **Proof-of-work / header-chain validation** for anchors (headers are
  supplied inputs).
- **Revocation-list freshness.** A mirror can withhold a statement; polling
  cadence and multiple mirrors bound that, cryptography does not
  (`THREAT_MODEL.md` #7, `continuity_receipt/revocations.py`).
- CBOR encoding, HMAC commitments, succession multi-signatures, global
  revocation roots — see `SPEC.md` §11 (`Deferred`).
