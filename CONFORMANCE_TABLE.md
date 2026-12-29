# Conformance table — normative rule → implementation → vectors

**Status:** `continuity-receipt/0.5` (published 2026-09-30; Python tooling 0.5.2, Rust 0.5.1).
This table is the audit surface: every normative rule maps to a check in both
implementations and to vectors that exercise it. Sections A–C cover the
envelope, cross-record, agreement, and companion rules shared by the published
specs `0.1`–`0.5`; section F covers the 0.5-specific vocabulary. Section G
tracks the `0.6` development candidate (experimental, not a published spec).
Section H maps Python-only local receiver tests, not CPR wire conformance.
Where a rule is deliberately not enforced, the row says so and why. The
published `vectors/manifest.json` remains the frozen 40-case corpus used by
the hosted conformance referee.
**Companion documents:** `SPEC.md` (normative), `CONFORMANCE.md`
(prose disclosure), `verifier-capabilities.json` (machine-readable),
`THREAT_MODEL.md` (what receipts do and do not prove).

Columns: **Rule** (spec section) · **Specs** · **Python** check
(`continuity_receipt/`) · **Rust** check (`rust/src/`) · **+ vector** ·
**− vector** · **Notes**.

Unit-test names refer to `tests/` (Python); `tools/hostile_input_probe.py`
generates the malformed-input corpus in both implementations.

## A. Envelope, chain, and signatures

| Rule | Specs | Python | Rust | + vector | − vector | Notes |
|---|---|---|---|---|---|---|
| Supported spec versions; unknown refused (`version_unsupported`) | 0.1–0.5 | `verify_bundle` | `verify_bundle` | 01 | unit `test_unsupported_spec_refused` | no published negative vector |
| Whole-shape pass: non-empty receipts; receipt/body/issuer objects; anchors/revocations/disclosure-map shapes | 0.1–0.5 | `_check_shape` | `check_shape` | 01 | probe `repro.*`, boundary cases | runs before semantic checks |
| Canonical bytes reconstructable; floats rejected | 0.1–0.5 | `_try_digest`, `canon` | `receipt_digest`, `canon` | 01 | unit `test_float_rejected`, `test_non_canonical_float_is_structured` | |
| `issued_at` RFC 3339 UTC; 1–3 ms digits from 0.2 | 0.1–0.5 | `records.validate_timestamp` | `validate_timestamp` | 01, 12 | probe mutations | no dedicated negative vector |
| Chain: `seq` contiguous from 0; `prev` = previous receipt digest | 0.1–0.5 | `verify_bundle` (chain block) | `verify_bundle` | 01 | 03, unit `test_chain_link_tamper_detected` | 03 reports `bad_signature` + `chain_break` |
| Ed25519 over canonical view minus `sig`; `did:key` resolution | 0.1–0.5 | `verify_bundle` (sig block) | `verify_bundle` | 01 | 03 | |
| Input boundaries: ≤10,000 receipts; nesting ≤64; ≤8 MiB (CLI) | 0.1–0.5 | `verify_bundle`, `main` | `verify_bundle`, CLI | 01 | probe `boundary.*`; unit `test_oversized_file_is_structured` | limits are refusal guards, not verdicts about the task |
| Mixed-version bundles: bundle `spec` names the envelope; each receipt verified under its own spec; members a version does not define are ignored | 0.1–0.5 | `verify_bundle` (per-receipt gates) | `verify_bundle` | 18 | — | deliberate: published 0.1–0.4 bundles keep their old judgement |
| Deterministic 15-stage `errors[]` ordering (`expected_codes` ordered multiset) vs `--fail-fast` (`primary_code` / `expected_code`) | 0.1–0.6 | `verify_bundle(..., fail_fast=...)` | `verify_bundle_with_options` | 01 | 7 multi-code vectors (`03`, `14a` x4, `17b`, `22f`, `24c` x2, `24e` x2, `24g`) | exhaustive mode omits `summary.fail_fast`; `fail_fast=true` sets `summary.fail_fast=true` and stops on `errors[0]` |
| Snapshot replay (`--eval-time <RFC3339-UTC>`): validate timestamp, filter `revoked_at <= eval_time` (all signatures checked fail-closed), `issued_at > eval_time` → `after_eval_time:<rid>` | 0.1–0.6 | `verify_bundle(..., eval_time=...)` | `verify_bundle_with_options` | `test_wd3_audit_and_phi.py` | `wd3_parity.rs` | records `summary.evaluation` (`eval_time`, plus `revocations_applied` / `revocations_total` when revocations checked) |

## B. Cross-record and evidence rules

| Rule | Specs | Python | Rust | + vector | − vector | Notes |
|---|---|---|---|---|---|---|
| `session.pass.created` present; decision policy version equals pass policy | 0.1–0.5 | `_check_cross_record` | `check_cross_record` | 01 | 19 | |
| Settlement ≤ spend cap when the pass sets one | 0.1–0.5 | `_check_cross_record` | `check_cross_record` | 02 | 05 | |
| Gated settlement follows a delivery attestation | 0.1–0.5 | `_check_cross_record` | `check_cross_record` | 02 | 06 | |
| `task.termination` present | 0.1–0.5 | `_check_cross_record` | `check_cross_record` | 01 | 04 | |
| Provenance form `sha256:` / `merkle-sha256:` | 0.2–0.5 | `_check_provenance` | `check_provenance` | 15 | 15b | |
| Counterparty attestation signing rule; absence reported, not penalized | 0.2–0.5 | `_check_attestations` | `check_attestations` | 13 | 13b | |
| Revocation statements self-signed; `revoked_at <= issued_at` → `key_revoked`; invalid statements fail closed | 0.2–0.5 | `_check_revocations` | `check_revocations` | 14b | 14a, unit `test_forged_statement_fails_closed` | external lists are 0.3 tooling (`continuity_receipt/revocations.py`, `verifier-capabilities.json`) |
| Anchor digest binding; type enum when metadata present | 0.1–0.5 (enum 0.2+) | `_check_anchors` | `check_anchors` | 10b (`--require-anchor`), 01 | 10a, 10c | proof verification is the companion tool, not the verifier |
| Redaction/erasure semantics; required fields may not be redacted; commitment match | 0.1–0.5 | `_check_redactions` | `check_redactions` | 08 | 07 (PROVISIONAL), 09 (INSUFFICIENT), 20 (`redacted_required`), 21 (`commit_mismatch`) | |

## C. Agreements (offer → accept)

| Rule | Specs | Python | Rust | + vector | − vector | Notes |
|---|---|---|---|---|---|---|
| `offer_ref` resolves to a present offer (digest) | 0.3–0.5 | `_check_accept` | `check_accept` | 16 | 16d (`missing_offer` → INSUFFICIENT) | |
| `offer_id` and `terms_hash` equal the offer's | 0.3–0.5 | `_check_accept` | `check_accept` | 16 | 16b | |
| Accept `issued_at` ≤ offer `valid_until` | 0.3–0.5 | `_check_accept` | `check_accept` | 16 | 16c | |
| Redacted offer terms: undisclosed → PROVISIONAL; disclosed → TRUSTED | 0.3–0.5 | `_check_redactions`, `_check_accept` | `check_redactions`, `check_accept` | 16f | 16e | |
| 0.4 accept `offeree` present, equals its issuer and the offer's `offeree` | 0.4–0.5 | `_check_accept` | `check_accept` | 17 | 17b, 17c | `offeree` is a required field in 0.4 and later envelopes |
| 0.4 accept follows the offer | 0.4–0.5 | `_check_accept` | `check_accept` | 17 | 17d | |
| 0.4 bound `agreement_ref` resolves to a present accept | 0.4–0.5 | `_check_agreements` | `check_agreements` | 17 | 17g (`missing_agreement` → INSUFFICIENT) | gated on the bound record's own spec |
| 0.4 bound record follows the accept | 0.4–0.5 | `_check_agreements` | `check_agreements` | 17 | 17e | |
| 0.4 bound record issued by the offeree | 0.4–0.5 | `_check_agreements` | `check_agreements` | 17 | 17f | |
| 0.4 offeree stages after the accept carry the ref (`missing_agreement_ref` → PROVISIONAL) | 0.4–0.5 | `_check_agreement_completeness` | `check_agreement_completeness` | 17 | 17i | |
| 0.4 unreferenced accept (`agreement_unreferenced` → PROVISIONAL) | 0.4–0.5 | `_check_agreement_completeness` | `check_agreement_completeness` | 17 | 17h | |
| Duplicate `offer_id`s disambiguated by digest | 0.3–0.5 | `_check_accept` | `check_accept` | 17j | — | |

## D. Verification receipts (companion, version 1)

| Rule | Version | Python | Rust | + vector | − vector | Notes |
|---|---|---|---|---|---|---|
| Document shape: kind, version, verdict enum, `verified_at`, digest shape, errors/reasons/summary shapes | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/01 | verification/05–11, verification/14, verification/19, verification/20 | |
| Offline consistency: `error_codes` equals `errors`; verdict equals the class implied by the lists | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/01, 15, 16 | verification/17, 18 | checkable without the bundle |
| Signature: `sig.key` equals `issuer`; Ed25519 over canonical view minus `sig` | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/01 | verification/02, 09, 10 | |
| Bundle digest match when a bundle is supplied | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/01 | verification/04 | |
| Issuer-revocation check is opt-in input | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/21 (statement after `verified_at`), unit `test_revocation_check_is_opt_in` | verification/12 (`key_revoked`) | bundle-level positive: 14b; receipt-level positive: verification/21 |
| Unknown members are inside the signed bytes and ignored | v1 | `verify_verification_receipt` | `verify_verification_receipt` | verification/13 | — | |

## E. Deliberate non-enforcement — do not infer

| Not checked | Where documented | Why |
|---|---|---|
| **Issuer honesty / that the recorded event happened.** A valid signature proves a key signed the recorded claims — not that the work occurred, the sandbox enforced its limits, or termination happened outside the issuer's report. `TRUSTED` means "passes this format's checks under the supplied trust and revocation policy". | `THREAT_MODEL.md` #2–#3, README | No format can ground its own issuer; grounding comes from counterparty attestations, anchors, and external evidence |
| Nested field validation beyond required keys — the verifier checks required-field presence and the rules in this table; the JSON Schemas (published per version) are validated over the vector corpus in CI | `CONFORMANCE.md`, schema files | Verifier scope is the format's rules, not full schema validation of every nested value |
| Identifier form for opaque labels (`agent_id`, `counterparty.id`, succession authorities, `offer_id`) | `SPEC.md` §3, issue #5 | Labels in practice hold free-form subjects; enforcing a URN/DID form would invalidate real records |
| Quota enforcement | `SPEC.md` §4.1 (zero = not enforced) | Quotas are policy inputs recorded in the pass, not verifier-enforced limits |
| Proof-of-work / header-chain validation for anchors | `ANCHORING.md` | Headers are caller-supplied inputs; the companion tool checks proof structure and merkle-root equality only |
| Revocation-list freshness (a mirror can withhold a statement) | `THREAT_MODEL.md` #7, `SPEC.md` §11 | Cryptography cannot detect withholding; polling cadence and multiple mirrors bound it |
| CBOR profile, HMAC commitments/domain separation, succession multi-signatures, global revocation roots | `SPEC.md` §11 | Deferred with published reasons; adopt with a demonstrated need |
| Verification-receipt result correctness — a receipt records a verifier's result; it does not recompute it | `VERIFICATION_RECEIPTS.md` | Re-run the bundle verifier to check a recorded result; the receipt is evidence about the verification run |

## Reproduce

```bash
python3 -m unittest discover -s tests -v            # unit + vector + schema suites
python3 tools/differential_vectors.py               # Python vs Rust, all bundle vectors
python3 tools/differential_verification_receipts.py # Python vs Rust, all receipt vectors
python3 tools/hostile_input_probe.py --require-parity  # structured outcomes + parity
cargo test --manifest-path rust/Cargo.toml          # second implementation
```

## F. Spec 0.5 vocabulary (published 2026-09-30)

| Rule | Python | Rust | Positive | Negative | Limit |
|---|---|---|---|---|---|
| Local pass class is an allowed 0.5 value; unknown classes fail | `_check_05_body` | `check_05_body` | 22 | 22b | A local label is an issuer claim, not enforcement proof. |
| No OS sandbox may be disclosed as `none`; unknown classes fail | `_check_05_body` | `check_05_body` | 22 | 22c | Actual confinement is not observed by the verifier. |
| State commitment requires labels, count 0..2^53−1, SHA-256 head, optional Merkle root | `_check_05_body` | `check_05_body` | 22, 22n, 22s | 22d, 22e, 22g, 22m, 22r | JSON integer range follows interoperable exact-number limits; the referenced state, count, head, and root are not recomputed. `scope` is a label only and `state_kind` discriminates profiles (D2/D3, 2026-09-28). |
| Raw CLI JSON rejects duplicate object member names at every nesting depth | `strict_json.loads` in bundle and verification-receipt CLIs | `strict_json::from_str` in bundle and verification-receipt CLIs | ordinary unique-member inputs | Python and Rust CLI parser regression tests | Applies across supported specs and verification receipt v1; already-parsed programmatic objects cannot recover duplicates discarded upstream. |
| `state.commitment` is only a 0.5 receipt type | `verify_bundle` | `verify_bundle` | 22 | 22f | Bundle envelopes may still mix earlier receipt specs. |
| Agreement binding remains active on 0.5 receipts | `_check_agreements` | `check_agreements` | 23 | 23b (`missing_agreement_ref` → PROVISIONAL) | 23 carries the accepted agreement through decision and execution; 23b omits the execution reference. |

The 0.5 corpus is `vectors/manifest-0.5.json` (21 vectors). The published
`vectors/manifest.json` remains 40 cases for the hosted conformance referee.

## G. Spec 0.6 development candidate — `chain_head`, truthful observability, and contradiction gating

| Rule | Python | Rust | Positive | Negative | Limit |
|---|---|---|---|---|---|
| Optional bundle-level `chain_head` must match the final receipt (`seq`, `receipt_id`, canonical digest) | `_check_chain_head` | `check_chain_head` | 25a | 25b, 25c | Absence is not an error; an unanchored head is unsigned metadata, not evidence. |
| `chain_head.anchored` reuses the anchor type vocabulary and requires a `proof_ref` | `_check_chain_head` | `check_chain_head` | 25f | 25e | Proof verification is the companion tool's job. |
| `--require-anchor` with a head present but unanchored adds `head_anchor_missing` (PROVISIONAL) | `_check_chain_head` | `check_chain_head` | 25d | — | Anchoring the head is recommended, not required, in the base spec. |
| Whole-shape pass rejects a non-object `chain_head` as `malformed` | `_check_shape` | `check_shape` | 25a | unit test (`test_head_shape_refused`) | — |
| `negative_scope` (`unchecked[]`, `claims[]`): contradiction refusal (`claim_contradiction`), `proof_ref` backing (`unbacked_verification_claim`), and `summary.unobservable_claims` | `_check_negative_scope` | `check_negative_scope` | unit (`test_negative_scope_unchecked_status_verified_refused_and_summary_recorded`) | 27a, 27b | Also enforced in TypeScript (`checkNegativeScope`); valid `unchecked` items populate sorted `summary.unobservable_claims`. Cross-issuer fail-closed; self-backing rejected unless anchored. Structural reference resolution only. |
| `cross_layer_anchors`: `declared_only` emits `summary.unobservable_anchors` (and `cross_layer_anchor_unverified:<layer>:<ref>` under `--require-anchor`); bound modes require resolving `proof_ref` | `_check_cross_layer_anchors` | `check_cross_layer_anchors` | 27c | unit (`test_cross_layer_proof_attached_and_invalid_shapes`) | Also enforced in TypeScript (`checkCrossLayerAnchors`); self-backing rejected on receipt-level entries unless anchored. |
| `causal_relations`: `"unknown"` or unresolved `parent`/`supersedes` ref emits `relation_unknown:<ref>` (`INSUFFICIENT_EVIDENCE`) | `_check_causal_relations` | `check_causal_relations` | unit (`test_causal_relations_future_ref_is_insufficient`) | 27d | Also enforced in TypeScript (`checkCausalRelations`); never falls through to `TRUSTED`. |
| PACMI truthful T09/T10 & Law 7 `.ns3s` tombstone digest binding (`tombstone_ledger_digest`, `verify_state_commitment_erasure`, `encode_ns3s_v3`) | `pacmi.evaluate_pacmi` | `StiefelVaultLedger::verify_state_commitment_erasure` | `tests/test_pacmi.py` | `rust/tests/stiefel_ns3s.rs` | In-bundle off-store declarations emit `UNOBSERVABLE` / `unobservable` unless backed by verified SCITT, OTS, or signed verification receipt proof. `NS3S` v3 persists sorted `revoked_ids` (v2 omits tombstones). |

## H. Python experimental local receiver (implementation behavior only)

| Behavior | Python | Rust | Positive | Negative | Limit |
|---|---|---|---|---|---|
| `file-snapshot-v1` manifest uses sorted NFC paths, exact byte sizes, and SHA-256 digests | `memory_snapshot.build_manifest` | — | `vectors/receiver-file-snapshot-v1.json` | duplicate normalized path, parent traversal in the same fixture | Python local receiver helper only; not CPR wire conformance |
| Publication stays within bounded descriptor use and recovers only uncommitted staging/orphan generations | `receiver_store.ReceiverStore.publish` | — | `tests/test_receiver_store.py` | injected failures before commit; retained committed generations | POSIX descriptor-relative I/O and Linux `renameat2`; prior committed generations are retained |

## I. Spec 0.7 development candidate — SCITT RFC 9943 & PQ algorithm-ID agility

Standards baseline: **IETF SCITT Architecture (RFC 9943, June 2026)**, **COSE
Receipts (RFC 9942)**, and **ML-DSA in JOSE/COSE (RFC 9964 / FIPS 204)**.
Schemas `0.2`–`0.6` and frozen vectors remain immutable. `continuity-receipt/0.7`
is currently schema-only and is not yet activated in `SUPPORTED_SPECS` in the
Python, Rust, or TypeScript bundle verifiers (stages 13–15 are pre-wired).

| Rule | Python | Rust | TypeScript | Notes |
|---|---|---|---|---|
| `schema/continuity-receipt-0.7.schema.json`: `sig.alg` enum (`ed25519`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`), optional `sigs[]`, `sha256:`/`sha384:`/`sha512:` & `merkle-sha*:` patterns, `"scitt"` anchor type | `tests/test_pq_agility.py` | — | — | Draft 2020-12 schema; zero changes to `0.2`–`0.6` |
| Signature algorithm registry & COSE `alg` mapping (`ed25519`→`-8`/`-19`, `ml-dsa-44`→`-48`, `ml-dsa-65`→`-49`, `ml-dsa-87`→`-50`) with distinct not-enabled vs unknown dispatch errors | `keys.SUPPORTED_SIG_ALGS`, `keys.verify_with_alg` | `didkey::SUPPORTED_SIG_ALGS`, `didkey::verify_with_alg` | `SUPPORTED_SIG_ALGS`, `verifyWithAlg` | Default offline builds enable `ed25519` only; PQ algorithms fail explicitly as registered-but-not-enabled |
| Digest agility helpers (`sha256:`, `sha384:`, `sha512:`) | `canon.sha384_prefixed`, `canon.sha512_prefixed`, `canon.hash_prefixed` | `canon::sha384_prefixed`, `canon::sha512_prefixed`, `canon::hash_prefixed` | `sha384Prefixed`, `sha512Prefixed`, `hashPrefixed` | Zero new external dependencies (`hashlib` / `sha2` / WebCrypto) |
| Deterministic CBOR / `COSE_Sign1` (`#6.18`) sidecar, RFC 9942 `vdp` Merkle inclusion proof verifier, `"scitt"` anchor type | `scitt_cose.py`, `pacmi.py` | `rust/src/scitt.rs` | `js/src/scitt.ts` | `vectors/scitt/` (6 vectors, mirrored to `rust/fixtures/vectors/scitt/`); zero new mandatory deps |
| Pluggable ML-DSA-87 (COSE alg `-50` / FIPS 204 / RFC 9964) signer/verifier adapter, strict byte-length checks (`pk=2592B`, `sig=4627B`, `seed=32B`), SHA-384 AKP `kid` binding, hybrid/co-sign `sigs[]` metadata readiness | `mldsa87.py`, `scitt_cose.py` | `rust/src/mldsa87.rs`, `rust/src/scitt.rs` | `js/src/mldsa87.ts`, `js/src/scitt.ts` | `vectors/pq/` (test-only deterministic mock parity vectors, mirrored to `rust/fixtures/vectors/pq/`); base zero-dep installs remain unenabled until a provider is supplied |
