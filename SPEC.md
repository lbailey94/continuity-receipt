# Causal Provenance Receipts (CPR) — v0.5 Specification

> **Nomenclature Note:** Formally published as **Causal Provenance Receipts (CPR)** (formerly *Continuity Receipts*). This transition eliminates collision with IETF SCITT recovery statements (`draft-nikolaichuk-scitt-continuity-receipts-01`) and reflects the dual purpose of the standard: tamper-evident causal task provenance and agent session resuscitation after failure. The wire format identifier `continuity-receipt/0.5` remains normative for binary and JSON envelope backward compatibility.

**Status:** `continuity-receipt/0.5` (CPR core) — published 2026-09-30. `0.1`–`0.4`
remain supported by the verifier; `0.6` is an experimental development
candidate (`schema/continuity-receipt-0.6.schema.json`, `CONFORMANCE_TABLE.md` §G,
and `vectors/manifest-0.6.json`). Open items in §11.
**Date:** 0.1 draft 2026-09-17; 0.2 released 2026-09-18; 0.3 released 2026-09-23;
0.4 released 2026-09-24; 0.5 released 2026-09-30.
**Home:** this repository — versioned independently of any product release
train.

## 0.5 changes at a glance

- **Local authority and unconfined execution vocabulary:** `session.pass.created.mandala_class`
  gains `local`. `task.execution.sandbox_class` accepts `bwrap`, `landlock`,
  `bwrap-landlock`, `microvm-ch`, `microvm-fc`, and `none` (§4.3).
- **Runner profile binding:** A 0.5 `task.execution` with `sandbox_class: "bwrap"`
  must carry a signed `runner_profile` (`profile_id`, `executable_digest`, `invocation_digest`).
- **state.commitment:** New record type supporting chain-head and file-snapshot state
  commitments, with integer counts bounded by IEEE-754 exact JSON representation in `0..2^53-1` (§4.10).
- **Duplicate member rejection:** Raw CLI parsers reject duplicate object member names across
  all spec versions.
- JSON Schema `schema/continuity-receipt-0.5.schema.json`; vectors 22–22s and 23/23b.

## 0.4 changes at a glance

- **The offer → accept binding is carried through the chain.** `agreement.accept`
  now requires `offeree` and must be signed by it; the accept must follow its
  offer. The bound stages — `task.decision`, `task.execution`,
  `delivery.attestation`, `settlement` — carry `agreement_ref`, the digest of
  the accept that governs them (§4.9, §7).
- New verification rules: `offeree_mismatch`, `accept_before_offer`,
  `agreement_before_accept`, `agreement_issuer_mismatch` (all `UNTRUSTED`);
  `missing_agreement` is an insufficient-evidence reason;
  `agreement_unreferenced` and `missing_agreement_ref` are PROVISIONAL —
  linkage evidence missing, not false (§7).
- JSON Schema `continuity-receipt-0.4.schema.json`; vectors 17/17b–17j.
  `0.1`–`0.3` records verify under their original rules; the 0.4 rules apply
  to 0.4 envelopes.

## 0.3 changes at a glance

- New record types `agreement.offer` and `agreement.accept` — the
  offer → accept binding that precedes a receipt (§4.8, §4.9).
- Verification: `agreement.accept.offer_ref` must resolve to a present offer
  receipt; absent offer → `INSUFFICIENT_EVIDENCE` (`missing_offer`); terms/id
  mismatch → `UNTRUSTED` (`offer_mismatch`); accept after `valid_until` →
  `UNTRUSTED` (`offer_expired`) (§7).
- JSON Schema `continuity-receipt-0.3.schema.json`; vectors 16/16b/16c/16d.

## 0.2 changes at a glance

- New record type `authority.succession` — authority hand-off (§4.7).
- Millisecond timestamps allowed (optional 1–3 fractional digits; §3).
- Counterparty attestation signing rule + per-signature verification
  reporting (§4.4, §7).
- Bundle-level self-signed revocation statements with time semantics
  (`key_revoked`; §7).
- Provenance sets may use `merkle-sha256:` roots (§4.2, §7).
- Anchor metadata shape frozen with a type enum
  (`opentimestamps` | `public-chain` | `custom`; §7).
- JSON Schema (`schema/continuity-receipt-0.2.schema.json`), CI, and a
  machine-readable vector manifest (`vectors/manifest.json`).
- CBOR and commitment hardening deferred to 0.3 with rationale (§11).

---

## 1. Purpose

A Continuity Receipt is a portable, independently verifiable, privacy-preserving
record of one governed task: **decision → authority → execution → delivery →
termination → settlement**. It is designed to be consumed by insurers,
arbiters, procurement, reputation systems, and courts: every check in this
format is reproducible offline by the consumer, so a relying party does not
have to trust the channel that delivered the record or accept someone else's
verification. What the record proves is bounded — a receipt attests what its
issuer signed, not that the described events occurred; issuer honesty is out
of scope by design (`THREAT_MODEL.md` #2–#3, `CONFORMANCE_TABLE.md` §E).

### 1.1 Goals (v0)
1. One canonical record per task, hash-chained; integrity verifiable offline.
2. Auditable and internally consistent: fields bind to hashes, signatures,
   and optional counterparty attestations, and the record's consistency is
   checkable offline. Issuer-attested fields remain issuer claims — grounding
   against reality comes from counterparties, anchors, and external evidence,
   not from the format alone.
3. Privacy-preserving: redaction with salted commitments; content erasure
   possible without breaking integrity verification.
4. Rail-agnostic: settlement references are opaque strings (x402 tx, invoice
   line, offchain://).
5. Small enough to implement: JSON Schema + a published vector corpus +
   reference verifier; no new cryptography beyond Ed25519 + SHA-256.

### 1.2 Non-goals (v0)
- Not a payment protocol; no custody; settlement stays on external rails.
- Not an arbitration system; issuers do not judge their own cases.
- Not a reputation ledger; it *grounds* reputation rather than scoring it.
- Not a storage protocol; bundles may live anywhere (the verifier takes bytes).

## 2. Terminology

| Term | Meaning |
|---|---|
| Receipt | One signed record (one line of the chain). |
| Task | One unit of governed work (an agent run, a pass, a service call). |
| Chain | Ordered receipts for a task; `prev` links by hash. |
| Bundle | One or more chains + optional anchors, in a single file. |
| Issuer | Party that signs a receipt (gate, agent, counterparty). |
| Verifier | Any third party running the verification algorithm (§7). |
| Anchor | External timestamp/hash commitment (P1; optional in v0). |

## 3. Envelope and chain model

Every receipt is a JSON object (CBOR for transport; identical data model):

```json
{
  "spec": "continuity-receipt/0.1",
  "receipt_id": "urn:uuid:...",
  "task_id": "urn:uuid:...",
  "issued_at": "2026-09-17T21:04:03Z",
  "issuer": { "kind": "gate|agent|counterparty", "id": "did:key:z6Mk..." },
  "type": "task.decision",
  "seq": 3,
  "prev": "sha256:...",
  "body": { ... type-specific ... },
  "sig": { "alg": "ed25519", "key": "did:key:z6Mk...", "value": "base64url..." }
}
```

Rules:
- `seq` starts at 0 per task; `prev` is the SHA-256 of the canonical bytes of
  the previous receipt. **Canonical rule (frozen by the reference
  implementation):** the canonical view of any receipt is the object
  **excluding the `sig` member**, and `prev`/signatures are both computed over
  that same view — one rule for both.
- `sig` covers JCS-canonical bytes of the object excluding the `sig` member.
- Timestamps are RFC 3339 UTC: second precision in 0.1; optional millisecond
  precision (1–3 fractional digits) in 0.2. Ordering within a chain is by
  `seq`, never by timestamp; verifiers must not fail on clock skew alone.
  The reference verifier profile requires complete ASCII spelling, a valid
  Gregorian date in years 0001–9999, hours 00–23, minutes 00–59, and seconds
  00–59. Leap-second notation and year 0000 are unsupported by this profile;
  they are rejected before chronology or revocation comparisons. These are
  reference-profile limits, not the full RFC 3339 range.
- Money is integer minor units + ISO-4217-like currency code, never floats.
- Identifiers: `receipt_id` and `task_id` are UUID URNs (schema-enforced);
  `issuer.id` and `sig.key` are `did:key` URIs the verifier resolves for
  signature checks. Other identifier fields (`agent_id`, `counterparty.id`,
  succession authorities, `offer_id`) are **opaque labels**: the verifier
  checks presence and type, not a URN/DID form — `agent_id` in practice holds
  free-form subject labels (issue #5). In 0.4, `agreement.accept.offeree` must
  equal the accept's `issuer.id`, so it is a keyed-party reference by
  construction. No emails, names, or free-text PII in required fields; labels
  are correlation-bearing metadata (`THREAT_MODEL.md` #13).

**Reference implementation:** `continuity_receipt/` in this repository
(Python, Ed25519 via `cryptography`), status 2026-09-18 — 11 test vectors
green; verifier CLI `python3 -m continuity_receipt.verify <bundle.json>`;
disclosure CLI `python3 -m continuity_receipt.disclose`. Origin lineage:
the MandalaOS gate-lite work, where the module passed acceptance G1–G8 and
the wider project suite.

## 4. Record types and required fields

`body` variants (v0). Required = must be present for the type; optional marked
`?`. Fields marked **grounded** must be hashes/signatures, not prose.

### 4.1 `session.pass.created`
`gate_id`, `mandala_class` (`gate-lite|gate-hard`; 0.5 adds `local`), `quotas`
{`cpu_ms`,`mem_mb`,`disk_mb`,`wall_ms`}, `expires_at`, `policy_version`,
`mandate_ref` (hash), `agent_id`, `principal_id`, `pass_token_id`.
**Quotas convention:** a zero-valued quota field means "not enforced" — a
convention, not a check; the verifier does not enforce quotas (it records
them and checks cross-record structure). Recorded usage lives in
`task.execution.resources`.
### 4.2 `task.decision`
`action` (tool/verb), `action_args_hash` (grounded), `model` {`provider`,
`id`, `version`?}, `input_provenance` {`policy_id`, `allowed_sources[]`,
`observed_sources_hash`} (grounded), `decision` (`allow|deny|require_approval`),
`policy_version`, `rationale_hash`? (hash of an off-receipt explanation).
### 4.3 `task.execution`
`tool_calls[]` {`name`, `args_hash`, `result_hash`, `denied`?}, `egress[]`
{`destination`, `bytes`, `allowed`}, `resources` {`cpu_ms`, `mem_peak_mb`,
`disk_peak_mb`}, `sandbox_class` (`bwrap|landlock|bwrap-landlock|microvm-ch|microvm-fc|none`
— the 0.5 vocabulary; `bwrap` requires `runner_profile`, and 0.1–0.4 carry
free-form labels), `denials[]`?
### 4.4 `delivery.attestation`
`request_hash`, `response_hash`, `counterparty` {`id`, `attestation`? (sig)},
`spec_ref`? (what "done" means), `quality_flags[]`?.
**Attestation rule (0.2):** when `counterparty.attestation` is present it is an
Ed25519 signature over the canonical bytes of the receipt body with
`counterparty.attestation` removed. Presence is optional; absence is reported
in the verifier summary but does not change the verdict. Consumers that
require counterparty attestations must check for them explicitly.
### 4.5 `task.termination`
`reason` (`completed|budget_exhausted|time_expired|killed|error`),
`limits_at_stop` {`cpu_ms`, `wall_ms`, `spend_minor`, `currency`},
`remaining` {…}, `kill_signal`? (`dharma|operator|quota|aup`).
**Presence of a termination receipt is required for a task to verify as
complete** — a signed claim by the issuer that the task stopped, not
independent proof that it did.
### 4.6 `settlement`
`rail` (`x402|invoice|stripe|offchain|none`), `rail_ref`, `amount`
{`minor`, `currency`}, `gated_on_delivery` (bool), `settled_at`,
`dispute_window_s`?.

### 4.7 `authority.succession` (0.2)
`from_authority`, `to_authority` (identifiers), `effective_at`, `reason`
(`handoff|expiry|operator_change`). Records an authority hand-off; the
successor's subsequent receipts carry the new issuer key. Outside of
succession, key rotation is a new `issuer.key` plus re-signing (0.2 adds
bundle-level revocation statements, §7).

### 4.8 `agreement.offer` (0.3)
`offer_id` (issuer-local), `offeree` (identifier), `terms_hash` (grounded —
hash of the off-receipt terms), `valid_until` (RFC 3339 UTC), `nonce`;
optional `terms_ref` (URI or redaction). The offeror is the receipt issuer.
Terms stay off-receipt by construction: only their hash is signed, so the
terms can be disclosed selectively or kept private without invalidating the
binding. `nonce` makes otherwise-identical offers distinct.

### 4.9 `agreement.accept` (0.3; binding carried in 0.4)
`offer_ref` (grounded — the SHA-256 digest of the referenced offer receipt,
the same canonical view used by `prev` links), `offer_id`, `terms_hash`;
0.4 adds `offeree` (the accepting party, which must be the receipt's issuer).
An accept binds the offeree's subsequent receipts (decision → execution →
delivery → settlement) to a specific offer: verifiers resolve `offer_ref`
against the offers present in the bundle and check the id and terms match
(§7, step 4). In 0.4 the binding is carried by the records themselves: the
accept must be signed by its `offeree`, must equal the offer's `offeree`, and
must follow the offer; each bound stage carries `agreement_ref` — the digest
of the accept — and must resolve it, follow the accept in time, and be issued
by the offeree. An accept whose offer is not in the bundle is
`INSUFFICIENT_EVIDENCE`, never silently trusted; an accept that nothing
references is PROVISIONAL (linkage evidence missing).

### 4.10 `state.commitment` (0.5)
`state_kind` (non-empty string, e.g. `chain-head` or `file-snapshot-v1`),
`scope` (non-empty label string naming the committed store or scope), `count`
(exact JSON integer in `0..2^53-1`), `head_digest` (grounded `sha256:` digest
of the committed head); optional `merkle_root` (`merkle-sha256:` digest or
`null`). Valid on `continuity-receipt/0.5` and `0.6` receipts (`unknown_type`
on `0.1`–`0.4`; vector `22f`). The core verifier checks shape and bounds only —
it does not recompute the referenced store state, count, `head_digest`, or
`merkle_root`, and treats `state_kind` and `scope` as opaque labels
(`CONFORMANCE_TABLE.md` §F).

## 5. Canonicalization and signing

- JSON canonicalization: **RFC 8785 (JCS)**. `continuity-receipt/0.1` is
  **JSON-only**: the reference implementation uses a pinned JCS subset (sorted
  keys, UTF-8, integers/strings/bools/null; floats rejected) and key order is
  by Unicode code point — identical to JCS for the ASCII keys this schema
  requires. CBOR (RFC 8949 §4.2) is an interop target for 0.2, not required
  for 0.1 verification. The spec pins exact bytes so signatures are
  reproducible across languages.
- Hash: SHA-256, lowercase hex with `sha256:` prefix.
- Signatures: Ed25519 over canonical bytes; the reference verifiers resolve
  Ed25519 `did:key` identities. `did:web` resolution is not implemented and
  is not accepted by the reference verifiers. Key rotation is a new
  `issuer.key` + re-sign; no revocation list in v0 (documented gap).
- Multi-party receipts: delivery attestations and settlement may carry
  additional signatures under `body.counterparty.attestation`; the verifier
  reports which signatures it could check.

## 6. Privacy: redaction, selective disclosure, erasure

- Any optional field may be replaced by an object
  `{"redacted": true, "commit": "sha256:<salt||value>"}`; the salt is random
  per field and disclosed selectively (e.g., to an insurer under NDA).
- **Commitment scheme (frozen by the reference implementation for 0.1):**
  `commit = "sha256:" + SHA256(salt_bytes || 0x7c || JCS(value))`, where
  `salt_bytes` is the decoded 16-byte random salt (hex in the map) and `0x7c`
  is `|`. Disclosure entries carry `{"salt": "<hex>", "value": <json>}`.
  Redaction is an **issuance-time act**: the redacted receipt and every
  receipt after it in the chain are re-signed by the issuer (a redaction that
  invalidates a signature is not a disclosure, it is tampering). See vectors
  07/08 and `continuity_receipt.disclose`.
- A `disclosure_map` (outside the signed envelope, in the bundle) lists
  `path → {salt, value?}` for whichever fields the holder chooses to reveal.
  Paths use receipt indexing, e.g. `receipts[3].body.quality_flags`.
- Required fields (identity refs, hashes, caps, termination) may **not** be
  redacted in v0 — a receipt that hides them is not a receipt.
- **Erasure (Q39 semantics):** erasing an encrypted payload's content key makes
  its commitments opaque. Structure and integrity still verify; content-level
  claims become `insufficient_evidence`. Receipts never contain raw payloads,
  only hashes, so erasure acts on referenced stores, not on the chain.

## 7. Verification algorithm and semantics

The verifier executes **15 deterministic stages** in fixed order. By default
(**exhaustive audit mode**, `fail_fast=false`), every stage runs to completion
and appends failures to `errors[]` in deterministic stage and index order; the
verdict is `UNTRUSTED` if `errors` is non-empty, else `INSUFFICIENT_EVIDENCE` if
`insufficient_reasons` is non-empty, else `PROVISIONAL` if `provisional_reasons`
is non-empty, else `TRUSTED`.

1. **Envelope preflight & input limits** (plus `eval_time` validation when
   supplied): validate `eval_time` as RFC 3339 UTC (`malformed` if invalid);
   bundle must be a JSON object (`malformed`), nesting depth `<= 64`
   (`nesting_too_deep`), `bundle.spec` in `SUPPORTED_SPECS`
   (`version_unsupported`), `receipts` non-empty array (`malformed`), and
   `len(receipts) <= 10,000` (`too_many_receipts`). CLI entrypoints also enforce
   strict JSON (rejecting duplicate object keys), parser nesting limits, and
   `<= 8 MiB` (`bundle_too_large`).
2. **Whole-shape validation:** verify structural types before any semantic
   check: each receipt, `body`, `issuer`, `disclosure_map`, and `chain_head`
   must be JSON objects (`malformed`); `anchors` must be a list of objects
   (`malformed`, `anchor_invalid`); `revocations` must be a list of objects
   (`bad_revocation`).
3. **Per-receipt loop (index `0..N-1`):** for each receipt in array order,
   check `receipt.spec` (`version_unsupported`), `receipt.task_id == bundle.task_id`
   (`task_mismatch`), `receipt.type` and version-gated type rules
   (`state.commitment` requires `0.5`/`0.6`, `authority.grant` requires `0.6`;
   otherwise emit `unknown_type` and skip digest/signature for that receipt,
   which causes the next receipt's `prev` link to emit `chain_break`),
   required and 0.5/0.6 body rules (`malformed`), `issued_at` RFC 3339 UTC
   (`malformed`; if `eval_time` is supplied and `issued_at > eval_time`, append
   `after_eval_time:<receipt_id>` to `insufficient_reasons`), chain `seq == index`
   and `prev == expected_prev` (`chain_break`) plus canonical digestability
   (`malformed`), and Ed25519 issuer signature over the canonical view minus
   `sig` (`bad_signature`).
4. **Cross-record consistency:** `session.pass.created` present (`malformed`),
   `task.decision.policy_version` equals pass `policy_version`
   (`policy_mismatch`), settlement `amount` and `spend_cap` shape (`malformed`),
   settlement `<= spend_cap` (`cap_exceeded`), `gated_on_delivery` settlement
   preceded by `delivery.attestation` (`delivery_before_settlement`), and
   `task.termination` present (`missing_termination`).
5. **Agreement binding (0.3 / 0.4):** for each `agreement.accept`, resolve
   `offer_ref` (`missing_offer:<receipt_id>` -> `INSUFFICIENT_EVIDENCE`),
   check offer `valid_until` (`malformed`), `offer_id`/`terms_hash` equality
   (`offer_mismatch`), `accept.issued_at <= valid_until` (`offer_expired`),
   0.4+ `offeree` non-empty (`malformed`) and `issuer == offeree == offer.offeree`
   (`offeree_mismatch`), and `accept.issued_at >= offer.issued_at`
   (`accept_before_offer`). For each 0.4+ bound stage (`task.decision`,
   `task.execution`, `delivery.attestation`, `settlement`) carrying
   `agreement_ref`, resolve to a present accept (`missing_agreement:<receipt_id>`
   -> `INSUFFICIENT_EVIDENCE`), require `bound.issued_at >= accept.issued_at`
   (`agreement_before_accept`), and require `issuer == accept.offeree`
   (`agreement_issuer_mismatch`). Completeness checks add
   `agreement_unreferenced:<receipt_id>` and `missing_agreement_ref:<receipt_id>`
   to `provisional_reasons`.
6. **Authority binding (0.6 candidate):** for each 0.6 bound stage carrying
   `authority_ref`, resolve to a present `authority.grant`
   (`missing_authority:<receipt_id>` -> `INSUFFICIENT_EVIDENCE`), require
   `bound.issued_at >= max(grant.issued_at, granted_at)`
   (`authority_before_grant`), `issuer == grant.agent`
   (`authority_agent_mismatch`), and `bound.issued_at <= expires_at` when
   `expires_at` is present (`authority_expired`). Unreferenced grants add
   `authority_unreferenced:<receipt_id>` to `provisional_reasons`.
7. **Redactions and erasure:** required body fields may not be redacted
   (`redacted_required`); disclosed commitments must match
   `commit_field(salt, value)` (`commit_mismatch`); `erased: true` adds
   `erased_content:<path>` to `insufficient_reasons`; undisclosed redactions
   add `redacted_without_disclosure:<path>` to `provisional_reasons`.
8. **Counterparty attestations:** verify `delivery.attestation`
   `body.counterparty.attestation` Ed25519 signatures over `attestation_view`
   (`bad_attestation`); report per-receipt status in `summary.attestations`.
9. **Provenance form:** `task.decision` `input_provenance.observed_sources_hash`
   must start with `sha256:` or `merkle-sha256:` (`provenance_invalid`).
10. **Revocations:** merge and deduplicate bundle `revocations` and external
    revocation lists (`continuity_receipt/revocations.py`, `--revocations`).
    All statement signatures are verified fail-closed (`bad_revocation`).
    When `eval_time` is supplied, verified statements are filtered to
    `revoked_at <= eval_time` (recording `revocations_applied` and
    `revocations_total` in `summary.evaluation`). Any receipt issued at or
    after an applied revocation (`issued_at >= revoked_at`) fails with
    `key_revoked`.
11. **Anchors:** when anchors are absent and `require_anchor` is true, add
    `anchor_missing` to `provisional_reasons`. When present, verify target
    receipt digest equality and anchor metadata type enum (`opentimestamps`,
    `public-chain`, `custom`; otherwise `anchor_invalid`). Proof verification
    is the companion tool's job (`continuity-receipt-anchor`).
12. **Chain head (0.6 candidate):** when `chain_head` is present, verify `seq`,
    `receipt_id`, and `digest` against the final receipt (`head_mismatch`),
    and validate optional `chain_head.anchored` (`head_anchor_invalid`, or
    `head_anchor_missing` in `provisional_reasons` under `require_anchor`).
13. **Negative scope & contradiction gating (0.6; pre-wired for 0.7 candidate):** optional
    `body.negative_scope` (`unchecked[]`, `claims[]`). Rejects `unchecked`
    entries asserting verified status or `claims` marked `verified` whose
    `item` also appears in `unchecked` (`claim_contradiction`, applied across
    all receipts/issuers in the bundle fail-closed). Requires any `verified`
    claim's `proof_ref` to resolve to either an `anchors[].hash` entry with
    non-empty `anchor` metadata or a **distinct** signature-verified receipt
    digest (`proof_ref != self_digest` unless externally anchored in
    `anchors[]`; otherwise `unbacked_verification_claim`). Records valid
    `unchecked` items in `summary.unobservable_claims`. Note: `verify_bundle`
    checks structural reference resolution only; cryptographic verification of
    external anchor proof bytes lives in `anchor.py` / `scitt_cose.py` /
    `verification.py` / `pacmi.py`. `continuity-receipt/0.7` remains a
    schema-only candidate not yet activated in `SUPPORTED_SPECS`.
14. **Cross-layer anchors (0.6; pre-wired for 0.7 candidate):** optional `cross_layer_anchors[]` on
    bundle or receipt `body` (`anchor_invalid` on malformed entries).
    `binding_mode == "declared_only"` records `summary.unobservable_anchors`
    (and `cross_layer_anchor_unverified:<layer>:<ref>` under `require_anchor`);
    `proof_attached` and `verifier_receipt_bound` require a resolving
    `proof_ref` (same non-self-backing rule for receipt-level entries;
    `unbacked_verification_claim`).
15. **Causal relations (0.6; pre-wired for 0.7 candidate):** optional `body.causal_relations[]`
    (`malformed` on invalid entries). Any entry with `relation == "unknown"`
    or `relation` in `("parent", "supersedes")` referencing a digest absent
    from prior receipts appends `relation_unknown:<ref>` to
    `insufficient_reasons`.

### Audit modes, `eval_time`, and multi-code manifests

- **Exhaustive mode (`fail_fast=false`, default):** runs all 15 stages and
  emits the complete ordered multiset of error codes in `errors[]`; `"fail_fast"`
  is omitted from `summary`.
- **Fail-fast mode (`fail_fast=true`, CLI `--fail-fast`):** stops immediately
  after the first fatal error (`len(errors) == 1`, matching `primary_code`),
  sets `summary["fail_fast"] = true`, populates standard summary fields when
  receipts are parseable, and returns `UNTRUSTED`.
- **Snapshot replay (`eval_time`, CLI `--eval-time <RFC3339-UTC>`):** validates
  `eval_time` via RFC 3339 UTC (`malformed` if invalid), records
  `summary["evaluation"] = {"eval_time": eval_time}` (plus
  `"revocations_applied"` and `"revocations_total"` when revocations are
  checked), filters revocation statements to `revoked_at <= eval_time` after
  verifying all statement signatures fail-closed, and records
  `after_eval_time:<receipt_id>` in `insufficient_reasons` for any receipt with
  `issued_at > eval_time`.
- **Manifest error contract (`expected_codes` vs `primary_code` / `expected_code`):**
  every vector manifest (`manifest.json`, `manifest-0.5.json`,
  `manifest-0.6.json`) retains `expected_code` and adds `primary_code` (equal
  to `expected_code`, the first error emitted in stage order / fail-fast) and
  `expected_codes` (the exact ordered multiset emitted in exhaustive mode; `[]`
  for non-`UNTRUSTED`). Across the 84-vector corpus, 7 vectors emit multiple
  ordered codes:
  - `03_tampered_body.json`: `["bad_signature", "chain_break"]`
  - `14a_revoked_key.json`: `["key_revoked", "key_revoked", "key_revoked", "key_revoked"]` (4 receipts)
  - `17b_offeree_mismatch.json`: `["offeree_mismatch", "agreement_issuer_mismatch"]`
  - `22f_legacy_state_type.json`: `["unknown_type", "chain_break"]`
  - `24c_authority_before_grant.json`: `["authority_before_grant", "authority_before_grant"]` (2 bound receipts)
  - `24e_authority_agent_mismatch.json`: `["authority_agent_mismatch", "authority_agent_mismatch"]` (2 bound receipts)
  - `24g_legacy_authority_type.json`: `["unknown_type", "chain_break"]`

Output semantics (IETF CTQ-aligned):
`TRUSTED` (all checks pass), `PROVISIONAL` (structure intact; some optional
evidence missing/redacted), `INSUFFICIENT_EVIDENCE` (cannot verify — not the
same as false), `UNTRUSTED` (a checked claim failed: bad signature, chain
break, cap exceeded, revocation, missing termination for a "completed" claim).

Error codes: `malformed`, `unknown_type`, `bad_signature`, `chain_break`,
`task_mismatch`, `policy_mismatch`, `cap_exceeded`,
`delivery_before_settlement`, `missing_termination`, `anchor_invalid`,
`redacted_required`, `commit_mismatch`, `version_unsupported`,
`too_many_receipts`, `nesting_too_deep`, `bundle_too_large`;
0.2 adds `bad_attestation`, `bad_revocation`, `key_revoked`,
`provenance_invalid`; 0.3 adds `offer_mismatch`, `offer_expired`; 0.4 adds
`offeree_mismatch`, `accept_before_offer`, `agreement_before_accept`,
`agreement_issuer_mismatch` (`missing_offer`, `missing_agreement`, and
`after_eval_time` under `--eval-time` are insufficient-evidence reasons, not
errors; `agreement_unreferenced` and `missing_agreement_ref` are PROVISIONAL
reasons). 0.5 adds no new error codes; its vocabulary and shape failures are
reported as `malformed`. The 0.6 candidate adds `authority_before_grant`,
`authority_agent_mismatch`, `authority_expired`, `head_mismatch`,
`head_anchor_invalid`, `claim_contradiction`, and
`unbacked_verification_claim` (`missing_authority` and `relation_unknown` are
insufficient-evidence reasons; `authority_unreferenced`,
`head_anchor_missing`, and `cross_layer_anchor_unverified` are PROVISIONAL
reasons; `schema/continuity-receipt-0.6.schema.json`, `CONFORMANCE_TABLE.md` §G).

## 8. Interop mapping (informative)

| External artifact | Mapping |
|---|---|
| Insurance evidence pack (AIUC-1-shaped) | bundle export: decision/execution/route-settle + termination |
| IETF Composite Trust Query | verdict enum shared; receipts supply the evidence chain |
| t402 dispute extension | `receipt_hash` binds a SignedDispute to the settlement record |
| ERC-8004 Validation Registry | request/response hashes anchored when it ships |
| x402 | `settlement.rail_ref` = tx hash; gating enforced at the server |

## 9. Test vectors

The full set ships with the verifier:
**machine-readable expectations** in `vectors/manifest.json` (file → expected
verdict → expected error code → anchor requirement), and a human index in
`vectors/INDEX.md`. The JSON Schemas are
`schema/continuity-receipt-0.5.schema.json` (0.5) and its predecessors; every
schema-valid vector is validated against the schema for its spec version in
CI.

Companion (not bundle) vectors: `vectors/verification/` pins the
verification-receipt format (`VERIFICATION_RECEIPTS.md`,
`schema/verification-receipt-1.schema.json`).

0.1 conformance set (frozen): `01`–`10c` — happy paths, tampering, missing
termination, cap/delivery ordering, redaction/erasure, anchors.

0.2 additions:

| Vector | Expected | Exercises |
|---|---|---|
| `11_succession_handoff.json` | TRUSTED | `authority.succession` record |
| `12_ms_timestamps.json` | TRUSTED | millisecond `issued_at` |
| `13_attestation_valid.json` | TRUSTED | counterparty attestation verifies |
| `13b_attestation_tampered.json` | UNTRUSTED (`bad_attestation`) | attestation tampering |
| `14a_revoked_key.json` | UNTRUSTED (`key_revoked`) | revocation before issuance |
| `14b_revocation_after_issue.json` | TRUSTED | revocation after issuance |
| `15_merkle_provenance.json` | TRUSTED | `merkle-sha256:` provenance root |
| `15b_provenance_invalid.json` | UNTRUSTED (`provenance_invalid`) | unsupported hash form |
| `10c_anchor_unknown_type.json` | UNTRUSTED (`anchor_invalid`) | anchor type enum |

0.3 additions:

| Vector | Expected | Exercises |
|---|---|---|
| `16_offer_accept.json` | TRUSTED | offer → accept binding resolves |
| `16b_offer_terms_mismatch.json` | UNTRUSTED (`offer_mismatch`) | accept terms differ from the offer |
| `16c_offer_expired.json` | UNTRUSTED (`offer_expired`) | accept issued after `valid_until` |
| `16d_accept_without_offer.json` | INSUFFICIENT_EVIDENCE (`missing_offer`) | referenced offer absent from the bundle |

0.4 additions:

| Vector | Expected | Exercises |
|---|---|---|
| `17_agreement_bound.json` | TRUSTED | offeree signs the accept; binding carried through decision → settlement |
| `17b_offeree_mismatch.json` | UNTRUSTED (`offeree_mismatch`) | accept names an offeree that is not the signer or the offer's offeree |
| `17c_accept_wrong_signer.json` | UNTRUSTED (`offeree_mismatch`) | accept signed by someone other than the named offeree |
| `17d_accept_before_offer.json` | UNTRUSTED (`accept_before_offer`) | accept issued before the offer |
| `17e_bound_before_accept.json` | UNTRUSTED (`agreement_before_accept`) | bound record issued before the accept |
| `17f_bound_wrong_issuer.json` | UNTRUSTED (`agreement_issuer_mismatch`) | bound record not signed by the offeree |
| `17g_missing_agreement.json` | INSUFFICIENT_EVIDENCE (`missing_agreement`) | `agreement_ref` points at an absent accept |
| `17h_agreement_unreferenced.json` | PROVISIONAL (`agreement_unreferenced`) | accept nothing references |
| `17i_missing_agreement_ref.json` | PROVISIONAL (`missing_agreement_ref`) | offeree stage after the accept carries no ref |
| `17j_duplicate_offer_ids.json` | TRUSTED | duplicate `offer_id`s disambiguated by digest |

## 10. Versioning

`spec: continuity-receipt/0.5` in new envelopes; `0.1`–`0.4` remain supported
(bundle-level and per-receipt). Additive fields within 0.x; breaking changes
require a new minor version plus a new vector set. The verifier refuses
unknown spec versions (`version_unsupported`); unknown *additional* members
are preserved and ignored (they are inside the signed bytes, so they cannot be
injected after signing).

**Mixed-version bundles are legal.** The bundle-level `spec` names the
envelope the bundle was written for; every receipt carries its own `spec` and
is verified under that version's rules. A member that a receipt's version does
not define — for example `agreement_ref` on a 0.3 record — is an additional
member and is ignored, exactly like any other unknown member. This keeps
published 0.1–0.4 bundles verifying unchanged while upgrade-period bundles mix
versions without ambiguity (compatibility vector
`18_legacy_agreement_ref_ignored.json`).

## 11. Open items

**Resolved for 0.1** (pinned 2026-09-18): JSON-only canonicalization; salt
scheme `sha256(salt_bytes || 0x7c || JCS(value))`; flat `observed_sources_hash`;
redaction as issuance-time re-signing.

**Resolved for 0.2** (2026-09-18): millisecond timestamps; counterparty
attestation rule; bundle-level revocation statements (receipts before
revocation remain valid); `authority.succession`; `merkle-sha256:` provenance
roots; anchor metadata type enum; JSON Schema + CI; machine-readable vector
manifest.

**Resolved for 0.3** (2026-09-23): `agreement.offer` / `agreement.accept`
with digest binding (`offer_ref`), terms/id equality checks, expiry semantics,
and the missing-offer-is-insufficient rule; vectors 16–16d; schema 0.3.
Rust parity landed 2026-09-23 (crate 0.3.2; differential 26/26).

**Resolved for 0.4** (2026-09-24): the offer → accept binding is carried —
`agreement.accept.offeree` required and signer-checked, accept-after-offer
chronology, `agreement_ref` on the bound stages with resolution, chronology,
and issuer checks; unreferenced accepts and missing refs are PROVISIONAL;
vectors 17–17j; schema 0.4; Python + Rust parity (differential 36/36).

**Deferred (0.3 era), with reasons:**
1. **CBOR equivalence** — no implementer need demonstrated yet, and the signed
   domain is JSON canonical bytes; adding a second encoding requires an
   equivalence proof and vectors, not a paragraph.
2. **Commitment hardening (HMAC / domain separation)** — current per-field
   random salts make substitution require a salt collision; the analysis is on
   record in `THREAT_MODEL.md` §9. Revisit with a concrete attack or an
   implementer request.
3. **Revocation distribution** — **tooling landed 2026-09-21:** static-list
   convention + `--revocations` merge with per-statement signatures
   (`continuity_receipt/revocations.py`, `THREAT_MODEL.md` #7); monitoring guidance recorded. Remaining:
   transparency-log omission evidence, only with a consumer that needs it.
4. **Anchor proof verification** — **landed 2026-09-21** as the companion
   tool `continuity-receipt-anchor` (OpenTimestamps proofs checked against a
   caller-supplied header; `ANCHORING.md`). The bundle verifier itself still
   checks anchor shape and digest binding only, by design.
5. **Succession hardening** — multi-party signatures on succession records.

**Still open:** required-field minimalism vs insurance needs (review with one
underwriter, after ~3 months of real receipts).

### 11.1 Standards Alignment & Cryptographic Agility (`continuity-receipt/0.7` draft)

CPR targets deterministic systems security engineering — cryptographic provenance,
explicit kernel confinement metadata, and standardized append-only transparency
logs. The `0.7` schema candidate (`schema/continuity-receipt-0.7.schema.json`,
leaving `0.2`–`0.6` immutable) establishes algorithm-ID and digest agility for:

- **IETF SCITT Architecture (RFC 9943, June 2026):** future `COSE_Sign1`
  signed-statement sidecar wrapping (`application/scitt-statement+cose`) and
  registration policy binding.
- **IETF COSE Receipts (RFC 9942):** optional `"scitt"` anchor type for
  referencing `application/scitt-receipt+cose` Transparency Service inclusion
  proofs (`vdp`).
- **ML-DSA in JOSE/COSE (RFC 9964 / FIPS 204):** signature algorithm registry
  `["ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]` mapped to COSE `alg`
  integers `-8`/`-19` (`ed25519`), `-48` (`ml-dsa-44`), `-49` (`ml-dsa-65`),
  and `-50` (`ml-dsa-87`), plus optional `sigs[]` for classical+PQ dual-signing
  during key rotation.
- **Hash agility (CNSA 2.0):** `sha256:`, `sha384:`, and `sha512:` (and
  corresponding `merkle-sha256:`, `merkle-sha384:`, `merkle-sha512:`) digest
  forms.

Core offline verifiers remain zero-dependency / Ed25519+SHA-256 enabled by
default; registered PQ algorithms return explicit not-enabled dispatch errors
distinct from unknown/malformed algorithm identifiers until a PQ backend is
compiled or enabled.

#### Activation Criteria for `continuity-receipt/0.7`

`continuity-receipt/0.7` remains strictly schema-only (`schema/continuity-receipt-0.7.schema.json`) and is **not** included in `SUPPORTED_SPECS` until all of the following deterministic engineering gates are satisfied:

1. **Frozen `sigs` & hybrid quorum semantics:** Finalize `sigs[]` multi-signature and hybrid `ed25519` + `ml-dsa-87` verification and quorum rules identically across the Python, Rust, and TypeScript verifiers.
2. **3-runtime conformance & hostile-input parity:** Ship conformance and hostile-input test vectors exercising `sigs[]` (including malformed signatures, mixed-algorithm quorums, and disabled-PQ dispatch errors) with full verdict parity across Python, Rust, and TypeScript.
3. **Standards interoperability without `0.6` regression:** Incorporate W3C PAMF / IETF SCITT interoperability feedback while preserving strict `0.6` wire compatibility.
