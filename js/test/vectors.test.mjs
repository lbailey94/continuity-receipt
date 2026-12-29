import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseStrictJson, verifyBundle } from "../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const vectorsDir = path.join(repoRoot, "vectors");

const entries = [];
for (const manifest of ["manifest.json", "manifest-0.5.json", "manifest-0.6.json"]) {
  const parsed = JSON.parse(await readFile(path.join(vectorsDir, manifest), "utf8"));
  for (const entry of parsed.vectors) entries.push(entry);
}

test("every published vector reaches its expected verdict", async (t) => {
  for (const entry of entries) {
    await t.test(entry.file, async () => {
      const bundlePath = path.join(vectorsDir, entry.file);
      assert.ok(existsSync(bundlePath), `missing vector ${entry.file}`);
      const bundle = parseStrictJson(await readFile(bundlePath));
      const result = await verifyBundle(bundle, {
        requireAnchor: Boolean(entry.require_anchor),
      });
      assert.equal(
        result.verdict,
        entry.expected_verdict,
        `${entry.file}: ${result.verdict} != ${entry.expected_verdict} — ${JSON.stringify(result.errors)}`,
      );
      if (entry.expected_code) {
        assert.ok(
          result.codes().includes(entry.expected_code),
          `${entry.file}: expected error ${entry.expected_code}, got ${JSON.stringify(result.codes())}`,
        );
      }
    });
  }
});

test("unsupported spec is refused", async () => {
  const bundle = parseStrictJson(
    await readFile(path.join(vectorsDir, "01_happy_minimal.json")),
  );
  bundle.spec = "continuity-receipt/9.9";
  const result = await verifyBundle(bundle);
  assert.equal(result.verdict, "UNTRUSTED");
  assert.ok(result.codes().includes("version_unsupported"));
});

test("truthful observability 27a-27d semantics match Python and Rust", async () => {
  const v27c = parseStrictJson(
    await readFile(path.join(vectorsDir, "27c_cross_layer_declared_only.json")),
  );
  const resDefault = await verifyBundle(v27c, { requireAnchor: false });
  assert.equal(resDefault.verdict, "TRUSTED");
  assert.deepEqual(resDefault.summary.unobservable_anchors, [
    `stiefel_ns3s:sha256:${"a".repeat(64)}`,
  ]);

  const resStrict = await verifyBundle(v27c, { requireAnchor: true });
  assert.equal(resStrict.verdict, "PROVISIONAL");
  assert.ok(
    resStrict.provisional_reasons.includes(
      `cross_layer_anchor_unverified:stiefel_ns3s:sha256:${"a".repeat(64)}`,
    ),
  );

  const v27d = parseStrictJson(
    await readFile(path.join(vectorsDir, "27d_relation_unknown_and_disclosed_erasure.json")),
  );
  const res27d = await verifyBundle(v27d);
  assert.equal(res27d.verdict, "INSUFFICIENT_EVIDENCE");
  assert.ok(res27d.insufficient_reasons.some((r) => r.startsWith("erased_content:")));
  assert.ok(res27d.insufficient_reasons.includes(`relation_unknown:sha256:${"b".repeat(64)}`));

  const v27b = parseStrictJson(
    await readFile(path.join(vectorsDir, "27b_unbacked_verification_claim.json")),
  );
  const res27b = await verifyBundle(v27b);
  assert.equal(res27b.verdict, "UNTRUSTED");
  assert.deepEqual(res27b.codes(), ["unbacked_verification_claim"]);
  assert.deepEqual(res27b.summary.unobservable_claims, ["kernel_syscall_trace"]);
});

test("backed_refs duplicate receipt_id, anchored proof_ref, and 0.7 refusal match Python and Rust", async () => {
  const base = parseStrictJson(
    await readFile(path.join(vectorsDir, "27c_cross_layer_declared_only.json")),
  );
  delete base.cross_layer_anchors;
  const r0Digest = base.receipts[1].prev;
  const r0Id = base.receipts[0].receipt_id;

  // 0.7 remains schema-only and is not yet in SUPPORTED_SPECS.
  const v07 = structuredClone(base);
  v07.spec = "continuity-receipt/0.7";
  const res07 = await verifyBundle(v07);
  assert.equal(res07.verdict, "UNTRUSTED");
  assert.ok(res07.codes().includes("version_unsupported"));

  // Receipt-level cross_layer_anchors proof_attached backed by distinct sig-verified r0 vs unbacked.
  const claOk = structuredClone(base);
  claOk.receipts[3].body.cross_layer_anchors = [
    {
      layer: "scitt",
      anchor_type: "cose_vdp",
      reference: r0Digest,
      binding_mode: "proof_attached",
      proof_ref: r0Digest,
    },
  ];
  const resClaOk = await verifyBundle(claOk);
  assert.ok(!resClaOk.codes().includes("unbacked_verification_claim"));

  const claBad = structuredClone(claOk);
  claBad.receipts[3].body.cross_layer_anchors[0].proof_ref = `sha256:${"9".repeat(64)}`;
  const resClaBad = await verifyBundle(claBad);
  assert.ok(resClaBad.codes().includes("unbacked_verification_claim"));

  // Tamper r0 signature so r0 is excluded from sigRefs while keeping r0's unsigned digest.
  const unanchored = structuredClone(base);
  unanchored.receipts[0].sig.value = "A".repeat(86);
  unanchored.receipts[3].body.negative_scope = {
    claims: [{ item: "egress_isolated", status: "verified", proof_ref: r0Digest }],
  };
  const resUnanchored = await verifyBundle(unanchored);
  assert.ok(resUnanchored.codes().includes("bad_signature"));
  assert.ok(resUnanchored.codes().includes("unbacked_verification_claim"));

  // Adding a valid anchors[] entry for r0 backs proof_ref via anchorRefs independently of sigRefs.
  const anchored = structuredClone(unanchored);
  anchored.anchors = [
    { target: r0Id, hash: r0Digest, anchor: { type: "opentimestamps", proof: "demo" } },
  ];
  const resAnchored = await verifyBundle(anchored);
  assert.ok(resAnchored.codes().includes("bad_signature"));
  assert.ok(!resAnchored.codes().includes("unbacked_verification_claim"));

  // Duplicate receipt_id whose later entry is malformed/undigestible clears the last-wins anchor target.
  const dupMalformed = structuredClone(anchored);
  dupMalformed.receipts.push({
    spec: "continuity-receipt/0.6",
    receipt_id: r0Id,
    type: "unknown.malformed",
  });
  const resDup = await verifyBundle(dupMalformed);
  assert.ok(resDup.codes().includes("unbacked_verification_claim"));
});
