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
