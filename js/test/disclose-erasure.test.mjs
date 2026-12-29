import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildSaltedMerkleTree,
  parseStrictJson,
  tombstoneLedgerDigest,
  verifyBundle,
  verifySaltedMerkleProof,
} from "../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const vectorsDir = path.join(repoRoot, "vectors");

test("Track 1D vectors 28a-28c enforce 4-state semantics and W3C R8", async () => {
  const v28a = parseStrictJson(
    await readFile(path.join(vectorsDir, "28a_salted_merkle_erased_tombstone.json")),
  );
  const res28a = await verifyBundle(v28a);
  assert.equal(res28a.verdict, "INSUFFICIENT_EVIDENCE");
  assert.deepEqual(res28a.errors, []);
  assert.deepEqual(res28a.insufficient_reasons, ["erased_content:receipts[4].body.spec_ref"]);
  assert.equal(res28a.summary.erasure_status, "TOMBSTONED");
  assert.deepEqual(res28a.summary.tombstoned_paths, ["receipts[4].body.spec_ref"]);

  const v28b = parseStrictJson(
    await readFile(path.join(vectorsDir, "28b_erasure_resurrection_replay.json")),
  );
  const res28b = await verifyBundle(v28b);
  assert.equal(res28b.verdict, "UNTRUSTED");
  assert.ok(res28b.codes().includes("erasure_resurrection"));

  const v28c = parseStrictJson(
    await readFile(path.join(vectorsDir, "28c_w3c_r8_retained_under_obligation.json")),
  );
  const res28c = await verifyBundle(v28c);
  assert.equal(res28c.verdict, "PROVISIONAL");
  assert.deepEqual(res28c.errors, []);
  assert.deepEqual(res28c.insufficient_reasons, []);
  assert.deepEqual(res28c.provisional_reasons, [
    "retained_under_obligation:receipts[4].body.spec_ref",
  ]);
  assert.deepEqual(res28c.summary.retained_under_obligation, [
    "receipts[4].body.spec_ref",
  ]);
  assert.equal(res28c.summary.erasure_status, undefined);
});

test("Track 1D salted Merkle proof, NS3S v3 tombstone, and adversarial checks", async () => {
  const [root, proofs] = await buildSaltedMerkleTree([
    ["receipts[1].body.constraints", `sha256:${"1".repeat(64)}`],
    ["receipts[4].body.spec_ref", `sha256:${"2".repeat(64)}`],
  ]);
  const p = proofs["receipts[1].body.constraints"];
  assert.ok(
    await verifySaltedMerkleProof(
      "receipts[1].body.constraints",
      `sha256:${"1".repeat(64)}`,
      root,
      p.leaf_index,
      p.tree_size,
      p.merkle_path,
    ),
  );
  assert.equal(
    await verifySaltedMerkleProof(
      "receipts[1].body.constraints",
      `sha256:${"9".repeat(64)}`,
      root,
      p.leaf_index,
      p.tree_size,
      p.merkle_path,
    ),
    false,
  );

  const digest = await tombstoneLedgerDigest([42]);
  assert.ok(digest.startsWith("sha256:"));
  await assert.rejects(() => tombstoneLedgerDigest([42, 7]));

  const v28a = parseStrictJson(
    await readFile(path.join(vectorsDir, "28a_salted_merkle_erased_tombstone.json")),
  );
  const badMerkle = structuredClone(v28a);
  badMerkle.receipts[1].body.constraints.merkle_root = `sha256:${"0".repeat(64)}`;
  const resBadMerkle = await verifyBundle(badMerkle);
  assert.equal(resBadMerkle.verdict, "UNTRUSTED");
  assert.ok(resBadMerkle.codes().includes("merkle_commit_mismatch"));

  const badTombstone = structuredClone(v28a);
  badTombstone.ns3s_tombstones.revoked_vault_ids = [42, 7];
  const resBadTomb = await verifyBundle(badTombstone);
  assert.equal(resBadTomb.verdict, "UNTRUSTED");
  assert.ok(resBadTomb.codes().includes("tombstone_mismatch"));

  const v28c = parseStrictJson(
    await readFile(path.join(vectorsDir, "28c_w3c_r8_retained_under_obligation.json")),
  );
  const contra = structuredClone(v28c);
  contra.receipts[4].body.spec_ref.erased = true;
  const resContra = await verifyBundle(contra);
  assert.equal(resContra.verdict, "UNTRUSTED");
  assert.ok(resContra.codes().includes("claim_contradiction"));
});
