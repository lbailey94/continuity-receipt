import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ANCHOR_TYPES,
  CborError,
  cborDecode,
  cborEncode,
  verifyCoseSign1Statement,
  verifyScittReceipt,
} from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCITT_VECTORS = path.resolve(HERE, "../../vectors/scitt");

test("scitt anchor type is registered in TS verifier", () => {
  assert.ok(ANCHOR_TYPES.includes("scitt"));
});

test("cborEncode/cborDecode deterministic ordering and strict rejections", () => {
  const map = new Map([
    [-8, "a"],
    [15, "b"],
    [1, "c"],
    [-1, "d"],
  ]);
  const encoded = cborEncode(map);
  const decoded = cborDecode(encoded);
  assert.ok(decoded instanceof Map);
  assert.deepEqual([...decoded.keys()], [1, 15, -1, -8]);

  // Non-minimal integer
  assert.throws(() => cborDecode(Uint8Array.of(0x18, 0x05)), CborError);
  // Unsorted map keys
  assert.throws(() => cborDecode(Uint8Array.of(0xa2, 0x02, 0x01, 0x01, 0x01)), CborError);
  // Duplicate map keys
  assert.throws(() => cborDecode(Uint8Array.of(0xa2, 0x01, 0x01, 0x01, 0x02)), CborError);
  // Trailing bytes
  assert.throws(() => cborDecode(Uint8Array.of(0x01, 0x00)), CborError);
});

test("shared SCITT COSE_Sign1/vdp vectors match manifest", async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(SCITT_VECTORS, "manifest.json"), "utf8"));
  const issuerDid = manifest.issuer_did;
  const tsDid = manifest.ts_did;

  for (const entry of manifest.vectors) {
    const raw = new Uint8Array(fs.readFileSync(path.join(SCITT_VECTORS, entry.file)));
    let res;
    if (entry.kind === "statement") {
      res = await verifyCoseSign1Statement(raw, entry.expected_valid ? issuerDid : null);
    } else {
      const stmtRaw = new Uint8Array(fs.readFileSync(path.join(SCITT_VECTORS, entry.statement)));
      res = await verifyScittReceipt(raw, stmtRaw, tsDid);
    }
    assert.equal(res.valid, entry.expected_valid, `${entry.file}: ${JSON.stringify(res.errors)}`);
    if (entry.expected_alg !== undefined) {
      assert.equal(res.alg, entry.expected_alg, entry.file);
    }
    if (entry.expected_error === null) {
      assert.deepEqual(res.errors, [], entry.file);
    } else {
      assert.deepEqual(res.errors, [entry.expected_error], entry.file);
    }
    if (entry.expected_valid && entry.kind === "receipt") {
      assert.equal(res.treeSize, entry.tree_size);
      assert.equal(res.leafIndex, entry.leaf_index);
      assert.ok(res.merkleRoot && res.merkleRoot.startsWith("sha256:"));
    }
  }
});
