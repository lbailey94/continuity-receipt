import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AlgorithmNotEnabledError,
  clearMlDsa87Provider,
  COSE_KTY_AKP,
  DeterministicMockMlDsa87Provider,
  getMlDsa87Provider,
  ML_DSA_87_COSE_ALG,
  ML_DSA_87_PUBLIC_KEY_LEN,
  ML_DSA_87_SEED_LEN,
  ML_DSA_87_SIGNATURE_LEN,
  mldsa87KidFromPubkey,
  MlDsa87ValidationError,
  registerMlDsa87Provider,
  signMlDsa87,
  validateCoSignEntries,
  validateMlDsa87PublicKey,
  validateMlDsa87Seed,
  validateMlDsa87Signature,
  verifyCoseSign1Statement,
  verifyMlDsa87,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PQ_DIR = path.resolve(__dirname, "../../vectors/pq");

test.afterEach(() => {
  clearMlDsa87Provider();
});

test("FIPS 204 ML-DSA-87 constants and strict length validation", () => {
  assert.equal(ML_DSA_87_COSE_ALG, -50);
  assert.equal(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
  assert.equal(ML_DSA_87_SIGNATURE_LEN, 4627);
  assert.equal(ML_DSA_87_SEED_LEN, 32);
  assert.equal(COSE_KTY_AKP, 7);

  assert.throws(
    () => validateMlDsa87PublicKey(new Uint8Array(2591)),
    (err) => err instanceof MlDsa87ValidationError && err.message === "invalid_public_key_length:2591",
  );
  assert.throws(
    () => validateMlDsa87Signature(new Uint8Array(4626)),
    (err) => err instanceof MlDsa87ValidationError && err.message === "invalid_signature_length:4626",
  );
  assert.throws(
    () => validateMlDsa87Seed(new Uint8Array(31)),
    (err) => err instanceof MlDsa87ValidationError && err.message === "invalid_seed_length:31",
  );
});

test("default runtime has no ML-DSA-87 provider", async () => {
  assert.equal(getMlDsa87Provider(), null);
  await assert.rejects(
    () => signMlDsa87(new Uint8Array(32), new Uint8Array([1, 2, 3])),
    AlgorithmNotEnabledError,
  );
  await assert.rejects(
    () => verifyMlDsa87(new Uint8Array(2592), new Uint8Array([1, 2, 3]), new Uint8Array(4627)),
    AlgorithmNotEnabledError,
  );
});

test("vectors/pq parity with and without ML-DSA-87 provider", async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(PQ_DIR, "manifest.json"), "utf8"));
  const pk = new Uint8Array(fs.readFileSync(path.join(PQ_DIR, manifest.public_key_file)));
  assert.equal(pk.length, ML_DSA_87_PUBLIC_KEY_LEN);
  assert.equal(await mldsa87KidFromPubkey(pk), manifest.kid);

  const provider = new DeterministicMockMlDsa87Provider();
  for (const entry of manifest.vectors) {
    const bytes = new Uint8Array(fs.readFileSync(path.join(PQ_DIR, entry.file)));

    const resOff = await verifyCoseSign1Statement(bytes);
    assert.equal(resOff.valid, entry.expected_valid_without_provider, entry.file);
    assert.equal(resOff.alg, "ml-dsa-87", entry.file);
    assert.equal(resOff.coseAlg, -50, entry.file);
    assert.ok(resOff.errors.includes(entry.expected_error_without_provider), entry.file);

    const resOn = await verifyCoseSign1Statement(bytes, null, new Uint8Array(), {
      mldsa87Provider: provider,
      mldsa87PublicKey: pk,
    });
    assert.equal(resOn.valid, entry.expected_valid_with_provider, `${entry.file}: ${resOn.errors}`);
    if (entry.expected_error_with_provider === null) {
      assert.deepEqual(resOn.errors, [], entry.file);
      assert.equal(resOn.kid, manifest.kid, entry.file);
    } else {
      assert.ok(
        resOn.errors.includes(entry.expected_error_with_provider),
        `${entry.file}: expected ${entry.expected_error_with_provider}, got ${resOn.errors}`,
      );
    }
  }
});

test("process-wide registration and hybrid co-sign metadata readiness", async () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(PQ_DIR, "manifest.json"), "utf8"));
  const pk = new Uint8Array(fs.readFileSync(path.join(PQ_DIR, manifest.public_key_file)));
  const bytes = new Uint8Array(fs.readFileSync(path.join(PQ_DIR, "01_mldsa87_statement_valid.cbor")));

  registerMlDsa87Provider(new DeterministicMockMlDsa87Provider());
  const res = await verifyCoseSign1Statement(bytes, null, new Uint8Array(), {
    mldsa87PublicKey: pk,
  });
  assert.equal(res.valid, true);
  assert.deepEqual(res.errors, []);

  const cosignDoc = JSON.parse(
    fs.readFileSync(path.join(PQ_DIR, "05_mldsa87_cosign_metadata.json"), "utf8"),
  );
  const summary = validateCoSignEntries(cosignDoc.sigs);
  assert.equal(summary.valid, true);
  assert.equal(summary.isHybrid, true);
  assert.equal(summary.hasPq, true);
  assert.deepEqual(summary.algs, ["ed25519", "ml-dsa-87"]);

  const dupSummary = validateCoSignEntries([...cosignDoc.sigs, cosignDoc.sigs[0]]);
  assert.equal(dupSummary.valid, false);
  assert.ok(dupSummary.errors.some((e) => e.startsWith("duplicate_cosig:")));
});
