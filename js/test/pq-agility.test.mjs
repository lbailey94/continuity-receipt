import assert from "node:assert/strict";
import { test } from "node:test";
import {
  SUPPORTED_SIG_ALGS,
  COSE_ALG_TO_NAME,
  ENABLED_SIG_ALGS,
  AlgorithmNotEnabledError,
  UnknownAlgorithmError,
  verifyWithAlg,
  SUPPORTED_HASH_ALGS,
  sha256Prefixed,
  sha384Prefixed,
  sha512Prefixed,
  hashPrefixed,
} from "../dist/index.js";

const MSG = new TextEncoder().encode("continuity-receipt-pq-agility");
const EXPECTED_SHA256 =
  "sha256:b924fa44d666b68b162961558712411b5a8bcaa2e67e87533aaa2d1acb86360b";
const EXPECTED_SHA384 =
  "sha384:8bea4ba1a6347aca24890ccc4e908506e29267a0818a7127792d88796a0dfd24ff33a98ac4511c0dbfcf8a3c10509edb";
const EXPECTED_SHA512 =
  "sha512:9c4e31d599e847b6acef6b8d558b421f9f623d90c0e8fd16f01e6c14586304212876a3c673818395e0edf365d6a91da83448caeff3a4416ef74c5336558f8860";

test("COSE alg registry matches RFC 9964", () => {
  assert.deepEqual(SUPPORTED_SIG_ALGS, {
    ed25519: -8,
    "ml-dsa-44": -48,
    "ml-dsa-65": -49,
    "ml-dsa-87": -50,
  });
  assert.equal(COSE_ALG_TO_NAME[-8], "ed25519");
  assert.equal(COSE_ALG_TO_NAME[-19], "ed25519");
  assert.equal(COSE_ALG_TO_NAME[-48], "ml-dsa-44");
  assert.equal(COSE_ALG_TO_NAME[-49], "ml-dsa-65");
  assert.equal(COSE_ALG_TO_NAME[-50], "ml-dsa-87");
  assert.deepEqual([...ENABLED_SIG_ALGS], ["ed25519"]);
});

test("verifyWithAlg distinguishes not-enabled PQ vs unknown algorithms", async () => {
  for (const [alg, coseId] of [
    ["ml-dsa-44", -48],
    ["ml-dsa-65", -49],
    ["ml-dsa-87", -50],
  ]) {
    await assert.rejects(
      () => verifyWithAlg(alg, "did:key:invalid", MSG, "AAAA"),
      (err) =>
        err instanceof AlgorithmNotEnabledError &&
        err.alg === alg &&
        err.coseId === coseId,
    );
  }
  for (const bad of ["rsa-2048", "ML-DSA-87", ""]) {
    await assert.rejects(
      () => verifyWithAlg(bad, "did:key:invalid", MSG, "AAAA"),
      (err) => err instanceof UnknownAlgorithmError && err.alg === bad,
    );
  }
  assert.equal(await verifyWithAlg("ed25519", "did:key:invalid", MSG, "AAAA"), false);
});

test("hash agility matches cross-runtime vectors", async () => {
  assert.deepEqual([...SUPPORTED_HASH_ALGS], ["sha256", "sha384", "sha512"]);
  assert.equal(await sha256Prefixed(MSG), EXPECTED_SHA256);
  assert.equal(await sha384Prefixed(MSG), EXPECTED_SHA384);
  assert.equal(await sha512Prefixed(MSG), EXPECTED_SHA512);
  assert.equal(await hashPrefixed("sha256", MSG), EXPECTED_SHA256);
  assert.equal(await hashPrefixed("sha384", MSG), EXPECTED_SHA384);
  assert.equal(await hashPrefixed("sha512", MSG), EXPECTED_SHA512);
  await assert.rejects(() => hashPrefixed("md5", MSG), /unsupported hash algorithm/);
});
