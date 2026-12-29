import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ASSURANCE_PROFILE_1_0,
  SIGNATURE_MEANINGS,
  parseStrictJson,
  verifyBundle,
} from "../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const happyPath = path.join(repoRoot, "vectors", "01_happy_minimal.json");

const VALID_DIGEST = `sha256:${"a".repeat(64)}`;
const WORKLOAD_KEY = "did:key:z6MkwWorkloadAgent11111111111111111111111111111";
const HUMAN_KEY = "did:key:z6MkhHumanReviewer2222222222222222222222222222";

async function loadHappy() {
  return parseStrictJson(await readFile(happyPath));
}

function makeBinding(meaning = "approved") {
  return {
    workload_actor: {
      key_id: WORKLOAD_KEY,
      public_key: "ed25519:workload_pub_abc",
      binary_digest: VALID_DIGEST,
    },
    human_authority: {
      key_id: HUMAN_KEY,
      public_key: "ed25519:human_pub_xyz",
    },
    signature_meaning: meaning,
  };
}

test("valid authority_binding and review_gates for all signature_meanings", async () => {
  for (const meaning of SIGNATURE_MEANINGS) {
    const bundle = await loadHappy();
    bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
    bundle.authority_binding = makeBinding(meaning);
    bundle.review_gates = [
      {
        gate_id: "gate-1",
        human_authority: { key_id: HUMAN_KEY },
        signature_meaning: meaning,
        reviewed_at: "2026-01-01T00:00:00Z",
      },
    ];
    const res = await verifyBundle(bundle);
    assert.deepEqual(res.errors, []);
    assert.notEqual(res.verdict, "UNTRUSTED");
  }
});

test("workload key masquerading as human_authority is rejected", async () => {
  for (const field of ["key_id", "public_key"]) {
    const bundle = await loadHappy();
    bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
    const binding = makeBinding("approved");
    binding.human_authority[field] = binding.workload_actor[field];
    bundle.authority_binding = binding;
    const res = await verifyBundle(bundle);
    assert.equal(res.verdict, "UNTRUSTED");
    assert.ok(res.codes().includes("authority_agent_mismatch"));
  }
});

test("review_gate reusing bundle workload key is rejected", async () => {
  const bundle = await loadHappy();
  bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
  bundle.authority_binding = makeBinding("authored");
  bundle.review_gates = [
    {
      gate_id: "gate-spoof",
      human_authority: { key_id: WORKLOAD_KEY },
      signature_meaning: "approved",
    },
  ];
  const res = await verifyBundle(bundle);
  assert.equal(res.verdict, "UNTRUSTED");
  assert.ok(res.codes().includes("authority_agent_mismatch"));
});

test("invalid signature_meaning is rejected", async () => {
  for (const bad of ["endorsed", "", null, 42]) {
    const bundle = await loadHappy();
    bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
    bundle.authority_binding = makeBinding("approved");
    bundle.authority_binding.signature_meaning = bad;
    const res = await verifyBundle(bundle);
    assert.equal(res.verdict, "UNTRUSTED");
    assert.ok(res.codes().includes("malformed"));
  }
});

test("missing or invalid binary_digest on workload_actor is rejected", async () => {
  for (const bad of [undefined, "", "sha256:short"]) {
    const bundle = await loadHappy();
    bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
    const binding = makeBinding("authored");
    if (bad === undefined) {
      delete binding.workload_actor.binary_digest;
    } else {
      binding.workload_actor.binary_digest = bad;
    }
    bundle.authority_binding = binding;
    const res = await verifyBundle(bundle);
    assert.equal(res.verdict, "UNTRUSTED");
    assert.ok(res.codes().includes("malformed"));
  }
});

test("unsupported assurance_profile is rejected", async () => {
  const bundle = await loadHappy();
  bundle.assurance_profile = "CPR-Assurance/9.9";
  bundle.authority_binding = makeBinding("approved");
  const res = await verifyBundle(bundle);
  assert.equal(res.verdict, "UNTRUSTED");
  assert.ok(res.codes().includes("version_unsupported"));
});

test("assurance_profile without binding or gates is rejected", async () => {
  const bundle = await loadHappy();
  bundle.assurance_profile = ASSURANCE_PROFILE_1_0;
  const res = await verifyBundle(bundle);
  assert.equal(res.verdict, "UNTRUSTED");
  assert.ok(res.codes().includes("malformed"));
});

test("receipt-level authority_binding is validated", async () => {
  const bundle = await loadHappy();
  const binding = makeBinding("amended");
  binding.human_authority.key_id = WORKLOAD_KEY;
  bundle.receipts[0].authority_binding = binding;
  const res = await verifyBundle(bundle);
  assert.equal(res.verdict, "UNTRUSTED");
  assert.ok(res.codes().includes("authority_agent_mismatch"));
});
