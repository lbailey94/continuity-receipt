import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const vectorsDir = path.join(repoRoot, "vectors");
const cli = path.join(here, "..", "dist", "cli.js");

async function cliRun(args) {
  try {
    const { stdout } = await run(process.execPath, [cli, ...args]);
    return { code: 0, stdout };
  } catch (error) {
    return { code: error.code, stdout: error.stdout ?? "", stderr: error.stderr ?? "" };
  }
}

test("CLI exits 0 for a trusted vector", async () => {
  const { code, stdout } = await cliRun([path.join(vectorsDir, "01_happy_minimal.json")]);
  assert.equal(code, 0);
  assert.equal(JSON.parse(stdout).verdict, "TRUSTED");
});

test("CLI exits 1 for an untrusted vector", async () => {
  const { code, stdout } = await cliRun([path.join(vectorsDir, "03_tampered_body.json")]);
  assert.equal(code, 1);
  assert.equal(JSON.parse(stdout).verdict, "UNTRUSTED");
});

test("CLI exits 2 for an unreadable bundle", async () => {
  const { code } = await cliRun([path.join(vectorsDir, "missing-file.json")]);
  assert.equal(code, 2);
});

test("CLI refuses duplicate JSON members", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "continuity-receipt-"));
  const file = path.join(directory, "duplicate.json");
  await writeFile(
    file,
    '{"spec":"continuity-receipt/0.4","spec":"continuity-receipt/0.4","receipts":[]}',
    "utf8",
  );
  const { code, stdout } = await cliRun([file]);
  assert.equal(code, 1);
  const result = JSON.parse(stdout);
  assert.equal(result.verdict, "UNTRUSTED");
  assert.equal(result.errors[0].code, "malformed");
});

const HAPPY_HEAD = "sha256:08f42e5529b3eacd461da6832a297c0169af86c919b33f350597b0b2f7805a2d";
const TAMPERED_HEAD = "sha256:ef31a5692ec3351a656506f5469f17614165727e83420d777d20bfb11cd67b6e";
const CHAIN_HEAD_DIGEST = "sha256:3ce3808152cf3fc3d06eab6e60c5bb86ed8c381230d968db522fe7b2fe552999";
const WRONG_HEAD = `sha256:${"0".repeat(64)}`;

test("CLI --expected-head matches prefixed, bare, uppercase, and = form", async () => {
  const bundle = path.join(vectorsDir, "01_happy_minimal.json");
  const bare = HAPPY_HEAD.slice("sha256:".length);
  const upper = `sha256:${bare.toUpperCase()}`;
  for (const args of [
    [bundle, "--expected-head", HAPPY_HEAD],
    [bundle, `--expected-head=${bare}`],
    [bundle, "--expected-head", upper],
  ]) {
    const { code, stdout } = await cliRun(args);
    assert.equal(code, 0);
    const result = JSON.parse(stdout);
    assert.equal(result.verdict, "TRUSTED");
    assert.equal(result.summary.expected_head_match, true);
    assert.equal(result.summary.actual_head_digest, HAPPY_HEAD);
  }
});

test("CLI --expected-head omits summary fields when flag is absent", async () => {
  const { code, stdout } = await cliRun([path.join(vectorsDir, "01_happy_minimal.json")]);
  assert.equal(code, 0);
  const result = JSON.parse(stdout);
  assert.equal("expected_head_match" in result.summary, false);
  assert.equal("actual_head_digest" in result.summary, false);
});

test("CLI --expected-head mismatch and malformed fail closed", async () => {
  const bundle = path.join(vectorsDir, "01_happy_minimal.json");
  for (const bad of [WRONG_HEAD, "not-a-hex-digest"]) {
    const { code, stdout } = await cliRun([bundle, "--expected-head", bad]);
    assert.equal(code, 1);
    const result = JSON.parse(stdout);
    assert.equal(result.verdict, "UNTRUSTED_HEAD_MISMATCH");
    assert.equal(result.summary.expected_head_match, false);
    assert.equal(result.summary.actual_head_digest, HAPPY_HEAD);
    assert.ok(result.errors.some((e) => e.code === "expected_head_mismatch"));
  }
});

test("CLI --expected-head matching head on untrusted bundle stays UNTRUSTED", async () => {
  const { code, stdout } = await cliRun([
    path.join(vectorsDir, "03_tampered_body.json"),
    "--expected-head",
    TAMPERED_HEAD,
  ]);
  assert.equal(code, 1);
  const result = JSON.parse(stdout);
  assert.equal(result.verdict, "UNTRUSTED");
  assert.equal(result.summary.expected_head_match, true);
  assert.equal(result.summary.actual_head_digest, TAMPERED_HEAD);
});

test("CLI --expected-head uses chain_head.digest when present", async () => {
  const { code, stdout } = await cliRun([
    path.join(vectorsDir, "25a_head_valid.json"),
    "--expected-head",
    CHAIN_HEAD_DIGEST,
  ]);
  assert.equal(code, 0);
  const result = JSON.parse(stdout);
  assert.equal(result.verdict, "TRUSTED");
  assert.equal(result.summary.expected_head_match, true);
  assert.equal(result.summary.actual_head_digest, CHAIN_HEAD_DIGEST);
});

test("CLI --expected-head missing value exits 2", async () => {
  const { code } = await cliRun([path.join(vectorsDir, "01_happy_minimal.json"), "--expected-head"]);
  assert.equal(code, 2);
});
