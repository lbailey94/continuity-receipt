#!/usr/bin/env node
/**
 * continuity-receipt-verify — offline bundle verifier CLI.
 *
 * Mirrors the Python reference CLI: prints the full result as JSON and exits
 * 0 when the verdict is TRUSTED, 1 otherwise, 2 when the bundle is unreadable.
 */

import { parseStrictJson, StrictJsonError, StrictJsonNestingError } from "./strict_json.js";
import { readFileSync } from "node:fs";
import {
  MAX_BUNDLE_BYTES,
  RevocationError,
  canonicalBytes,
  isPlainObject,
  loadRevocationStatements,
  sha256Prefixed,
  verifyBundle,
} from "./index.js";

interface CliOptions {
  bundle: string;
  requireAnchor: boolean;
  revocations: string[];
  expectedHead: string | null;
}

async function computeBundleHeadDigest(bundle: unknown): Promise<string | undefined> {
  if (!isPlainObject(bundle)) return undefined;
  const chainHead = bundle["chain_head"];
  if (isPlainObject(chainHead) && typeof chainHead["digest"] === "string") {
    return chainHead["digest"];
  }
  const receipts = bundle["receipts"];
  if (!Array.isArray(receipts) || receipts.length === 0) return undefined;
  const last = receipts[receipts.length - 1];
  if (!isPlainObject(last)) return undefined;
  const unsigned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(last)) {
    if (key !== "sig") unsigned[key] = value;
  }
  try {
    return await sha256Prefixed(canonicalBytes(unsigned));
  } catch {
    return undefined;
  }
}

function usage(): string {
  return [
    "usage: continuity-receipt-verify <bundle> [--require-anchor] [--revocations PATH|URL]... [--expected-head DIGEST]",
    "",
    "optional arguments:",
    "  --require-anchor        report PROVISIONAL when the bundle carries no anchor",
    "  --revocations PATH|URL  external revocation list (repeatable)",
    "  --expected-head DIGEST  fail closed unless the bundle head matches this sha256 digest",
    "  --help                  show this help",
    "  --version               print the package version",
  ].join("\n");
}

function parseArgs(argv: string[]): CliOptions | null {
  const options: CliOptions = {
    bundle: "",
    requireAnchor: false,
    revocations: [],
    expectedHead: null,
  };
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index] as string;
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(usage() + "\n");
      return null;
    }
    if (arg === "--version") {
      const metadata = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
      process.stdout.write(String(metadata.version) + "\n");
      return null;
    }
    if (arg === "--require-anchor") {
      options.requireAnchor = true;
      continue;
    }
    if (arg.startsWith("--expected-head=")) {
      options.expectedHead = arg.slice("--expected-head=".length);
      continue;
    }
    if (arg === "--expected-head") {
      const value = argv[++index];
      if (value === undefined) {
        process.stderr.write("error: --expected-head requires a value\n");
        process.exitCode = 2;
        return null;
      }
      options.expectedHead = value;
      continue;
    }
    if (arg === "--revocations") {
      const value = argv[++index];
      if (value === undefined) {
        process.stderr.write("error: --revocations requires a value\n");
        process.exitCode = 2;
        return null;
      }
      options.revocations.push(value);
      continue;
    }
    if (arg.startsWith("-")) {
      process.stderr.write(`error: unrecognized argument: ${arg}\n`);
      process.exitCode = 2;
      return null;
    }
    if (options.bundle !== "") {
      process.stderr.write("error: only one bundle path is accepted\n");
      process.exitCode = 2;
      return null;
    }
    options.bundle = arg;
  }
  if (options.bundle === "") {
    process.stderr.write(usage() + "\n");
    process.exitCode = 2;
    return null;
  }
  return options;
}

async function main(argv: string[]): Promise<number> {
  const options = parseArgs(argv);
  if (options === null) return typeof process.exitCode === "number" ? process.exitCode : 2;

  let external: unknown[] | null = null;
  if (options.revocations.length > 0) {
    const merged: unknown[] = [];
    for (const source of options.revocations) {
      let statements: unknown[];
      try {
        statements = await loadRevocationStatements(source);
      } catch (error) {
        const failure =
          error instanceof RevocationError
            ? { code: error.code, detail: error.message }
            : { code: "revocations_unreachable", detail: String(error) };
        process.stdout.write(
          JSON.stringify({ verdict: "INSUFFICIENT_EVIDENCE", errors: [failure] }, null, 2) + "\n",
        );
        return 1;
      }
      merged.push(...statements);
    }
    external = merged;
  }

  const fs = await import("node:fs/promises");
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await fs.readFile(options.bundle));
  } catch (error) {
    process.stderr.write(`error: cannot read bundle: ${(error as Error).message}\n`);
    return 2;
  }
  if (bytes.length > MAX_BUNDLE_BYTES) {
    process.stdout.write(
      JSON.stringify(
        {
          verdict: "UNTRUSTED",
          errors: [
            {
              code: "bundle_too_large",
              detail: `${bytes.length} bytes exceeds limit ${MAX_BUNDLE_BYTES}`,
            },
          ],
        },
        null,
        2,
      ) + "\n",
    );
    return 1;
  }

  let bundle: unknown;
  try {
    bundle = parseStrictJson(bytes);
  } catch (error) {
    const failure =
      error instanceof StrictJsonNestingError
        ? { code: "nesting_too_deep", detail: "JSON nesting exceeds the parser limit" }
        : error instanceof StrictJsonError
          ? { code: "malformed", detail: `bundle is not valid JSON: ${error.message}` }
          : { code: "malformed", detail: `bundle is not valid JSON: ${(error as Error).message}` };
    process.stdout.write(
      JSON.stringify({ verdict: "UNTRUSTED", errors: [failure] }, null, 2) + "\n",
    );
    return 1;
  }

  const result = await verifyBundle(bundle, {
    requireAnchor: options.requireAnchor,
    externalRevocations: external,
  });
  const output: Record<string, unknown> = result.asDict() as Record<string, unknown>;
  let headOk = true;
  if (options.expectedHead !== null) {
    const expectedRaw = options.expectedHead;
    const normExpected = expectedRaw.startsWith("sha256:")
      ? expectedRaw
      : `sha256:${expectedRaw}`;
    const isValidHex =
      normExpected.length === 71 && /^[0-9a-fA-F]{64}$/.test(normExpected.slice(7));
    const actual = await computeBundleHeadDigest(bundle);
    if (!isValidHex || actual !== normExpected.toLowerCase()) {
      headOk = false;
      output["verdict"] = "UNTRUSTED_HEAD_MISMATCH";
      const errs = Array.isArray(output["errors"]) ? (output["errors"] as unknown[]) : [];
      errs.push({
        code: "expected_head_mismatch",
        detail: `expected head ${normExpected}, got ${actual ?? "<none>"}`,
      });
      output["errors"] = errs;
    }
    const summary = output["summary"];
    if (isPlainObject(summary)) {
      summary["expected_head_match"] = headOk;
      if (actual !== undefined) {
        summary["actual_head_digest"] = actual;
      }
    }
  }
  process.stdout.write(JSON.stringify(output, null, 2) + "\n");
  return headOk && result.verdict === "TRUSTED" ? 0 : 1;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    process.stderr.write(`error: ${(error as Error).stack ?? String(error)}\n`);
    process.exitCode = 2;
  },
);
