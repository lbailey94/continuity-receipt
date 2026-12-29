/**
 * Selective disclosure & salted per-field Merkle commitment + NS3S v3
 * tombstone helpers (parity with `continuity_receipt/disclose.py` and
 * `rust/src/disclose.rs`).
 */

import { canonicalBytes, compareCodePoints } from "./canon.js";
import { sha256Prefixed, toHex } from "./hash.js";
import {
  computeMerkleRootFromProof,
  merkleLeafHash,
  merkleNodeHash,
} from "./scitt.js";

export const ERASURE_DISPOSITIONS = [
  "erased",
  "retained_under_obligation",
] as const;

export type ErasureDisposition = (typeof ERASURE_DISPOSITIONS)[number];

export interface SaltedMerkleProof {
  merkle_root: string;
  leaf_index: number;
  tree_size: number;
  merkle_path: string[];
}

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export function isSha256Prefixed(value: unknown): value is string {
  return typeof value === "string" && SHA256_RE.test(value);
}

function decodeSha256Prefixed(value: string): Uint8Array {
  if (!isSha256Prefixed(value)) {
    throw new Error(`malformed sha256 digest: ${value}`);
  }
  const hex = value.slice("sha256:".length);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** RFC 6962 salted per-field Merkle leaf hash binding `path` and `commit`. */
export async function saltedMerkleLeafHash(
  path: string,
  commit: string,
): Promise<Uint8Array> {
  if (typeof path !== "string" || path.length === 0 || !isSha256Prefixed(commit)) {
    throw new Error("invalid path or commit for salted merkle leaf");
  }
  const payload = canonicalBytes({ commit, path });
  return merkleLeafHash(payload);
}

async function buildMerkleProofForIndex(
  leafHashes: Uint8Array[],
  start: number,
  end: number,
  target: number,
): Promise<[Uint8Array, string[]]> {
  const size = end - start;
  if (size === 1) {
    return [leafHashes[start] as Uint8Array, []];
  }
  let k = 1;
  while (k * 2 < size) {
    k *= 2;
  }
  const mid = start + k;
  if (target < mid) {
    const [leftHash, path] = await buildMerkleProofForIndex(
      leafHashes,
      start,
      mid,
      target,
    );
    const [rightHash] = await buildMerkleProofForIndex(
      leafHashes,
      mid,
      end,
      mid,
    );
    path.push(`sha256:${toHex(rightHash)}`);
    return [await merkleNodeHash(leftHash, rightHash), path];
  }
  const [leftHash] = await buildMerkleProofForIndex(
    leafHashes,
    start,
    mid,
    start,
  );
  const [rightHash, path] = await buildMerkleProofForIndex(
    leafHashes,
    mid,
    end,
    target,
  );
  path.push(`sha256:${toHex(leftHash)}`);
  return [await merkleNodeHash(leftHash, rightHash), path];
}

/** Build a salted per-field Merkle tree over `(path, commit)` pairs sorted by `path`. */
export async function buildSaltedMerkleTree(
  leaves: Array<[string, string]>,
): Promise<[string, Record<string, SaltedMerkleProof>]> {
  if (leaves.length === 0) {
    throw new Error("cannot build salted merkle tree from empty leaves");
  }
  const ordered = [...leaves].sort((a, b) => compareCodePoints(a[0], b[0]));
  const seen = new Set<string>();
  const leafHashes: Uint8Array[] = [];
  for (const [path, commit] of ordered) {
    if (seen.has(path)) {
      throw new Error(`duplicate path in merkle tree: ${path}`);
    }
    seen.add(path);
    leafHashes.push(await saltedMerkleLeafHash(path, commit));
  }

  const treeSize = ordered.length;
  const [rootBytes] = await buildMerkleProofForIndex(leafHashes, 0, treeSize, 0);
  const rootStr = `sha256:${toHex(rootBytes)}`;
  const proofs: Record<string, SaltedMerkleProof> = {};
  for (let idx = 0; idx < ordered.length; idx++) {
    const [path] = ordered[idx] as [string, string];
    const [r, merklePath] = await buildMerkleProofForIndex(
      leafHashes,
      0,
      treeSize,
      idx,
    );
    if (`sha256:${toHex(r)}` !== rootStr) {
      throw new Error("merkle root mismatch during construction");
    }
    proofs[path] = {
      merkle_root: rootStr,
      leaf_index: idx,
      tree_size: treeSize,
      merkle_path: merklePath,
    };
  }
  return [rootStr, proofs];
}

/** Verify a salted per-field Merkle inclusion proof. */
export async function verifySaltedMerkleProof(
  path: string,
  commit: unknown,
  merkleRoot: unknown,
  leafIndex: unknown,
  treeSize: unknown,
  merklePath: unknown,
): Promise<boolean> {
  if (!isSha256Prefixed(commit) || !isSha256Prefixed(merkleRoot)) {
    return false;
  }
  if (
    typeof leafIndex !== "number" ||
    !Number.isInteger(leafIndex) ||
    leafIndex < 0 ||
    typeof treeSize !== "number" ||
    !Number.isInteger(treeSize) ||
    treeSize < 1 ||
    !Array.isArray(merklePath)
  ) {
    return false;
  }
  try {
    const leafHash = await saltedMerkleLeafHash(path, commit);
    const pathHashes = merklePath.map((entry) => {
      if (typeof entry !== "string") {
        throw new Error("malformed merkle_path element");
      }
      return decodeSha256Prefixed(entry);
    });
    const computed = await computeMerkleRootFromProof(
      leafHash,
      leafIndex,
      treeSize,
      pathHashes,
    );
    return `sha256:${toHex(computed)}` === merkleRoot;
  } catch {
    return false;
  }
}

/** Compute Law 7 NS3S v3 tombstone ledger digest over strictly sorted unique IDs. */
export async function tombstoneLedgerDigest(
  revokedVaultIds: number[],
): Promise<string> {
  if (!Array.isArray(revokedVaultIds)) {
    throw new Error("revoked_vault_ids must be an array");
  }
  let prev: number | null = null;
  for (const vid of revokedVaultIds) {
    if (typeof vid !== "number" || !Number.isInteger(vid) || vid < 0) {
      throw new Error("revoked_vault_ids must contain non-negative integers");
    }
    if (prev !== null && vid <= prev) {
      throw new Error("revoked_vault_ids must be strictly sorted and unique");
    }
    prev = vid;
  }
  const payload = canonicalBytes({
    erasure_count: revokedVaultIds.length,
    revoked_vault_ids: revokedVaultIds,
  });
  return sha256Prefixed(payload);
}
