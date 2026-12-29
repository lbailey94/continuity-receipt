/**
 * Read-only `.ns3s` v3 binary header and Law 7 tombstone ledger verifier.
 *
 * Mirrors the wire format, bounds, invariants, and canonical tombstone digest
 * defined in `rust/src/stiefel_ns3s.rs` using only WebCrypto and built-ins.
 */

import { sha256Prefixed } from "./hash.js";

export const NS3S_MAGIC_V1 = new Uint8Array([0x4e, 0x53, 0x33, 0x53, 0x01, 0x00, 0x00, 0x00]);
export const NS3S_MAGIC_V2 = new Uint8Array([0x4e, 0x53, 0x33, 0x53, 0x02, 0x00, 0x00, 0x00]);
export const NS3S_MAGIC_V3 = new Uint8Array([0x4e, 0x53, 0x33, 0x53, 0x03, 0x00, 0x00, 0x00]);

export const MAX_VAULT_BYTES = 16 * 1024 * 1024;
export const MAX_SIDECAR_BYTES = 64 * 1024 * 1024;
export const MAX_LAYER_NAME_BYTES = 4096;
export const MIN_V2_RECORD_BYTES = 8 + 4 + 4 + 4 + 4 + 4;

const HEADER_V3_BYTES = 8 + 4 + 4;
const U64_MAX = (1n << 64n) - 1n;
const TEXT_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export class Ns3sError extends Error {
  readonly code: string;

  constructor(code: string, detail: string) {
    super(`${code}: ${detail}`);
    this.name = "Ns3sError";
    this.code = code;
  }
}

export interface Ns3sVaultHeader {
  vaultId: bigint;
  layerName: string;
  dOut: number;
  dIn: number;
  rank: number;
  balancedGain: number;
  recordBytes: number;
}

export interface Ns3sV3Summary {
  version: 3;
  byteLength: number;
  nRecords: number;
  nRevoked: number;
  activeVaults: Ns3sVaultHeader[];
  activeVaultIds: bigint[];
  revokedVaultIds: bigint[];
  tombstoneLedgerDigest: string;
}

export interface Ns3sVerifyOptions {
  expectedDigest?: string;
  expectedErasureCount?: number | bigint;
  stateCommitment?: Record<string, unknown>;
}

class ByteCursor {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private pos = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get remaining(): number {
    return this.bytes.byteLength - this.pos;
  }

  readSlice(len: number): Uint8Array {
    if (len < 0 || len > this.remaining) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    const end = this.pos + len;
    const out = this.bytes.subarray(this.pos, end);
    this.pos = end;
    return out;
  }

  readU32Le(): number {
    if (this.remaining < 4) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    const val = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return val;
  }

  readU64Le(): bigint {
    if (this.remaining < 8) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    const val = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return val;
  }

  readFiniteF32(field: string, index: number): number {
    if (this.remaining < 4) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    const val = this.view.getFloat32(this.pos, true);
    this.pos += 4;
    if (!Number.isFinite(val)) {
      throw new Ns3sError("non_finite_scale", `non-finite float in ${field} at index ${index}`);
    }
    return val;
  }

  validateFiniteF32Vec(count: number, field: string): void {
    const byteLen = count * 4;
    if (byteLen > this.remaining) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    for (let i = 0; i < count; i++) {
      this.readFiniteF32(field, i);
    }
  }

  skipBytes(count: number): void {
    if (count < 0 || count > this.remaining) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
    }
    this.pos += count;
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function checkedPayloadBytes(dOut: number, dIn: number, rank: number): bigint {
  const r = BigInt(rank);
  return r * 12n + r * BigInt(dOut) + r * BigInt(dIn);
}

/**
 * Compute the deterministic Law 7 tombstone ledger digest.
 *
 * Matches `StiefelVaultLedger::tombstone_ledger_digest` in Rust:
 * `sha256:` over canonical JSON `{"erasure_count":<n>,"revoked_vault_ids":[...]}`.
 */
export async function tombstoneLedgerDigest(
  revokedVaultIds: readonly (bigint | number)[],
): Promise<string> {
  if (!Array.isArray(revokedVaultIds)) {
    throw new Ns3sError("invalid_revoked_id", "revoked_vault_ids must be an array");
  }
  const parts: string[] = [];
  let prev: bigint | null = null;
  for (const rawId of revokedVaultIds) {
    let id: bigint;
    if (typeof rawId === "bigint") {
      id = rawId;
    } else if (typeof rawId === "number" && Number.isSafeInteger(rawId) && rawId >= 0) {
      id = BigInt(rawId);
    } else {
      throw new Ns3sError(
        "invalid_revoked_id",
        "revoked_vault_id must be a u64 bigint or non-negative safe integer",
      );
    }
    if (id < 0n || id > U64_MAX) {
      throw new Ns3sError("invalid_revoked_id", "revoked_vault_id must be a u64 bigint");
    }
    if (prev !== null && id <= prev) {
      throw new Ns3sError(
        "vault_invariant",
        "revoked_vault_ids in NS3S v3 must be strictly sorted and unique",
      );
    }
    prev = id;
    parts.push(id.toString(10));
  }
  const canonical = `{"erasure_count":${parts.length},"revoked_vault_ids":[${parts.join(",")}]}`;
  return sha256Prefixed(TEXT_ENCODER.encode(canonical));
}

/** Parse and validate an `.ns3s` v3 sidecar in read-only mode. */
export async function parseNs3sV3(bytes: Uint8Array): Promise<Ns3sV3Summary> {
  if (!(bytes instanceof Uint8Array)) {
    throw new Ns3sError("invalid_input", "NS3S input must be a Uint8Array");
  }
  const totalLen = bytes.byteLength;
  if (totalLen > MAX_SIDECAR_BYTES) {
    throw new Ns3sError(
      "sidecar_too_large",
      `NS3S sidecar size ${totalLen} exceeds max ${MAX_SIDECAR_BYTES} bytes`,
    );
  }
  if (totalLen < 8) {
    throw new Ns3sError("unexpected_eof", "unexpected end of NS3S input");
  }

  const cursor = new ByteCursor(bytes);
  const magic = cursor.readSlice(8);
  if (!bytesEqual(magic, NS3S_MAGIC_V3)) {
    throw new Ns3sError("invalid_magic", "invalid NS3S v3 magic header");
  }
  if (totalLen < HEADER_V3_BYTES) {
    throw new Ns3sError("unexpected_eof", "unexpected end of NS3S v3 header");
  }

  const nRecords = cursor.readU32Le();
  const nRevoked = cursor.readU32Le();

  const revokedBytes = BigInt(nRevoked) * 8n;
  if (revokedBytes > BigInt(cursor.remaining)) {
    throw new Ns3sError("unexpected_eof", "truncated NS3S v3 revoked_vault_ids section");
  }
  const minNeeded = BigInt(nRecords) * BigInt(MIN_V2_RECORD_BYTES);
  if (minNeeded > BigInt(cursor.remaining)) {
    throw new Ns3sError("unexpected_eof", "truncated NS3S v3 vault records section");
  }

  const activeVaults: Ns3sVaultHeader[] = [];
  const activeIdSet = new Set<bigint>();
  const seenPairs = new Set<string>();

  for (let i = 0; i < nRecords; i++) {
    const vaultId = cursor.readU64Le();
    const nameLen = cursor.readU32Le();
    if (nameLen > MAX_LAYER_NAME_BYTES) {
      throw new Ns3sError("invalid_dimension", "layer_name exceeds MAX_LAYER_NAME_BYTES");
    }
    const nameBytes = cursor.readSlice(nameLen);
    let layerName: string;
    try {
      layerName = UTF8_DECODER.decode(nameBytes);
    } catch {
      throw new Ns3sError("invalid_utf8_layer_name", "NS3S layer name is not valid UTF-8");
    }

    const dOut = cursor.readU32Le();
    const dIn = cursor.readU32Le();
    const rank = cursor.readU32Le();
    if (dOut === 0 || dIn === 0) {
      throw new Ns3sError("invalid_dimension", "d_out and d_in must be non-zero");
    }

    const balancedGain = cursor.readFiniteF32("balanced_gain", 0);

    const payloadBytesBig = checkedPayloadBytes(dOut, dIn, rank);
    const recordBytesBig = BigInt(MIN_V2_RECORD_BYTES) + BigInt(nameLen) + payloadBytesBig;
    if (recordBytesBig > BigInt(MAX_VAULT_BYTES)) {
      throw new Ns3sError(
        "vault_too_large",
        `NS3S vault size ${recordBytesBig.toString()} exceeds max ${MAX_VAULT_BYTES} bytes`,
      );
    }
    if (payloadBytesBig > BigInt(cursor.remaining)) {
      throw new Ns3sError("unexpected_eof", "unexpected end of NS3S vault payload");
    }

    cursor.validateFiniteF32Vec(rank, "s_fp32");
    cursor.validateFiniteF32Vec(rank, "u_scales");
    cursor.validateFiniteF32Vec(rank, "v_scales");
    cursor.skipBytes(rank * dOut);
    cursor.skipBytes(rank * dIn);

    const pairKey = `${vaultId.toString(10)}\0${layerName}`;
    if (seenPairs.has(pairKey)) {
      throw new Ns3sError(
        "duplicate_vault_layer",
        `duplicate active entry for vault_id=${vaultId.toString(10)} layer=${JSON.stringify(layerName)}`,
      );
    }
    seenPairs.add(pairKey);
    activeIdSet.add(vaultId);
    activeVaults.push({
      vaultId,
      layerName,
      dOut,
      dIn,
      rank,
      balancedGain,
      recordBytes: Number(recordBytesBig),
    });
  }

  if (revokedBytes > BigInt(cursor.remaining)) {
    throw new Ns3sError("unexpected_eof", "truncated NS3S v3 revoked_vault_ids section");
  }

  const revokedVaultIds: bigint[] = [];
  let prevId: bigint | null = null;
  for (let i = 0; i < nRevoked; i++) {
    const id = cursor.readU64Le();
    if (prevId !== null && id <= prevId) {
      throw new Ns3sError(
        "vault_invariant",
        "revoked_vault_ids in NS3S v3 must be strictly sorted and unique",
      );
    }
    if (activeIdSet.has(id)) {
      throw new Ns3sError(
        "vault_invariant",
        "revoked_vault_id collides with active vault in NS3S v3",
      );
    }
    prevId = id;
    revokedVaultIds.push(id);
  }

  if (cursor.remaining !== 0) {
    throw new Ns3sError(
      "trailing_bytes",
      `unexpected ${cursor.remaining} trailing bytes in NS3S input`,
    );
  }

  const activeVaultIds = Array.from(activeIdSet).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const digest = await tombstoneLedgerDigest(revokedVaultIds);

  return {
    version: 3,
    byteLength: totalLen,
    nRecords,
    nRevoked,
    activeVaults,
    activeVaultIds,
    revokedVaultIds,
    tombstoneLedgerDigest: digest,
  };
}

/** Verify a CPR `state.commitment` body against the sidecar's Law 7 tombstone ledger. */
export function verifyStateCommitmentErasure(
  summary: Ns3sV3Summary,
  body: Record<string, unknown>,
): void {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new Ns3sError("vault_invariant", "state.commitment body must be a JSON object");
  }
  const rawCount = body["erasure_count"];
  let countBig: bigint;
  if (typeof rawCount === "bigint") {
    if (rawCount < 0n) {
      throw new Ns3sError("vault_invariant", "missing or invalid erasure_count in state.commitment");
    }
    countBig = rawCount;
  } else if (typeof rawCount === "number" && Number.isInteger(rawCount) && rawCount >= 0) {
    countBig = BigInt(rawCount);
  } else {
    throw new Ns3sError(
      "vault_invariant",
      "missing or invalid erasure_count in state.commitment",
    );
  }
  if (countBig !== BigInt(summary.nRevoked)) {
    throw new Ns3sError(
      "erasure_count_mismatch",
      `erasure_count mismatch with tombstone ledger: expected ${summary.nRevoked}, got ${countBig.toString(10)}`,
    );
  }
  const digest = body["erased_ids_digest"];
  if (typeof digest !== "string") {
    throw new Ns3sError(
      "vault_invariant",
      "missing or invalid erased_ids_digest in state.commitment",
    );
  }
  if (digest !== summary.tombstoneLedgerDigest) {
    throw new Ns3sError(
      "tombstone_digest_mismatch",
      "erased_ids_digest mismatch with tombstone ledger",
    );
  }
}

/** Parse an `.ns3s` v3 sidecar and verify optional Law 7 expectations. */
export async function verifyNs3sV3(
  bytes: Uint8Array,
  options?: Ns3sVerifyOptions,
): Promise<Ns3sV3Summary> {
  const summary = await parseNs3sV3(bytes);
  if (options?.expectedErasureCount !== undefined) {
    const exp = options.expectedErasureCount;
    if (
      typeof exp === "bigint"
        ? exp < 0n
        : typeof exp !== "number" || !Number.isInteger(exp) || exp < 0
    ) {
      throw new Ns3sError(
        "vault_invariant",
        "expectedErasureCount must be a non-negative integer",
      );
    }
    if (BigInt(summary.nRevoked) !== BigInt(exp)) {
      throw new Ns3sError(
        "erasure_count_mismatch",
        `expected erasure_count ${exp.toString()}, got ${summary.nRevoked}`,
      );
    }
  }
  if (options?.expectedDigest !== undefined) {
    if (
      typeof options.expectedDigest !== "string" ||
      summary.tombstoneLedgerDigest !== options.expectedDigest
    ) {
      throw new Ns3sError(
        "tombstone_digest_mismatch",
        "tombstone_ledger_digest does not match expected digest",
      );
    }
  }
  if (options?.stateCommitment !== undefined) {
    verifyStateCommitmentErasure(summary, options.stateCommitment);
  }
  return summary;
}
