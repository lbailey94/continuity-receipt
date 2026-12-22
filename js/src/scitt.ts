/**
 * Deterministic CBOR (RFC 8949 §4.2) and SCITT COSE_Sign1 (RFC 9052/9597/9942/9943).
 *
 * Zero new runtime dependencies: uses built-in WebCrypto / `hash.ts` / `keys.ts`.
 */
import { sha256, sha256Prefixed, toHex } from "./hash.js";
import { COSE_ALG_TO_NAME, ENABLED_SIG_ALGS, verifyWithAlg } from "./keys.js";
import {
  getMlDsa87Provider,
  ML_DSA_87_ALG_NAME,
  type MlDsa87Provider,
  verifyMlDsa87Bound,
} from "./mldsa87.js";

export interface ScittVerifyOptions {
  mldsa87Provider?: MlDsa87Provider | null;
  mldsa87PublicKey?: Uint8Array | null;
}

export const MEDIA_TYPE_SIGNED_STATEMENT = "application/scitt-statement+cose";
export const MEDIA_TYPE_SCITT_RECEIPT = "application/scitt-receipt+cose";
export const MEDIA_TYPE_JSON = "application/json";

export const COSE_SIGN1_TAG = 18;
export const HDR_ALG = 1;
export const HDR_CONTENT_TYPE = 3;
export const HDR_KID = 4;
export const HDR_CWT_CLAIMS = 15;
export const HDR_VDP = 396;

export const CWT_ISS = 1;
export const CWT_SUB = 2;
export const CWT_IAT = 6;

export const VDP_TREE_SIZE = -1;
export const VDP_LEAF_INDEX = -2;
export const VDP_INCLUSION_PATH = -3;

export class CborError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CborError";
  }
}

export class CborTag {
  readonly tag: number;
  readonly value: unknown;
  constructor(tag: number, value: unknown) {
    this.tag = tag;
    this.value = value;
  }
}

export interface CoseVerifyResult {
  valid: boolean;
  alg: string | null;
  coseAlg: number | null;
  kid: string | null;
  contentType: string | null;
  cwtClaims: Map<number, unknown>;
  payloadDigest: string | null;
  merkleRoot: string | null;
  treeSize: number | null;
  leafIndex: number | null;
  errors: string[];
}

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: true });

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function b64uEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function encodeHead(major: number, arg: bigint): Uint8Array {
  if (arg < 0n) throw new CborError(`negative CBOR argument: ${arg}`);
  const prefix = major << 5;
  if (arg < 24n) return Uint8Array.of(prefix | Number(arg));
  if (arg <= 0xffn) return Uint8Array.of(prefix | 24, Number(arg));
  if (arg <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = prefix | 25;
    new DataView(out.buffer).setUint16(1, Number(arg), false);
    return out;
  }
  if (arg <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = prefix | 26;
    new DataView(out.buffer).setUint32(1, Number(arg), false);
    return out;
  }
  if (arg <= 0xffffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = prefix | 27;
    new DataView(out.buffer).setBigUint64(1, arg, false);
    return out;
  }
  throw new CborError(`CBOR integer out of 64-bit range: ${arg}`);
}

export function cborEncode(value: unknown): Uint8Array {
  if (value instanceof CborTag) {
    return concatBytes([encodeHead(6, BigInt(value.tag)), cborEncode(value.value)]);
  }
  if (typeof value === "boolean") {
    return Uint8Array.of(value ? 0xf5 : 0xf4);
  }
  if (value === null) {
    return Uint8Array.of(0xf6);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new CborError(`non-integer CBOR number: ${value}`);
    const bi = BigInt(value);
    return bi >= 0n ? encodeHead(0, bi) : encodeHead(1, -1n - bi);
  }
  if (typeof value === "bigint") {
    return value >= 0n ? encodeHead(0, value) : encodeHead(1, -1n - value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes([encodeHead(2, BigInt(value.length)), value]);
  }
  if (typeof value === "string") {
    const raw = UTF8_ENC.encode(value);
    return concatBytes([encodeHead(3, BigInt(raw.length)), raw]);
  }
  if (Array.isArray(value)) {
    const chunks = [encodeHead(4, BigInt(value.length))];
    for (const item of value) chunks.push(cborEncode(item));
    return concatBytes(chunks);
  }
  if (value instanceof Map) {
    const pairs: Array<[Uint8Array, Uint8Array]> = [];
    for (const [k, v] of value.entries()) {
      pairs.push([cborEncode(k), cborEncode(v)]);
    }
    pairs.sort((a, b) => compareBytes(a[0], b[0]));
    for (let i = 1; i < pairs.length; i++) {
      if (compareBytes(pairs[i]![0], pairs[i - 1]![0]) === 0) {
        throw new CborError("duplicate CBOR map key");
      }
    }
    const chunks = [encodeHead(5, BigInt(pairs.length))];
    for (const [ek, ev] of pairs) {
      chunks.push(ek, ev);
    }
    return concatBytes(chunks);
  }
  throw new CborError(`unsupported CBOR type: ${typeof value}`);
}

interface DecodeState {
  data: Uint8Array;
  view: DataView;
  pos: number;
}

function readArg(state: DecodeState, ai: number): bigint {
  if (ai < 24) return BigInt(ai);
  if (ai === 24) {
    if (state.pos + 1 > state.data.length) throw new CborError("truncated CBOR 1-byte argument");
    const val = state.data[state.pos]!;
    state.pos += 1;
    if (val < 24) throw new CborError("non-minimal CBOR 1-byte integer");
    return BigInt(val);
  }
  if (ai === 25) {
    if (state.pos + 2 > state.data.length) throw new CborError("truncated CBOR 2-byte argument");
    const val = state.view.getUint16(state.pos, false);
    state.pos += 2;
    if (val <= 0xff) throw new CborError("non-minimal CBOR 2-byte integer");
    return BigInt(val);
  }
  if (ai === 26) {
    if (state.pos + 4 > state.data.length) throw new CborError("truncated CBOR 4-byte argument");
    const val = state.view.getUint32(state.pos, false);
    state.pos += 4;
    if (val <= 0xffff) throw new CborError("non-minimal CBOR 4-byte integer");
    return BigInt(val);
  }
  if (ai === 27) {
    if (state.pos + 8 > state.data.length) throw new CborError("truncated CBOR 8-byte argument");
    const val = state.view.getBigUint64(state.pos, false);
    state.pos += 8;
    if (val <= 0xffffffffn) throw new CborError("non-minimal CBOR 8-byte integer");
    return val;
  }
  throw new CborError(`unsupported CBOR additional info: ${ai}`);
}

function decodeItem(state: DecodeState, depth: number): unknown {
  if (depth > 64) throw new CborError("CBOR nesting depth exceeded");
  if (state.pos >= state.data.length) throw new CborError("unexpected end of CBOR input");
  const initial = state.data[state.pos]!;
  state.pos += 1;
  const major = initial >> 5;
  const ai = initial & 0x1f;

  if (major === 7) {
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22) return null;
    throw new CborError(`unsupported CBOR simple/float value: ai=${ai}`);
  }

  const arg = readArg(state, ai);
  if (major === 0) return Number(arg);
  if (major === 1) return Number(-1n - arg);
  if (major === 2) {
    const len = Number(arg);
    if (state.pos + len > state.data.length) throw new CborError("truncated CBOR byte string");
    const slice = state.data.slice(state.pos, state.pos + len);
    state.pos += len;
    return slice;
  }
  if (major === 3) {
    const len = Number(arg);
    if (state.pos + len > state.data.length) throw new CborError("truncated CBOR text string");
    const raw = state.data.slice(state.pos, state.pos + len);
    state.pos += len;
    try {
      return UTF8_DEC.decode(raw);
    } catch {
      throw new CborError("invalid UTF-8 in CBOR text string");
    }
  }
  if (major === 4) {
    const count = Number(arg);
    const items: unknown[] = [];
    for (let i = 0; i < count; i++) items.push(decodeItem(state, depth + 1));
    return items;
  }
  if (major === 5) {
    const count = Number(arg);
    const map = new Map<unknown, unknown>();
    let prevKey: Uint8Array | null = null;
    for (let i = 0; i < count; i++) {
      const kStart = state.pos;
      const key = decodeItem(state, depth + 1);
      const keyBytes = state.data.slice(kStart, state.pos);
      if (prevKey !== null) {
        const cmp = compareBytes(keyBytes, prevKey);
        if (cmp === 0) throw new CborError("duplicate CBOR map key");
        if (cmp < 0) throw new CborError("non-canonical CBOR map key order");
      }
      prevKey = keyBytes;
      const val = decodeItem(state, depth + 1);
      map.set(key, val);
    }
    return map;
  }
  if (major === 6) {
    return new CborTag(Number(arg), decodeItem(state, depth + 1));
  }
  throw new CborError(`unknown CBOR major type: ${major}`);
}

export function cborDecode(data: Uint8Array): unknown {
  const state: DecodeState = {
    data,
    view: new DataView(data.buffer, data.byteOffset, data.byteLength),
    pos: 0,
  };
  const value = decodeItem(state, 0);
  if (state.pos !== data.length) {
    throw new CborError(`trailing CBOR bytes: ${data.length - state.pos}`);
  }
  return value;
}

export async function merkleLeafHash(data: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes([Uint8Array.of(0x00), data]));
}

export async function merkleNodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  if (left.length !== 32 || right.length !== 32) {
    throw new Error("Merkle node inputs must be 32 bytes each");
  }
  return sha256(concatBytes([Uint8Array.of(0x01), left, right]));
}

export async function computeMerkleRootFromProof(
  leafHash: Uint8Array,
  leafIndex: number,
  treeSize: number,
  inclusionPath: Uint8Array[],
): Promise<Uint8Array> {
  if (leafHash.length !== 32) throw new Error("leafHash must be 32 bytes");
  if (!Number.isInteger(treeSize) || treeSize < 1) throw new Error("treeSize must be >= 1");
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
    throw new Error("leafIndex must satisfy 0 <= leafIndex < treeSize");
  }
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leafHash;
  for (const p of inclusionPath) {
    if (!(p instanceof Uint8Array) || p.length !== 32) {
      throw new Error("each inclusionPath element must be 32 bytes");
    }
    if (sn === 0) throw new Error("inclusionPath has extra elements");
    if ((fn & 1) === 1 || fn === sn) {
      r = await merkleNodeHash(p, r);
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = await merkleNodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  if (sn !== 0) throw new Error("inclusionPath is incomplete for treeSize");
  return r;
}

function emptyResult(): CoseVerifyResult {
  return {
    valid: false,
    alg: null,
    coseAlg: null,
    kid: null,
    contentType: null,
    cwtClaims: new Map(),
    payloadDigest: null,
    merkleRoot: null,
    treeSize: null,
    leafIndex: null,
    errors: [],
  };
}

function sigStructure(protectedBstr: Uint8Array, payloadBstr: Uint8Array, externalAad: Uint8Array): Uint8Array {
  return cborEncode(["Signature1", protectedBstr, externalAad, payloadBstr]);
}

function unwrapCoseSign1(coseBytes: Uint8Array): {
  protectedBstr: Uint8Array;
  unprotected: Map<unknown, unknown>;
  payloadBstr: Uint8Array;
  sigBytes: Uint8Array;
  protectedMap: Map<unknown, unknown>;
} {
  const obj = cborDecode(coseBytes);
  if (!(obj instanceof CborTag) || obj.tag !== COSE_SIGN1_TAG) {
    throw new CborError("expected CBOR tag 18 (COSE_Sign1)");
  }
  if (!Array.isArray(obj.value) || obj.value.length !== 4) {
    throw new CborError("COSE_Sign1 must be a 4-element array");
  }
  const [protectedBstr, unprotected, payloadBstr, sigBytes] = obj.value;
  if (!(protectedBstr instanceof Uint8Array)) throw new CborError("COSE_Sign1 protected header must be bstr");
  if (!(unprotected instanceof Map)) throw new CborError("COSE_Sign1 unprotected header must be map");
  if (!(payloadBstr instanceof Uint8Array)) throw new CborError("COSE_Sign1 payload must be bstr");
  if (!(sigBytes instanceof Uint8Array)) throw new CborError("COSE_Sign1 signature must be bstr");
  const decoded = protectedBstr.length > 0 ? cborDecode(protectedBstr) : new Map();
  if (!(decoded instanceof Map)) throw new CborError("COSE_Sign1 decoded protected header must be map");
  return { protectedBstr, unprotected, payloadBstr, sigBytes, protectedMap: decoded };
}

async function verifyEnvelope(
  coseBytes: Uint8Array,
  expectedIssuerDid: string | null,
  externalAad: Uint8Array,
  options?: ScittVerifyOptions,
): Promise<{
  result: CoseVerifyResult;
  unprotected: Map<unknown, unknown>;
  payloadBstr: Uint8Array;
}> {
  const res = emptyResult();
  let parts;
  try {
    parts = unwrapCoseSign1(coseBytes);
  } catch (err) {
    res.errors.push(`cbor_invalid:${err instanceof Error ? err.message : String(err)}`);
    return { result: res, unprotected: new Map(), payloadBstr: new Uint8Array() };
  }

  const { protectedBstr, unprotected, payloadBstr, sigBytes, protectedMap } = parts;
  res.payloadDigest = await sha256Prefixed(payloadBstr);

  const coseAlg = protectedMap.get(HDR_ALG);
  if (typeof coseAlg !== "number" || !Number.isInteger(coseAlg)) {
    res.errors.push("missing_or_invalid_alg");
    return { result: res, unprotected, payloadBstr };
  }
  res.coseAlg = coseAlg;

  const algName = COSE_ALG_TO_NAME[coseAlg];
  if (!algName) {
    res.errors.push(`unknown_algorithm:${coseAlg}`);
    return { result: res, unprotected, payloadBstr };
  }
  res.alg = algName;
  const activeMlDsa87 = options?.mldsa87Provider ?? getMlDsa87Provider();
  const useMlDsa87 = algName === ML_DSA_87_ALG_NAME && activeMlDsa87 !== null;
  if (!ENABLED_SIG_ALGS.has(algName) && !useMlDsa87) {
    res.errors.push(`algorithm_not_enabled:${algName}`);
    return { result: res, unprotected, payloadBstr };
  }

  const cty = protectedMap.get(HDR_CONTENT_TYPE);
  if (cty !== undefined) {
    if (typeof cty !== "string") {
      res.errors.push("invalid_content_type");
      return { result: res, unprotected, payloadBstr };
    }
    res.contentType = cty;
  }

  const kidRaw = protectedMap.get(HDR_KID);
  if (!(kidRaw instanceof Uint8Array)) {
    res.errors.push("missing_or_invalid_kid");
    return { result: res, unprotected, payloadBstr };
  }
  let kidDid: string;
  try {
    kidDid = UTF8_DEC.decode(kidRaw);
  } catch {
    res.errors.push("invalid_kid_utf8");
    return { result: res, unprotected, payloadBstr };
  }
  res.kid = kidDid;

  const cwt = protectedMap.get(HDR_CWT_CLAIMS);
  if (cwt !== undefined) {
    if (!(cwt instanceof Map)) {
      res.errors.push("invalid_cwt_claims");
      return { result: res, unprotected, payloadBstr };
    }
    for (const [k, v] of cwt.entries()) {
      if (typeof k === "number") res.cwtClaims.set(k, v);
    }
    const iss = cwt.get(CWT_ISS);
    if (iss !== undefined && iss !== kidDid) {
      res.errors.push("cwt_iss_kid_mismatch");
      return { result: res, unprotected, payloadBstr };
    }
  }

  if (expectedIssuerDid !== null && kidDid !== expectedIssuerDid) {
    res.errors.push("kid_mismatch");
    return { result: res, unprotected, payloadBstr };
  }

  const toSign = sigStructure(protectedBstr, payloadBstr, externalAad);
  if (useMlDsa87) {
    const pk = options?.mldsa87PublicKey;
    if (!(pk instanceof Uint8Array)) {
      res.errors.push("missing_mldsa87_public_key");
      return { result: res, unprotected, payloadBstr };
    }
    const checked = await verifyMlDsa87Bound(kidDid, pk, toSign, sigBytes, activeMlDsa87);
    if (!checked.valid) {
      res.errors.push(checked.error ?? "bad_signature");
      return { result: res, unprotected, payloadBstr };
    }
    res.valid = true;
    return { result: res, unprotected, payloadBstr };
  }
  const ok = await verifyWithAlg(algName, kidDid, toSign, b64uEncode(sigBytes));
  if (!ok) {
    res.errors.push("bad_signature");
    return { result: res, unprotected, payloadBstr };
  }

  res.valid = true;
  return { result: res, unprotected, payloadBstr };
}

export async function verifyCoseSign1Statement(
  coseBytes: Uint8Array,
  expectedIssuerDid: string | null = null,
  externalAad: Uint8Array = new Uint8Array(),
  options?: ScittVerifyOptions,
): Promise<CoseVerifyResult> {
  const { result } = await verifyEnvelope(coseBytes, expectedIssuerDid, externalAad, options);
  return result;
}

export async function verifyScittReceipt(
  receiptCoseBytes: Uint8Array,
  statementCoseBytes: Uint8Array,
  tsPubkeyDid: string,
  externalAad: Uint8Array = new Uint8Array(),
  options?: ScittVerifyOptions,
): Promise<CoseVerifyResult> {
  const { result: res, unprotected, payloadBstr } = await verifyEnvelope(
    receiptCoseBytes,
    tsPubkeyDid,
    externalAad,
    options,
  );
  if (!res.valid) return res;
  res.valid = false;

  if (payloadBstr.length !== 32) {
    res.errors.push("invalid_merkle_root_length");
    return res;
  }

  const vdp = unprotected.get(HDR_VDP);
  if (!(vdp instanceof Map)) {
    res.errors.push("missing_vdp");
    return res;
  }

  const treeSize = vdp.get(VDP_TREE_SIZE);
  const leafIndex = vdp.get(VDP_LEAF_INDEX);
  const inclusionPath = vdp.get(VDP_INCLUSION_PATH);
  if (typeof treeSize !== "number" || !Number.isInteger(treeSize) || treeSize < 1) {
    res.errors.push("invalid_vdp_tree_size");
    return res;
  }
  if (
    typeof leafIndex !== "number" ||
    !Number.isInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= treeSize
  ) {
    res.errors.push("invalid_vdp_leaf_index");
    return res;
  }
  if (!Array.isArray(inclusionPath)) {
    res.errors.push("invalid_vdp_inclusion_path");
    return res;
  }

  res.treeSize = treeSize;
  res.leafIndex = leafIndex;

  const leafHash = await merkleLeafHash(statementCoseBytes);
  let computedRoot: Uint8Array;
  try {
    computedRoot = await computeMerkleRootFromProof(
      leafHash,
      leafIndex,
      treeSize,
      inclusionPath as Uint8Array[],
    );
  } catch (err) {
    res.errors.push(`invalid_inclusion_proof:${err instanceof Error ? err.message : String(err)}`);
    return res;
  }

  if (compareBytes(computedRoot, payloadBstr) !== 0) {
    res.errors.push("merkle_root_mismatch");
    return res;
  }
  res.merkleRoot = `sha256:${toHex(computedRoot)}`;
  res.valid = true;
  return res;
}
