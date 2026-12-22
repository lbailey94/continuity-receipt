/**
 * Pluggable ML-DSA-87 (COSE alg -50 / FIPS 204 / RFC 9964) signer/verifier adapter.
 *
 * Zero new mandatory runtime dependencies. By default no ML-DSA-87 provider is
 * registered, so base zero-dep installs keep throwing `AlgorithmNotEnabledError`
 * until a caller supplies or registers an explicit `MlDsa87Provider`.
 */
import { sha384, toHex } from "./hash.js";
import { AlgorithmNotEnabledError, b64uDecode, SUPPORTED_SIG_ALGS } from "./keys.js";

export const ML_DSA_87_ALG_NAME = "ml-dsa-87";
export const ML_DSA_87_COSE_ALG = -50;
export const ML_DSA_87_PUBLIC_KEY_LEN = 2592;
export const ML_DSA_87_SIGNATURE_LEN = 4627;
export const ML_DSA_87_SEED_LEN = 32;

// RFC 9964 COSE Algorithm Key Pair (AKP) labels
export const COSE_KTY_AKP = 7;
export const COSE_KEY_KTY = 1;
export const COSE_KEY_KID = 2;
export const COSE_KEY_ALG = 3;
export const COSE_AKP_PUB = -1;
export const COSE_AKP_PRIV = -2;

export const ML_DSA_87_KID_PREFIX = "urn:cpr:akp:ml-dsa-87:sha384:";

const CLASSICAL_SIG_ALGS = new Set(["ed25519"]);
const PQ_SIG_ALGS = new Set(["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]);
const UTF8_ENC = new TextEncoder();

export class MlDsa87ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MlDsa87ValidationError";
  }
}

export interface MlDsa87Provider {
  readonly name: string;
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean | Promise<boolean>;
  sign?(seed: Uint8Array, message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

let registeredProvider: MlDsa87Provider | null = null;

export function registerMlDsa87Provider(provider: MlDsa87Provider | null): void {
  registeredProvider = provider;
}

export function getMlDsa87Provider(): MlDsa87Provider | null {
  return registeredProvider;
}

export function clearMlDsa87Provider(): void {
  registeredProvider = null;
}

export function validateMlDsa87PublicKey(publicKey: Uint8Array): Uint8Array {
  if (!(publicKey instanceof Uint8Array)) {
    throw new MlDsa87ValidationError("ml-dsa-87 public key must be Uint8Array");
  }
  if (publicKey.length !== ML_DSA_87_PUBLIC_KEY_LEN) {
    throw new MlDsa87ValidationError(`invalid_public_key_length:${publicKey.length}`);
  }
  return publicKey;
}

export function validateMlDsa87Signature(signature: Uint8Array): Uint8Array {
  if (!(signature instanceof Uint8Array)) {
    throw new MlDsa87ValidationError("ml-dsa-87 signature must be Uint8Array");
  }
  if (signature.length !== ML_DSA_87_SIGNATURE_LEN) {
    throw new MlDsa87ValidationError(`invalid_signature_length:${signature.length}`);
  }
  return signature;
}

export function validateMlDsa87Seed(seed: Uint8Array): Uint8Array {
  if (!(seed instanceof Uint8Array)) {
    throw new MlDsa87ValidationError("ml-dsa-87 seed must be Uint8Array");
  }
  if (seed.length !== ML_DSA_87_SEED_LEN) {
    throw new MlDsa87ValidationError(`invalid_seed_length:${seed.length}`);
  }
  return seed;
}

/** Canonical SHA-384 AKP key-binding identifier for an ML-DSA-87 public key. */
export async function mldsa87KidFromPubkey(publicKey: Uint8Array): Promise<string> {
  const pk = validateMlDsa87PublicKey(publicKey);
  const digest = await sha384(pk);
  return `${ML_DSA_87_KID_PREFIX}${toHex(digest)}`;
}

function resolveProvider(provider?: MlDsa87Provider | null): MlDsa87Provider {
  const active = provider ?? registeredProvider;
  if (!active) {
    throw new AlgorithmNotEnabledError(ML_DSA_87_ALG_NAME, ML_DSA_87_COSE_ALG);
  }
  return active;
}

export async function signMlDsa87(
  seed: Uint8Array,
  message: Uint8Array,
  provider?: MlDsa87Provider | null,
): Promise<Uint8Array> {
  const rawSeed = validateMlDsa87Seed(seed);
  const active = resolveProvider(provider);
  if (!active.sign) {
    throw new MlDsa87ValidationError("provider does not implement sign()");
  }
  const sig = await active.sign(rawSeed, message);
  return validateMlDsa87Signature(sig);
}

export async function verifyMlDsa87(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  provider?: MlDsa87Provider | null,
): Promise<boolean> {
  const active = resolveProvider(provider);
  try {
    validateMlDsa87PublicKey(publicKey);
    validateMlDsa87Signature(signature);
  } catch {
    return false;
  }
  return Boolean(await active.verify(publicKey, message, signature));
}

export async function verifyMlDsa87Bound(
  expectedKid: string,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  provider?: MlDsa87Provider | null,
): Promise<{ valid: boolean; error: string | null }> {
  const active = resolveProvider(provider);
  try {
    validateMlDsa87PublicKey(publicKey);
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : String(err) };
  }
  try {
    validateMlDsa87Signature(signature);
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : String(err) };
  }
  const derivedKid = await mldsa87KidFromPubkey(publicKey);
  if (expectedKid !== derivedKid) {
    return { valid: false, error: "akp_kid_mismatch" };
  }
  const ok = Boolean(await active.verify(publicKey, message, signature));
  return ok ? { valid: true, error: null } : { valid: false, error: "bad_signature" };
}

export interface CoSigEntry {
  alg: string;
  key: string;
  value: string;
}

export interface CoSignSummary {
  valid: boolean;
  algs: string[];
  isHybrid: boolean;
  hasPq: boolean;
  errors: string[];
}

export function validateCoSignEntries(entries: readonly CoSigEntry[]): CoSignSummary {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: false, algs: [], isHybrid: false, hasPq: false, errors: ["empty_sigs"] };
  }
  const errors: string[] = [];
  const seen = new Set<string>();
  const algs: string[] = [];
  let hasClassical = false;
  let hasPq = false;

  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    if (!entry || typeof entry !== "object") {
      errors.push(`invalid_entry:${idx}`);
      continue;
    }
    const { alg, key, value } = entry;
    if (typeof alg !== "string" || !Object.prototype.hasOwnProperty.call(SUPPORTED_SIG_ALGS, alg)) {
      errors.push(`unknown_algorithm:${idx}:${String(alg)}`);
      continue;
    }
    if (typeof key !== "string" || key.length === 0) {
      errors.push(`missing_key:${idx}`);
      continue;
    }
    if (typeof value !== "string" || value.length === 0) {
      errors.push(`missing_value:${idx}`);
      continue;
    }
    let rawSig: Uint8Array;
    try {
      rawSig = b64uDecode(value);
    } catch {
      errors.push(`invalid_signature_encoding:${idx}`);
      continue;
    }
    if (alg === ML_DSA_87_ALG_NAME && rawSig.length !== ML_DSA_87_SIGNATURE_LEN) {
      errors.push(`invalid_signature_length:${idx}:${rawSig.length}`);
      continue;
    }
    if (alg === "ed25519" && rawSig.length !== 64) {
      errors.push(`invalid_signature_length:${idx}:${rawSig.length}`);
      continue;
    }
    const pairKey = `${alg}\0${key}`;
    if (seen.has(pairKey)) {
      errors.push(`duplicate_cosig:${idx}:${alg}`);
      continue;
    }
    seen.add(pairKey);
    if (CLASSICAL_SIG_ALGS.has(alg)) hasClassical = true;
    if (PQ_SIG_ALGS.has(alg)) hasPq = true;
    algs.push(alg);
  }

  return {
    valid: errors.length === 0,
    algs,
    isHybrid: hasClassical && hasPq,
    hasPq,
    errors,
  };
}

async function expandSha384(
  domain: Uint8Array,
  material: Uint8Array,
  length: number,
  tail: Uint8Array = new Uint8Array(),
): Promise<Uint8Array> {
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  while (offset < length) {
    const buf = new Uint8Array(domain.length + material.length + 4 + tail.length);
    buf.set(domain, 0);
    buf.set(material, domain.length);
    new DataView(buf.buffer).setUint32(domain.length + material.length, counter, false);
    if (tail.length > 0) buf.set(tail, domain.length + material.length + 4);
    const digest = await sha384(buf);
    const take = Math.min(digest.length, length - offset);
    out.set(digest.subarray(0, take), offset);
    offset += take;
    counter++;
  }
  return out;
}

function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Test-only deterministic ML-DSA-87 mock provider for cross-runtime parity.
 * NOT cryptographically secure and NOT a FIPS 204 implementation.
 */
export class DeterministicMockMlDsa87Provider implements MlDsa87Provider {
  readonly name = "deterministic-mock-mldsa87-test-only";

  async derivePublicKey(seed: Uint8Array): Promise<Uint8Array> {
    const rawSeed = validateMlDsa87Seed(seed);
    return expandSha384(
      UTF8_ENC.encode("cpr-mldsa87-mock-pk-v1:"),
      rawSeed,
      ML_DSA_87_PUBLIC_KEY_LEN,
    );
  }

  async sign(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
    const pk = await this.derivePublicKey(seed);
    return expandSha384(
      UTF8_ENC.encode("cpr-mldsa87-mock-sig-v1:"),
      pk,
      ML_DSA_87_SIGNATURE_LEN,
      message,
    );
  }

  async verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    try {
      validateMlDsa87PublicKey(publicKey);
      validateMlDsa87Signature(signature);
    } catch {
      return false;
    }
    const expected = await expandSha384(
      UTF8_ENC.encode("cpr-mldsa87-mock-sig-v1:"),
      publicKey,
      ML_DSA_87_SIGNATURE_LEN,
      message,
    );
    return ctEqual(expected, signature);
  }
}
