/** continuity-receipt — offline verifier (ESM). */

export {
  canonicalBytes,
  canonicalString,
  commitField,
  compareCodePoints,
  isPlainObject,
  CanonicalizationError,
} from "./canon.js";
export {
  fromHex,
  toHex,
  sha256,
  sha384,
  sha512,
  sha256Prefixed,
  sha384Prefixed,
  sha512Prefixed,
  hashPrefixed,
  SUPPORTED_HASH_ALGS,
} from "./hash.js";
export {
  b58decode,
  b58encode,
  b64uDecode,
  didKeyToPublicKey,
  publicKeyToDidKey,
  verifyEd25519,
  verifyWithAlg,
  SUPPORTED_SIG_ALGS,
  COSE_ALG_TO_NAME,
  ENABLED_SIG_ALGS,
  AlgorithmNotEnabledError,
  UnknownAlgorithmError,
} from "./keys.js";
export {
  SPEC_ID,
  SUPPORTED_SPECS,
  RECORD_TYPES,
  REQUIRED_FIELDS,
  REQUIRED_FIELDS_04,
  requiredFields,
  validateBody,
  validateTimestamp,
  parseTimestamp,
  unsignedView,
  attestationView,
  receiptDigest,
  ASSURANCE_PROFILE_1_0,
  SIGNATURE_MEANINGS,
  validateBinaryDigest,
  validateSignatureMeaning,
} from "./records.js";
export { termsHash, BOUND_TYPES } from "./agreements.js";
export {
  JsonFloat,
  parseStrictJson,
  StrictJsonError,
  StrictJsonNestingError,
} from "./strict_json.js";
export {
  mergeStatements,
  verifyStatements,
  statementsFromDocument,
  loadRevocationStatements,
  RevocationError,
  DOCUMENT_KIND,
  DOCUMENT_VERSION,
  MAX_DOCUMENT_BYTES,
} from "./revocations.js";
export type { RevokedKey, RevocationVerification } from "./revocations.js";
export {
  verifyVerificationReceipt,
  verificationReceiptDigest,
  VerificationReceiptResult,
  KIND as VERIFICATION_KIND,
  VERSION as VERIFICATION_VERSION,
  VERDICTS as VERIFICATION_VERDICTS,
} from "./verification.js";
export {
  verifyBundle,
  verifyFile,
  VerifyResult,
  ANCHOR_TYPES,
  PROVENANCE_PREFIXES,
  MAX_RECEIPTS,
  MAX_NESTING_DEPTH,
  MAX_BUNDLE_BYTES,
} from "./verify.js";
export type { Verdict, VerifyError, VerifyOptions } from "./verify.js";
export {
  cborEncode,
  cborDecode,
  CborTag,
  CborError,
  merkleLeafHash,
  merkleNodeHash,
  computeMerkleRootFromProof,
  verifyCoseSign1Statement,
  verifyScittReceipt,
  MEDIA_TYPE_SIGNED_STATEMENT,
  MEDIA_TYPE_SCITT_RECEIPT,
  MEDIA_TYPE_JSON,
  COSE_SIGN1_TAG,
  HDR_ALG,
  HDR_CONTENT_TYPE,
  HDR_KID,
  HDR_CWT_CLAIMS,
  HDR_VDP,
  CWT_ISS,
  CWT_SUB,
  CWT_IAT,
  VDP_TREE_SIZE,
  VDP_LEAF_INDEX,
  VDP_INCLUSION_PATH,
} from "./scitt.js";
export type { CoseVerifyResult, ScittVerifyOptions } from "./scitt.js";
export {
  ERASURE_DISPOSITIONS,
  saltedMerkleLeafHash,
  buildSaltedMerkleTree,
  verifySaltedMerkleProof,
  tombstoneLedgerDigest,
} from "./disclose.js";
export type { ErasureDisposition, SaltedMerkleProof } from "./disclose.js";
export {
  ML_DSA_87_ALG_NAME,
  ML_DSA_87_COSE_ALG,
  ML_DSA_87_PUBLIC_KEY_LEN,
  ML_DSA_87_SIGNATURE_LEN,
  ML_DSA_87_SEED_LEN,
  COSE_KTY_AKP,
  COSE_KEY_KTY,
  COSE_KEY_KID,
  COSE_KEY_ALG,
  COSE_AKP_PUB,
  COSE_AKP_PRIV,
  ML_DSA_87_KID_PREFIX,
  MlDsa87ValidationError,
  registerMlDsa87Provider,
  getMlDsa87Provider,
  clearMlDsa87Provider,
  validateMlDsa87PublicKey,
  validateMlDsa87Signature,
  validateMlDsa87Seed,
  mldsa87KidFromPubkey,
  signMlDsa87,
  verifyMlDsa87,
  verifyMlDsa87Bound,
  validateCoSignEntries,
  DeterministicMockMlDsa87Provider,
} from "./mldsa87.js";
export type { MlDsa87Provider, CoSigEntry, CoSignSummary } from "./mldsa87.js";
export {
  NS3S_MAGIC_V1,
  NS3S_MAGIC_V2,
  NS3S_MAGIC_V3,
  MAX_VAULT_BYTES,
  MAX_SIDECAR_BYTES,
  MAX_LAYER_NAME_BYTES,
  MIN_V2_RECORD_BYTES,
  Ns3sError,
  tombstoneLedgerDigest,
  parseNs3sV3,
  verifyStateCommitmentErasure,
  verifyNs3sV3,
} from "./ns3s.js";
export type { Ns3sVaultHeader, Ns3sV3Summary, Ns3sVerifyOptions } from "./ns3s.js";
