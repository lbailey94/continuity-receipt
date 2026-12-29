import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_LAYER_NAME_BYTES,
  NS3S_MAGIC_V2,
  NS3S_MAGIC_V3,
  Ns3sError,
  parseNs3sV3,
  tombstoneLedgerDigest,
  verifyNs3sV3,
  verifyStateCommitmentErasure,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_DIR = path.resolve(__dirname, "../../vectors/ns3s");

function loadManifest() {
  return JSON.parse(fs.readFileSync(path.join(VECTORS_DIR, "manifest.json"), "utf8"));
}

test("golden Rust ns3s v3 manifest parity", async () => {
  const manifest = loadManifest();
  assert.equal(manifest.format, "ns3s-v3-fixtures/1");

  for (const entry of manifest.fixtures) {
    const raw = new Uint8Array(fs.readFileSync(path.join(VECTORS_DIR, entry.file)));

    if (entry.expect_ok) {
      const summary = await parseNs3sV3(raw);
      assert.equal(summary.version, 3);
      assert.equal(summary.byteLength, entry.byte_length);
      assert.equal(summary.nRecords, entry.n_records);
      assert.equal(summary.nRevoked, entry.n_revoked);
      assert.deepEqual(
        summary.activeVaultIds.map((v) => v.toString(10)),
        entry.active_vault_ids,
      );
      assert.deepEqual(
        summary.revokedVaultIds.map((v) => v.toString(10)),
        entry.revoked_vault_ids,
      );
      assert.equal(summary.tombstoneLedgerDigest, entry.tombstone_ledger_digest);

      assert.equal(summary.activeVaults.length, entry.active_vaults.length);
      for (let i = 0; i < summary.activeVaults.length; i++) {
        const got = summary.activeVaults[i];
        const exp = entry.active_vaults[i];
        assert.equal(got.vaultId.toString(10), exp.vault_id);
        assert.equal(got.layerName, exp.layer_name);
        assert.equal(got.dOut, exp.d_out);
        assert.equal(got.dIn, exp.d_in);
        assert.equal(got.rank, exp.rank);
        assert.ok(Math.abs(got.balancedGain - exp.balanced_gain) < 1e-6);
      }

      const verified = await verifyNs3sV3(raw, {
        expectedDigest: entry.tombstone_ledger_digest,
        expectedErasureCount: entry.n_revoked,
        stateCommitment: {
          erasure_count: entry.n_revoked,
          erased_ids_digest: entry.tombstone_ledger_digest,
        },
      });
      assert.equal(verified.tombstoneLedgerDigest, summary.tombstoneLedgerDigest);
    } else {
      await assert.rejects(
        () => parseNs3sV3(raw),
        (err) => err instanceof Ns3sError && err.code === entry.expected_error_code,
      );
    }
  }
});

test("ns3s v3 tombstone digest mismatch and commitment failures", async () => {
  const manifest = loadManifest();
  const activeEntry = manifest.fixtures.find(
    (f) => f.file === "valid_active_and_tombstones.ns3s",
  );
  const raw = new Uint8Array(fs.readFileSync(path.join(VECTORS_DIR, activeEntry.file)));
  const summary = await parseNs3sV3(raw);

  const badDigest = `sha256:${"0".repeat(64)}`;
  await assert.rejects(
    () => verifyNs3sV3(raw, { expectedDigest: badDigest }),
    (err) => err instanceof Ns3sError && err.code === "tombstone_digest_mismatch",
  );

  await assert.rejects(
    () => verifyNs3sV3(raw, { expectedErasureCount: 99 }),
    (err) => err instanceof Ns3sError && err.code === "erasure_count_mismatch",
  );

  assert.throws(
    () =>
      verifyStateCommitmentErasure(summary, {
        erasure_count: activeEntry.n_revoked,
        erased_ids_digest: badDigest,
      }),
    (err) => err instanceof Ns3sError && err.code === "tombstone_digest_mismatch",
  );

  assert.throws(
    () =>
      verifyStateCommitmentErasure(summary, {
        erasure_count: activeEntry.n_revoked + 1,
        erased_ids_digest: activeEntry.tombstone_ledger_digest,
      }),
    (err) => err instanceof Ns3sError && err.code === "erasure_count_mismatch",
  );
});

test("ns3s v3 bounds and hostile inputs", async () => {
  await assert.rejects(
    () => parseNs3sV3(new Uint8Array(0)),
    (err) => err instanceof Ns3sError && err.code === "unexpected_eof",
  );

  // Huge n_revoked header -> fails closed
  const hugeRevoked = new Uint8Array(16);
  hugeRevoked.set(NS3S_MAGIC_V3, 0);
  const dv1 = new DataView(hugeRevoked.buffer);
  dv1.setUint32(8, 0, true);
  dv1.setUint32(12, 0xffffffff, true);
  await assert.rejects(
    () => parseNs3sV3(hugeRevoked),
    (err) => err instanceof Ns3sError && err.code === "unexpected_eof",
  );

  // Non-finite balanced_gain (NaN) -> fails closed
  const layer = new TextEncoder().encode("blk0");
  const nanBuf = new Uint8Array(16 + 8 + 4 + layer.length + 12 + 4);
  nanBuf.set(NS3S_MAGIC_V3, 0);
  const dv2 = new DataView(nanBuf.buffer);
  dv2.setUint32(8, 1, true);
  dv2.setUint32(12, 0, true);
  dv2.setBigUint64(16, 7n, true);
  dv2.setUint32(24, layer.length, true);
  nanBuf.set(layer, 28);
  const off = 28 + layer.length;
  dv2.setUint32(off, 2, true);
  dv2.setUint32(off + 4, 2, true);
  dv2.setUint32(off + 8, 0, true);
  dv2.setFloat32(off + 12, Number.NaN, true);
  await assert.rejects(
    () => parseNs3sV3(nanBuf),
    (err) => err instanceof Ns3sError && err.code === "non_finite_scale",
  );

  // Layer name > MAX_LAYER_NAME_BYTES
  const oversizeName = new Uint8Array(16 + 8 + 4 + 16);
  oversizeName.set(NS3S_MAGIC_V3, 0);
  const dv3 = new DataView(oversizeName.buffer);
  dv3.setUint32(8, 1, true);
  dv3.setUint32(12, 0, true);
  dv3.setBigUint64(16, 7n, true);
  dv3.setUint32(24, MAX_LAYER_NAME_BYTES + 1, true);
  await assert.rejects(
    () => parseNs3sV3(oversizeName),
    (err) => err instanceof Ns3sError && err.code === "invalid_dimension",
  );

  // Wrong magic (v2)
  const v2 = new Uint8Array(12);
  v2.set(NS3S_MAGIC_V2, 0);
  await assert.rejects(
    () => parseNs3sV3(v2),
    (err) => err instanceof Ns3sError && err.code === "invalid_magic",
  );

  // Tombstone digest rejects unsorted
  await assert.rejects(
    () => tombstoneLedgerDigest([5n, 1n]),
    (err) => err instanceof Ns3sError && err.code === "vault_invariant",
  );
});
