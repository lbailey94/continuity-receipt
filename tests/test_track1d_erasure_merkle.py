"""Track 1D: Salted per-field Merkle commitment, NS3S v3 tombstones, and W3C R8 tests."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from continuity_receipt import disclose, keys, verify_bundle  # noqa: E402
from continuity_receipt.canon import commit_field  # noqa: E402

VECTORS = ROOT / "vectors"


class TestTrack1DErasureAndMerkle(unittest.TestCase):
    def setUp(self):
        self.did, self.key = keys.generate(keys.deterministic_seed("truthful-obs-06-vector-key"))

    def test_28a_salted_merkle_erased_tombstone_is_insufficient_tombstoned(self):
        bundle = json.loads((VECTORS / "28a_salted_merkle_erased_tombstone.json").read_text(encoding="utf-8"))
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "INSUFFICIENT_EVIDENCE")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.insufficient_reasons, ["erased_content:receipts[4].body.spec_ref"])
        self.assertEqual(res.summary.get("erasure_status"), "TOMBSTONED")
        self.assertEqual(res.summary.get("tombstoned_paths"), ["receipts[4].body.spec_ref"])

    def test_28b_erasure_resurrection_replay_is_untrusted(self):
        bundle = json.loads((VECTORS / "28b_erasure_resurrection_replay.json").read_text(encoding="utf-8"))
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("erasure_resurrection", res.codes())

    def test_28c_w3c_r8_retained_under_obligation_is_provisional_not_tombstoned(self):
        bundle = json.loads((VECTORS / "28c_w3c_r8_retained_under_obligation.json").read_text(encoding="utf-8"))
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "PROVISIONAL")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.insufficient_reasons, [])
        self.assertEqual(res.provisional_reasons, ["retained_under_obligation:receipts[4].body.spec_ref"])
        self.assertEqual(res.summary.get("retained_under_obligation"), ["receipts[4].body.spec_ref"])
        self.assertNotIn("erasure_status", res.summary)

    def test_retained_under_obligation_disclosed_is_trusted(self):
        bundle = json.loads((VECTORS / "28c_w3c_r8_retained_under_obligation.json").read_text(encoding="utf-8"))
        bundle["disclosure_map"]["receipts[4].body.spec_ref"] = {
            "salt": "22" * 16,
            "value": {"uri": "urn:spec:track1d:phi-record-42", "sha256": "sha256:" + "c" * 64},
        }
        res = verify_bundle(bundle)
        self.assertEqual(res.verdict, "TRUSTED")
        self.assertEqual(res.summary.get("retained_under_obligation"), ["receipts[4].body.spec_ref"])

    def test_tampered_salted_merkle_proof_rejected(self):
        bundle = json.loads((VECTORS / "28a_salted_merkle_erased_tombstone.json").read_text(encoding="utf-8"))
        bad_root = copy.deepcopy(bundle)
        bad_root["receipts"][1]["body"]["constraints"]["merkle_root"] = "sha256:" + "0" * 64
        res = verify_bundle(bad_root)
        self.assertEqual(res.verdict, "UNTRUSTED")
        self.assertIn("merkle_commit_mismatch", res.codes())

        bad_path = copy.deepcopy(bundle)
        bad_path["receipts"][1]["body"]["constraints"]["merkle_path"] = []
        res_path = verify_bundle(bad_path)
        self.assertEqual(res_path.verdict, "UNTRUSTED")
        self.assertIn("merkle_commit_mismatch", res_path.codes())

    def test_ns3s_tombstone_validation_and_plaintext_replay_refused(self):
        bundle = json.loads((VECTORS / "28a_salted_merkle_erased_tombstone.json").read_text(encoding="utf-8"))

        # Unsorted revoked_vault_ids fails closed
        unsorted = copy.deepcopy(bundle)
        unsorted["ns3s_tombstones"]["revoked_vault_ids"] = [42, 7]
        res_unsorted = verify_bundle(unsorted)
        self.assertEqual(res_unsorted.verdict, "UNTRUSTED")
        self.assertIn("tombstone_mismatch", res_unsorted.codes())

        # Digest mismatch fails closed
        bad_digest = copy.deepcopy(bundle)
        bad_digest["ns3s_tombstones"]["ledger_digest"] = "sha256:" + "f" * 64
        res_digest = verify_bundle(bad_digest)
        self.assertEqual(res_digest.verdict, "UNTRUSTED")
        self.assertIn("tombstone_mismatch", res_digest.codes())

        # Plaintext re-presentation at tombstoned path fails closed
        replayed = copy.deepcopy(bundle)
        replayed["receipts"][4]["body"]["spec_ref"] = {"uri": "urn:spec:track1d:phi-record-42"}
        disclose._resign_tail(replayed, 4, (self.key, self.did))
        res_replayed = verify_bundle(replayed)
        self.assertEqual(res_replayed.verdict, "UNTRUSTED")
        self.assertIn("erasure_resurrection", res_replayed.codes())

    def test_contradictory_and_invalid_erasure_disposition_rejected(self):
        bundle = json.loads((VECTORS / "28c_w3c_r8_retained_under_obligation.json").read_text(encoding="utf-8"))
        contradiction = copy.deepcopy(bundle)
        contradiction["receipts"][4]["body"]["spec_ref"]["erased"] = True
        res_c = verify_bundle(contradiction)
        self.assertEqual(res_c.verdict, "UNTRUSTED")
        self.assertIn("claim_contradiction", res_c.codes())

        invalid_disp = copy.deepcopy(bundle)
        invalid_disp["receipts"][4]["body"]["spec_ref"]["erasure_disposition"] = "unknown_mode"
        res_i = verify_bundle(invalid_disp)
        self.assertEqual(res_i.verdict, "UNTRUSTED")
        self.assertIn("malformed", res_i.codes())

    def test_tombstone_ledger_digest_parity_helper(self):
        d = disclose.tombstone_ledger_digest([7, 42])
        self.assertTrue(d.startswith("sha256:"))
        with self.assertRaises(ValueError):
            disclose.tombstone_ledger_digest([42, 7])
        with self.assertRaises(ValueError):
            disclose.tombstone_ledger_digest([7, 7])


if __name__ == "__main__":
    unittest.main()
