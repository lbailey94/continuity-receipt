"""Selective disclosure tooling for Continuity Receipt bundles (P1).

Redact optional fields with salted commitments, keep the salt+value map
separate, and merge a map back into a bundle for verification. Path grammar
matches the verifier: `receipts[i].body.<field>[.<nested>...]`.

CLI:
  python3 -m continuity_receipt.disclose redact --bundle b.json \
      --path receipts[3].body.spec_ref --out redacted.json --map map.json
  python3 -m continuity_receipt.disclose verify --bundle redacted.json [--map map.json]
  python3 -m continuity_receipt.disclose reveal --bundle redacted.json \
      --map map.json --path receipts[3].body.spec_ref --out package.json
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from . import records
from .bundle import receipt_digest
from .canon import canonical_bytes, commit_field, sha256_prefixed
from .verify import _required_field_for_path, verify_bundle

_INDEX = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\[(\d+)\]$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ERASURE_DISPOSITIONS = ("erased", "retained_under_obligation")


def _tokens(path: str) -> list:
    tokens = path.split(".")
    if not tokens or any(not token for token in tokens):
        raise ValueError(f"malformed path: {path!r}")
    return tokens


def _descend(node, token: str):
    match = _INDEX.match(token)
    if match:
        return node[match.group(1)][int(match.group(2))]
    return node[token]


def _walk(node, path: str):
    for token in _tokens(path):
        node = _descend(node, token)
    return node


def _walk_parent(node, path: str):
    tokens = _tokens(path)
    for token in tokens[:-1]:
        node = _descend(node, token)
    return node, tokens[-1]


def _set(node, path: str, value) -> None:
    parent, key = _walk_parent(node, path)
    match = _INDEX.match(key)
    if match:
        parent[match.group(1)][int(match.group(2))] = value
    else:
        parent[key] = value


def _receipts(bundle: dict) -> list:
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list):
        raise ValueError("bundle has no receipts list")
    return receipts


def _receipt_index(path: str) -> int:
    tokens = _tokens(path)
    match = _INDEX.match(tokens[0])
    if not match or match.group(1) != "receipts":
        raise ValueError(f"path must start with receipts[i]: {path!r}")
    return int(match.group(2))


def _resign_tail(bundle: dict, start: int, signer) -> None:
    """Rebuild `prev` links and signatures from `start` to the end of the chain."""
    receipts = _receipts(bundle)
    key, did = signer
    prev = receipt_digest(receipts[start - 1]) if start > 0 else None
    for index in range(start, len(receipts)):
        receipt = receipts[index]
        issuer = receipt.get("issuer", {}).get("id")
        if issuer != did:
            raise ValueError(f"receipt {index} issuer {issuer!r} != signer {did!r}; cannot re-sign")
        receipt["seq"] = index
        receipt["prev"] = prev
        receipt.pop("sig", None)
        receipts[index] = records.sign_receipt(receipt, key, did)
        prev = receipt_digest(receipts[index])


def redact(bundle: dict, paths: list, salts: dict | None = None, signer=None):
    """Replace each optional field with a commitment; return (redacted, map).

    Redaction is an issuance-time act: the modified receipts (and everything
    after them) are re-signed with `signer=(private_key, did)`, matching the
    test-vector model (vectors 07/08).
    """
    redacted = copy.deepcopy(bundle)
    receipts = _receipts(redacted)
    disclosure = {}
    modified = set()
    for path in paths:
        if _required_field_for_path(path, receipts) is not None:
            raise ValueError(f"required field cannot be redacted: {path}")
        try:
            value = _walk(redacted, path)
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError(f"path not found: {path}") from exc
        salt = (salts or {}).get(path) or os.urandom(16).hex()
        _set(redacted, path, {"redacted": True, "commit": commit_field(salt, value)})
        disclosure[path] = {"salt": salt, "value": value}
        modified.add(_receipt_index(path))
    if modified:
        if signer is None:
            raise ValueError("redaction rewrites signed receipts; pass signer=(private_key, did)")
        _resign_tail(redacted, min(modified), signer)
    return redacted, disclosure


def salted_merkle_leaf_hash(path: str, commit: str) -> bytes:
    """RFC 6962 leaf hash binding field path and its salted commitment."""
    if not isinstance(path, str) or not path or not isinstance(commit, str) or not _SHA256_RE.match(commit):
        raise ValueError("invalid path or commit for salted merkle leaf")
    payload = canonical_bytes({"commit": commit, "path": path})
    return hashlib.sha256(b"\x00" + payload).digest()


def _merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_salted_merkle_root_from_proof(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    merkle_path: list,
) -> bytes:
    """Recompute RFC 6962 Merkle root from a leaf hash and inclusion path."""
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 1:
        raise ValueError("tree_size must be >= 1")
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError("leaf_index out of range")
    if not isinstance(merkle_path, list):
        raise ValueError("merkle_path must be a list")

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for entry in merkle_path:
        if sn == 0:
            raise ValueError("merkle_path has extra elements")
        if not isinstance(entry, str) or not _SHA256_RE.match(entry):
            raise ValueError("malformed merkle_path element")
        p = bytes.fromhex(entry[len("sha256:"):])
        if (fn & 1) == 1 or fn == sn:
            r = _merkle_node_hash(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("merkle_path is incomplete for tree_size")
    return r


def _build_merkle_proof_for_index(leaf_hashes: list[bytes], index: int) -> tuple[bytes, list[str]]:
    """Build (root, inclusion_path) for leaf at `index` using RFC 6962 splitting."""
    n = len(leaf_hashes)
    if n == 0 or index < 0 or index >= n:
        raise ValueError("invalid leaf index or empty tree")

    def _rec(start: int, end: int, target: int) -> tuple[bytes, list[str]]:
        size = end - start
        if size == 1:
            return leaf_hashes[start], []
        # Largest power of 2 strictly less than size
        k = 1 << ((size - 1).bit_length() - 1)
        mid = start + k
        if target < mid:
            left_hash, path = _rec(start, mid, target)
            right_hash, _ = _rec(mid, end, mid)
            path.append("sha256:" + right_hash.hex())
            return _merkle_node_hash(left_hash, right_hash), path
        left_hash, _ = _rec(start, mid, start)
        right_hash, path = _rec(mid, end, target)
        path.append("sha256:" + left_hash.hex())
        return _merkle_node_hash(left_hash, right_hash), path

    return _rec(0, n, index)


def build_salted_merkle_tree(leaves: list[tuple[str, str]]) -> tuple[str, dict[str, dict]]:
    """Build a salted per-field Merkle tree over `(path, commit)` pairs sorted by `path`."""
    if not leaves:
        raise ValueError("cannot build salted merkle tree from empty leaves")
    ordered = sorted(leaves, key=lambda item: item[0])
    seen_paths: set[str] = set()
    leaf_hashes: list[bytes] = []
    for path, commit in ordered:
        if path in seen_paths:
            raise ValueError(f"duplicate path in merkle tree: {path}")
        seen_paths.add(path)
        leaf_hashes.append(salted_merkle_leaf_hash(path, commit))

    tree_size = len(ordered)
    root_bytes, _ = _build_merkle_proof_for_index(leaf_hashes, 0)
    root_str = "sha256:" + root_bytes.hex()
    proofs: dict[str, dict] = {}
    for idx, (path, _) in enumerate(ordered):
        r, path_hashes = _build_merkle_proof_for_index(leaf_hashes, idx)
        if r != root_bytes:
            raise AssertionError("merkle root mismatch during construction")
        proofs[path] = {
            "merkle_root": root_str,
            "leaf_index": idx,
            "tree_size": tree_size,
            "merkle_path": path_hashes,
        }
    return root_str, proofs


def verify_salted_merkle_proof(
    path: str,
    commit: str,
    merkle_root: str,
    leaf_index: int,
    tree_size: int,
    merkle_path: list,
) -> bool:
    """Return True iff the salted per-field Merkle inclusion proof verifies."""
    if not isinstance(merkle_root, str) or not _SHA256_RE.match(merkle_root):
        return False
    try:
        leaf_hash = salted_merkle_leaf_hash(path, commit)
        computed = compute_salted_merkle_root_from_proof(leaf_hash, leaf_index, tree_size, merkle_path)
    except ValueError:
        return False
    return ("sha256:" + computed.hex()) == merkle_root


def tombstone_ledger_digest(revoked_vault_ids: list[int]) -> str:
    """Compute Law 7 NS3S v3 tombstone ledger digest matching Rust `StiefelVaultLedger::tombstone_ledger_digest`."""
    if not isinstance(revoked_vault_ids, list):
        raise ValueError("revoked_vault_ids must be a list")
    prev: int | None = None
    for vid in revoked_vault_ids:
        if isinstance(vid, bool) or not isinstance(vid, int) or vid < 0:
            raise ValueError("revoked_vault_ids must contain non-negative integers")
        if prev is not None and vid <= prev:
            raise ValueError("revoked_vault_ids must be strictly sorted and unique")
        prev = vid
    payload = {
        "erasure_count": len(revoked_vault_ids),
        "revoked_vault_ids": revoked_vault_ids,
    }
    return sha256_prefixed(canonical_bytes(payload))


def merkle_redact(
    bundle: dict,
    paths: list,
    salts: dict | None = None,
    signer=None,
    erased_paths: set[str] | list[str] | None = None,
    retained_paths: set[str] | list[str] | None = None,
    tombstone_vault_ids: list[int] | None = None,
):
    """Redact optional fields with salted per-field Merkle commitments and optional NS3S v3 tombstones."""
    erased_set = set(erased_paths or ())
    retained_set = set(retained_paths or ())
    if erased_set & retained_set:
        raise ValueError("paths cannot be both erased and retained_under_obligation")

    redacted = copy.deepcopy(bundle)
    receipts = _receipts(redacted)
    disclosure: dict[str, dict] = {}
    leaves: list[tuple[str, str]] = []
    modified: set[int] = set()

    for path in paths:
        if _required_field_for_path(path, receipts) is not None:
            raise ValueError(f"required field cannot be redacted: {path}")
        try:
            value = _walk(redacted, path)
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError(f"path not found: {path}") from exc
        salt = (salts or {}).get(path) or os.urandom(16).hex()
        commit = commit_field(salt, value)
        leaves.append((path, commit))
        if path not in erased_set:
            disclosure[path] = {"salt": salt, "value": value}
        modified.add(_receipt_index(path))

    if leaves:
        _, proofs = build_salted_merkle_tree(leaves)
        tombstone_obj = None
        if tombstone_vault_ids is not None:
            tombstone_obj = {
                "format": "ns3s/v3",
                "erasure_count": len(tombstone_vault_ids),
                "revoked_vault_ids": list(tombstone_vault_ids),
                "ledger_digest": tombstone_ledger_digest(list(tombstone_vault_ids)),
            }
        erased_commits: list[str] = []
        for path, commit in leaves:
            node = {
                "redacted": True,
                "commit": commit,
                **proofs[path],
            }
            if path in erased_set:
                node["erased"] = True
                node["erasure_disposition"] = "erased"
                erased_commits.append(commit)
                if tombstone_obj is not None:
                    node["tombstone"] = copy.deepcopy(tombstone_obj)
            elif path in retained_set:
                node["erasure_disposition"] = "retained_under_obligation"
            _set(redacted, path, node)

        if erased_set or tombstone_obj is not None:
            ns3s_block = {
                "format": "ns3s/v3",
                "erased_commits": erased_commits,
                "erased_paths": sorted(erased_set),
            }
            if tombstone_obj is not None:
                ns3s_block["erasure_count"] = tombstone_obj["erasure_count"]
                ns3s_block["revoked_vault_ids"] = tombstone_obj["revoked_vault_ids"]
                ns3s_block["ledger_digest"] = tombstone_obj["ledger_digest"]
            redacted["ns3s_tombstones"] = ns3s_block

    if modified:
        if signer is None:
            raise ValueError("redaction rewrites signed receipts; pass signer=(private_key, did)")
        _resign_tail(redacted, min(modified), signer)
    return redacted, disclosure


def attach(bundle: dict, disclosure: dict) -> dict:
    attached = copy.deepcopy(bundle)
    merged = dict(attached.get("disclosure_map") or {})
    merged.update(disclosure)
    attached["disclosure_map"] = merged
    return attached


def reveal(redacted: dict, disclosure: dict, paths: list) -> dict:
    """Build a package disclosing only the requested paths from a full map."""
    missing = [path for path in paths if path not in disclosure]
    if missing:
        raise ValueError(f"paths not in disclosure map: {missing}")
    return attach(redacted, {path: disclosure[path] for path in paths})


def _load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _dump(payload, path: str | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=False)
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="continuity-receipt-disclose")
    sub = parser.add_subparsers(dest="cmd", required=True)

    redact_cmd = sub.add_parser("redact")
    redact_cmd.add_argument("--bundle", required=True)
    redact_cmd.add_argument("--path", action="append", required=True)
    redact_cmd.add_argument("--out", required=True)
    redact_cmd.add_argument("--map", required=True)
    redact_cmd.add_argument("--gate-key", required=True, help="issuer private key file to re-sign the redacted tail")

    verify_cmd = sub.add_parser("verify")
    verify_cmd.add_argument("--bundle", required=True)
    verify_cmd.add_argument("--map", default=None, help="attach this disclosure map before verifying")
    verify_cmd.add_argument("--require-anchor", action="store_true")
    verify_cmd.add_argument(
        "--fail-fast",
        action="store_true",
        help="stop on the first fatal verification error",
    )
    verify_cmd.add_argument(
        "--eval-time",
        default=None,
        metavar="RFC3339-UTC",
        help="evaluate bundle and revocation snapshot at this RFC 3339 UTC timestamp",
    )
    verify_cmd.add_argument(
        "--revocations",
        action="append",
        default=None,
        metavar="PATH|URL",
        help="external revocation list (repeatable; REVOCATION_DISTRIBUTION.md)",
    )

    reveal_cmd = sub.add_parser("reveal")
    reveal_cmd.add_argument("--bundle", required=True)
    reveal_cmd.add_argument("--map", required=True)
    reveal_cmd.add_argument("--path", action="append", required=True)
    reveal_cmd.add_argument("--out", required=True)

    check_cmd = sub.add_parser("check")
    check_cmd.add_argument("--salt", required=True)
    check_cmd.add_argument("--value", required=True, help="JSON value")
    check_cmd.add_argument("--commit", required=True)

    args = parser.parse_args(argv)

    if args.cmd == "redact":
        from . import keys

        key = keys.private_from_raw(Path(args.gate_key).read_bytes())
        signer = (key, keys.pubkey_to_did_key(key.public_key()))
        redacted, disclosure = redact(_load(args.bundle), args.path, signer=signer)
        _dump(redacted, args.out)
        _dump(disclosure, args.map)
        return 0
    if args.cmd == "verify":
        from . import revocations

        external = None
        if args.revocations:
            try:
                external = revocations.merge_statements(
                    *[revocations.load_statements(src) for src in args.revocations]
                )
            except revocations.RevocationError as exc:
                _dump(
                    {
                        "verdict": "INSUFFICIENT_EVIDENCE",
                        "errors": [{"code": exc.code, "detail": exc.detail}],
                    },
                    None,
                )
                return 1
        bundle = _load(args.bundle)
        if args.map:
            bundle = attach(bundle, _load(args.map))
        result = verify_bundle(
            bundle,
            require_anchor=args.require_anchor,
            external_revocations=external,
            fail_fast=args.fail_fast,
            eval_time=args.eval_time,
        )
        _dump(result.as_dict(), None)
        return 0 if result.verdict == "TRUSTED" else 1
    if args.cmd == "reveal":
        bundle = _load(args.bundle)
        package = reveal(bundle, _load(args.map), args.path)
        _dump(package, args.out)
        return 0
    if args.cmd == "check":
        value = json.loads(args.value)
        expected = commit_field(args.salt, value)
        ok = expected == args.commit
        _dump({"match": ok, "expected": expected, "commit": args.commit}, None)
        return 0 if ok else 1
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())
