#!/usr/bin/env python3
"""Differential check: Python verifier vs Rust verifier over every vector.

Compares verdict, exact ordered error codes, provisional_reasons,
insufficient_reasons, and exit code for each entry in vectors/manifest*.json.
Requires the Rust binary:
    cargo build --manifest-path rust/Cargo.toml
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "vectors" / "manifest.json"
ALL_MANIFESTS = [
    ROOT / "vectors" / "manifest.json",
    ROOT / "vectors" / "manifest-0.5.json",
    ROOT / "vectors" / "manifest-0.6.json",
]
PY_CMD = [sys.executable, "-m", "continuity_receipt.verify"]
RUST_BIN = Path(os.environ.get(
    "RUST_VERIFY_BIN", ROOT / "rust" / "target" / "debug" / "continuity-receipt-verify"
))


def run(
    cmd: list[str],
    bundle: Path,
    require_anchor: bool,
    fail_fast: bool = False,
) -> subprocess.CompletedProcess:
    args = cmd + [str(bundle)]
    if require_anchor:
        args.append("--require-anchor")
    if fail_fast:
        args.append("--fail-fast")
    return subprocess.run(args, capture_output=True, text=True, cwd=ROOT)


def signature(proc: subprocess.CompletedProcess, fail_fast: bool = False) -> tuple:
    data = json.loads(proc.stdout)
    sig: tuple = (
        data["verdict"],
        [entry["code"] for entry in data["errors"]],
        data.get("provisional_reasons", []),
        data.get("insufficient_reasons", []),
    )
    if fail_fast:
        sig = sig + (data.get("summary", {}).get("fail_fast"),)
    return sig, proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Python and Rust over vector manifest(s)")
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument(
        "--all-manifests",
        action="store_true",
        help="iterate manifest.json, manifest-0.5.json, and manifest-0.6.json",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="pass --fail-fast to both verifiers and compare single-error results",
    )
    args = parser.parse_args()
    if not RUST_BIN.exists():
        print(f"rust binary missing: {RUST_BIN}", file=sys.stderr)
        print("build it with: cargo build --manifest-path rust/Cargo.toml", file=sys.stderr)
        return 2

    manifests = ALL_MANIFESTS if args.all_manifests else [args.manifest]
    entries = []
    for manifest_path in manifests:
        entries.extend(json.loads(manifest_path.read_text(encoding="utf-8"))["vectors"])

    mismatches = 0
    for entry in entries:
        bundle = ROOT / "vectors" / entry["file"]
        python_result = signature(
            run(PY_CMD, bundle, entry["require_anchor"], fail_fast=args.fail_fast),
            fail_fast=args.fail_fast,
        )
        rust_result = signature(
            run([str(RUST_BIN)], bundle, entry["require_anchor"], fail_fast=args.fail_fast),
            fail_fast=args.fail_fast,
        )
        if python_result != rust_result:
            mismatches += 1
            print(f"MISMATCH {entry['file']}: python={python_result} rust={rust_result}")
    print(f"differential: {len(entries) - mismatches}/{len(entries)} match")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
