"""Unit tests for --expected-head CLI flag parity in continuity_receipt.verify."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "vectors"

HAPPY_BUNDLE = VECTORS / "01_happy_minimal.json"
TAMPERED_BUNDLE = VECTORS / "03_tampered_body.json"
CHAIN_HEAD_BUNDLE = VECTORS / "25a_head_valid.json"

HAPPY_HEAD = "sha256:08f42e5529b3eacd461da6832a297c0169af86c919b33f350597b0b2f7805a2d"
TAMPERED_HEAD = "sha256:ef31a5692ec3351a656506f5469f17614165727e83420d777d20bfb11cd67b6e"
CHAIN_HEAD_DIGEST = "sha256:3ce3808152cf3fc3d06eab6e60c5bb86ed8c381230d968db522fe7b2fe552999"
WRONG_HEAD = "sha256:" + "0" * 64


def _run_cli(*args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "continuity_receipt.verify", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_omitted_expected_head_leaves_summary_unchanged():
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE))
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "unpinned"
    assert "expected_head_match" not in data["summary"]
    assert "actual_head_digest" not in data["summary"]


def test_require_freshness_unpinned_returns_provisional():
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), "--require-freshness")
    assert code == 1
    data = json.loads(stdout)
    assert data["verdict"] == "PROVISIONAL"
    assert data["freshness"] == "unpinned"
    assert "unpinned_rollback" in data["provisional_reasons"]


def test_require_freshness_pinned_match_returns_trusted():
    code, stdout, _ = _run_cli(
        str(HAPPY_BUNDLE), "--expected-head", HAPPY_HEAD, "--require-freshness"
    )
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD


def test_require_freshness_declared_anchor_without_pin_returns_provisional():
    code, stdout, _ = _run_cli(str(CHAIN_HEAD_BUNDLE), "--require-freshness")
    assert code == 1
    data = json.loads(stdout)
    assert data["verdict"] == "PROVISIONAL"
    assert data["freshness"] in ("unpinned", "declared_anchor_unverified")


def test_expected_head_match_prefixed():
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), "--expected-head", HAPPY_HEAD)
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD


def test_expected_head_match_bare_and_equals_form():
    bare = HAPPY_HEAD.removeprefix("sha256:")
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), f"--expected-head={bare}")
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD


def test_expected_head_match_uppercase_hex():
    upper = "sha256:" + HAPPY_HEAD.removeprefix("sha256:").upper()
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), "--expected-head", upper)
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD


def test_expected_head_mismatch_fails_closed():
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), "--expected-head", WRONG_HEAD)
    assert code == 1
    data = json.loads(stdout)
    assert data["verdict"] == "UNTRUSTED_HEAD_MISMATCH"
    assert data["closed_verdict"] == "UNTRUSTED"
    assert data["reason_code"] == "UNTRUSTED_HEAD_MISMATCH"
    assert data["freshness"] == "head_mismatch"
    assert data["summary"]["expected_head_match"] is False
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD
    assert any(err["code"] == "expected_head_mismatch" for err in data["errors"])
    err = next(e for e in data["errors"] if e["code"] == "expected_head_mismatch")
    assert err["detail"] == f"expected head {WRONG_HEAD}, got {HAPPY_HEAD}"


def test_expected_head_malformed_digest_fails_closed():
    code, stdout, _ = _run_cli(str(HAPPY_BUNDLE), "--expected-head", "not-a-hex-digest")
    assert code == 1
    data = json.loads(stdout)
    assert data["verdict"] == "UNTRUSTED_HEAD_MISMATCH"
    assert data["closed_verdict"] == "UNTRUSTED"
    assert data["reason_code"] == "UNTRUSTED_HEAD_MISMATCH"
    assert data["freshness"] == "head_mismatch"
    assert data["summary"]["expected_head_match"] is False
    assert data["summary"]["actual_head_digest"] == HAPPY_HEAD
    assert any(err["code"] == "expected_head_mismatch" for err in data["errors"])


def test_expected_head_untrusted_bundle_with_matching_head():
    code, stdout, _ = _run_cli(str(TAMPERED_BUNDLE), "--expected-head", TAMPERED_HEAD)
    assert code == 1
    data = json.loads(stdout)
    assert data["verdict"] == "UNTRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == TAMPERED_HEAD


def test_expected_head_uses_chain_head_digest_when_present():
    code, stdout, _ = _run_cli(str(CHAIN_HEAD_BUNDLE), "--expected-head", CHAIN_HEAD_DIGEST)
    assert code == 0
    data = json.loads(stdout)
    assert data["verdict"] == "TRUSTED"
    assert data["freshness"] == "pinned"
    assert data["summary"]["expected_head_match"] is True
    assert data["summary"]["actual_head_digest"] == CHAIN_HEAD_DIGEST


def test_expected_head_missing_value_exits_2():
    code, _, _ = _run_cli(str(HAPPY_BUNDLE), "--expected-head")
    assert code == 2
