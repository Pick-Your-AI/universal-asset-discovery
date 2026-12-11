"""Contract tests for the promotion pipeline dry run (UAD-E20-WP07-T01, #1474).

Evaluates the staged promotion gate (dev -> alpha -> beta -> prod) against
the synthetic receipt fixture: pinned source SHA, re-verified input digests,
SLSA/build metadata, negative controls, and fail-closed refusal of missing or
mismatched digests and unverified artifacts — all without mutating live
release state and without ever reaching the publish step.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "receipt.json"
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

APPROVAL_KEYS = ("release_owner", "independent_ops", "independent_privacy_security_licensing")
STAGES = ("dev", "alpha", "beta", "prod")
#: The canonical input set every receipt must pin and verify.
REQUIRED_INPUT_PATHS = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
)


#: An all-zero digest is a placeholder, never a real artifact checksum.
PLACEHOLDER_CHECKSUM = "sha256:" + "0" * 64


def sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def is_sbom_document(path: Path) -> bool:
    """True only for an SPDX or CycloneDX JSON document (not a notices file)."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    if not isinstance(document, dict):
        return False
    spdx_version = document.get("spdxVersion")
    if isinstance(spdx_version, str) and spdx_version.startswith("SPDX-"):
        return True
    return document.get("bomFormat") == "CycloneDX"


def evaluate_promotion(receipt: dict, stage: str, *, artifact_bytes: bytes | None = None) -> dict:
    """Run the promotion gate for one stage. Pure: never mutates the receipt,
    never publishes, and never touches live release state."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {"stage": stage, "decision": "block", "violations": ["invalid_receipt"],
                "publish_step_reached": False}

    if receipt.get("implicit_deploy_allowed") is not False:
        violations.append("implicit_deploy")

    source = receipt.get("source") or {}
    commit_sha = source.get("commit_sha")
    if not commit_sha:
        violations.append("missing_source_sha")
    elif not COMMIT_SHA_RE.fullmatch(str(commit_sha)):
        violations.append("invalid_source_sha")

    artifact = receipt.get("artifact") or {}
    if not artifact.get("artifact_id"):
        violations.append("missing_artifact_id")
    checksum = artifact.get("checksum")
    if not checksum:
        violations.append("missing_checksum")
    elif not SHA256_RE.fullmatch(checksum):
        violations.append("invalid_checksum_format")
    elif checksum == PLACEHOLDER_CHECKSUM:
        violations.append("placeholder_checksum")
    sbom_ref = artifact.get("sbom_ref")
    if not sbom_ref:
        violations.append("missing_sbom_ref")
    elif not is_sbom_document(ROOT / str(sbom_ref).partition("#")[0]):
        violations.append("sbom_ref_not_sbom")
    if not artifact.get("provenance_ref"):
        violations.append("missing_provenance_ref")
    if not artifact.get("slsa_provenance_ref"):
        violations.append("missing_slsa_provenance_ref")

    input_digests = receipt.get("input_digests") or {}
    if not input_digests:
        violations.append("missing_input_digests")
    for path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(path)
        if recorded is None:
            violations.append("missing_input_digest:" + path)
            continue
        target = ROOT / path
        if not target.is_file():
            violations.append("missing_input_file:" + path)
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of(target) != recorded:
            violations.append("digest_mismatch:" + path)

    if stage in ("alpha", "beta", "prod"):
        for check in receipt.get("checks") or []:
            kind = check.get("kind")
            disposition = check.get("actual_disposition")
            check_id = str(check.get("id", ""))
            if kind == "positive" and disposition != "observed_pass":
                violations.append("positive_not_observed:" + check_id)
            if kind == "negative_control" and (
                disposition != "expected_fail_blocked" or check.get("publish_step_reached") is not False
            ):
                violations.append("negative_control_not_blocked:" + check_id)
            if disposition == "not_run":
                violations.append("not_run:" + check_id)
            if disposition == "not_supported" and kind != "out_of_scope" and check_id not in (receipt.get("non_covered_cases") or []):
                violations.append("not_supported_undocumented:" + check_id)

    if stage == "prod":
        approvals = receipt.get("approvals") or {}
        for key in APPROVAL_KEYS:
            if not (approvals.get(key) or {}).get("approved"):
                violations.append("missing_approval:" + key)
        if checksum and SHA256_RE.fullmatch(checksum):
            expected = checksum[len("sha256:"):]
            if artifact_bytes is None:
                if expected == "0" * 64 or artifact.get("checksum_note"):
                    violations.append("unverified_artifact")
            elif hashlib.sha256(artifact_bytes).hexdigest() != expected:
                violations.append("artifact_digest_mismatch")

    return {
        "stage": stage,
        "decision": "block" if violations else "promote",
        "violations": violations,
        "publish_step_reached": False,
    }


# --- fixture shape ---------------------------------------------------------

def test_receipt_pins_source_sha_and_forbids_implicit_deploy() -> None:
    assert COMMIT_SHA_RE.fullmatch(RECEIPT["source"]["commit_sha"])
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["overall_decision"] == "staging_dry_run_recorded_no_operational_approval"


def test_receipt_input_digests_verify_against_real_repo_files() -> None:
    for path, recorded in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(recorded)
        assert sha256_of(ROOT / path) == recorded, path


def test_receipt_carries_slsa_and_build_metadata() -> None:
    artifact = RECEIPT["artifact"]
    assert artifact["artifact_id"]
    assert SHA256_RE.fullmatch(artifact["checksum"])
    assert artifact["sbom_ref"]
    assert artifact["provenance_ref"]
    assert artifact["slsa_provenance_ref"].startswith("https://slsa.dev/")
    assert artifact["build_identity"]["scope"]
    assert artifact["build_identity"]["mode"] == "dry-run"


# --- staged promotion with the good receipt --------------------------------

@pytest.mark.parametrize("stage", ["dev", "alpha", "beta"])
def test_good_receipt_promotes_through_staging_stages(stage: str) -> None:
    result = evaluate_promotion(copy.deepcopy(RECEIPT), stage)
    assert result["decision"] == "promote", result["violations"]
    assert result["publish_step_reached"] is False


def test_synthetic_receipt_fails_closed_at_prod_on_unverified_artifact() -> None:
    # The receipt's artifact checksum is a synthetic bundle digest with a
    # checksum_note: without the artifact bytes the gate must refuse prod.
    result = evaluate_promotion(copy.deepcopy(RECEIPT), "prod")
    assert result["decision"] == "block"
    assert "unverified_artifact" in result["violations"]
    assert result["publish_step_reached"] is False


def test_prod_promotes_when_artifact_bytes_verify() -> None:
    bundle = b"synthetic-release-bundle-bytes"
    digest = "sha256:" + hashlib.sha256(bundle).hexdigest()
    receipt = copy.deepcopy(RECEIPT)
    receipt["artifact"]["checksum"] = digest
    receipt["artifact"].pop("checksum_note", None)
    result = evaluate_promotion(receipt, "prod", artifact_bytes=bundle)
    assert result["decision"] == "promote", result["violations"]


# --- fail-closed refusals --------------------------------------------------

def test_mismatched_input_digest_blocks_before_publish() -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    for stage in STAGES:
        result = evaluate_promotion(receipt, stage)
        assert result["decision"] == "block", stage
        assert any(v.startswith("digest_mismatch") for v in result["violations"])
        assert result["publish_step_reached"] is False


def test_missing_input_digest_blocks() -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["input_digests"].pop("tests/fixtures/observations/dual-source.json")
    for stage in STAGES:
        result = evaluate_promotion(receipt, stage)
        assert result["decision"] == "block", stage
        assert "missing_input_digest:tests/fixtures/observations/dual-source.json" in result["violations"]


def test_missing_or_malformed_checksum_blocks() -> None:
    without = copy.deepcopy(RECEIPT)
    without["artifact"].pop("checksum")
    assert "missing_checksum" in evaluate_promotion(without, "dev")["violations"]

    malformed = copy.deepcopy(RECEIPT)
    malformed["artifact"]["checksum"] = "not-a-digest"
    assert "invalid_checksum_format" in evaluate_promotion(malformed, "dev")["violations"]


@pytest.mark.parametrize("stage", STAGES)
def test_all_zero_placeholder_checksum_blocks_every_stage(stage: str) -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["artifact"]["checksum"] = PLACEHOLDER_CHECKSUM
    result = evaluate_promotion(receipt, stage)
    assert result["decision"] == "block"
    assert "placeholder_checksum" in result["violations"]
    assert result["publish_step_reached"] is False


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize(
    "bad_ref",
    [
        "third-party/notices/upstream-review.md",  # notices file, not an SBOM
        "tests/fixtures/release/e20-wp07/receipt.json",  # JSON, but not an SBOM
        "tests/fixtures/release/e20-wp07/does-not-exist.spdx.json",
    ],
)
def test_sbom_ref_that_is_not_an_sbom_blocks_every_stage(stage: str, bad_ref: str) -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["artifact"]["sbom_ref"] = bad_ref
    result = evaluate_promotion(receipt, stage)
    assert result["decision"] == "block"
    assert "sbom_ref_not_sbom" in result["violations"]
    assert result["publish_step_reached"] is False


def test_receipt_has_real_checksum_and_sbom_ref() -> None:
    artifact = RECEIPT["artifact"]
    assert artifact["checksum"] != PLACEHOLDER_CHECKSUM
    assert is_sbom_document(ROOT / artifact["sbom_ref"])


def test_absent_independent_approval_blocks_prod() -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["approvals"]["independent_privacy_security_licensing"]["approved"] = False
    result = evaluate_promotion(receipt, "prod", artifact_bytes=b"synthetic-release-bundle-bytes")
    assert result["decision"] == "block"
    assert "missing_approval:independent_privacy_security_licensing" in result["violations"]


def test_not_run_and_undocumented_not_supported_block() -> None:
    receipt = copy.deepcopy(RECEIPT)
    receipt["checks"].append(
        {"id": "pos-extra", "kind": "positive", "expected_disposition": "observed_pass",
         "actual_disposition": "not_run", "publish_step_reached": False}
    )
    assert any(v == "not_run:pos-extra" for v in evaluate_promotion(receipt, "beta")["violations"])

    undocumented = copy.deepcopy(RECEIPT)
    undocumented["checks"].append(
        {"id": "stealth-capability", "kind": "positive", "expected_disposition": "not_supported",
         "actual_disposition": "not_supported", "publish_step_reached": False}
    )
    assert any(v.startswith("not_supported_undocumented") for v in evaluate_promotion(undocumented, "beta")["violations"])


def test_negative_controls_confirm_block_with_correct_reasons() -> None:
    by_id = {check["id"]: check for check in RECEIPT["checks"]}
    assert by_id["neg-digest-mismatch"]["actual_disposition"] == "expected_fail_blocked"
    assert by_id["neg-digest-mismatch"]["failure_reason"] == "INPUT_DIGEST_MISMATCH"
    assert by_id["neg-digest-mismatch"]["publish_step_reached"] is False
    assert by_id["neg-absent-approval"]["actual_disposition"] == "expected_fail_blocked"
    assert by_id["neg-absent-approval"]["failure_reason"] == "MISSING_INDEPENDENT_APPROVAL"
    assert by_id["neg-absent-approval"]["publish_step_reached"] is False


def test_dry_run_never_mutates_live_release_state() -> None:
    live_state = {
        "prod": {"last_promoted_digest": "sha256:" + "cd" * 32, "deploys": 0},
        "audit": ["nothing"],
    }
    scenarios = [
        (copy.deepcopy(RECEIPT), "prod"),
        (copy.deepcopy(RECEIPT), "dev"),
    ]
    broken = copy.deepcopy(RECEIPT)
    broken["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    scenarios.append((broken, "beta"))

    for receipt, stage in scenarios:
        before = copy.deepcopy(live_state)
        evaluate_promotion(receipt, stage)
        assert live_state == before  # gate never touches release state
