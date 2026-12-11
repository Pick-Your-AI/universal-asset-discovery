"""Offline stdlib-only contract tests for UAD-E20-WP07-T01-ST01 (#1497).

Independently compares the release automation runbook
(``docs/release/automation.md``) with the synthetic promotion pipeline dry-run
receipt (``tests/fixtures/release/e20-wp07/receipt.json``) and exercises every
positive, negative, ``not_run``, ``not_supported``, unknown, and rejected case
against the parent T01 evaluator (``tests/contracts/test_promotion_pipeline.py``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic evidence only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "automation.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "receipt.json"
T01_MODULE_PATH = ROOT / "tests" / "contracts" / "test_promotion_pipeline.py"


def _load_t01_module(module_name: str, file_path: Path) -> Any:
    """Load the parent T01 module, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_t01_module("test_promotion_pipeline", T01_MODULE_PATH)
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

DISPOSITION_STATES = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)


def _evaluate_offline(
    receipt: Any,
    stage: str,
    *,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run T01.evaluate_promotion with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return T01.evaluate_promotion(receipt, stage, artifact_bytes=artifact_bytes)


def _verifiable_prod_receipt() -> tuple[dict[str, Any], bytes]:
    """Build a synthetic prod-verifiable copy of RECEIPT with matching bytes."""
    bundle = b"synthetic-e20-wp07-st01-bundle-payload"
    receipt = copy.deepcopy(RECEIPT)
    receipt["artifact"]["checksum"] = "sha256:" + hashlib.sha256(bundle).hexdigest()
    receipt["artifact"].pop("checksum_note", None)
    return receipt, bundle


# --- 1. Runbook evidence format & disposition distinction -------------------


def test_runbook_documents_evidence_format_dispositions_and_dry_run_scope() -> None:
    assert "UAD-E20-WP07-T01 (#1474)" in RUNBOOK
    assert "#1497" in RUNBOOK
    assert "RELEASE_MANAGER" in RUNBOOK
    assert "tests/fixtures/release/e20-wp07/receipt.json" in RUNBOOK
    assert "tests/contracts/test_promotion_pipeline.py" in RUNBOOK
    assert "implicit_deploy_allowed: false" in RUNBOOK
    assert "evaluate_promotion(receipt, stage, artifact_bytes=None)" in RUNBOOK

    # Every disposition state is explicitly documented and distinguished.
    for disposition in DISPOSITION_STATES:
        assert f"`{disposition}`" in RUNBOOK

    # Pass is never inferred from silence; not_run blocks prod; not_supported
    # is captured in non_covered_cases.
    assert "pass is never inferred from silence" in RUNBOOK
    assert "blocks production promotion" in RUNBOOK
    assert "non_covered_cases" in RUNBOOK


def test_runbook_documents_all_stages_and_fail_closed_refusals() -> None:
    for stage in T01.STAGES:
        assert f"`{stage}`" in RUNBOOK
    for refusal in (
        "digest_mismatch",
        "unverified_artifact",
        "artifact_digest_mismatch",
        "missing_approval:*",
        "`not_run`",
        "`not_supported`",
    ):
        assert refusal in RUNBOOK


# --- 2. Independent comparison: docs/release/automation.md vs receipt.json --


def test_runbook_and_receipt_independently_agree_on_decision_and_controls() -> None:
    assert RECEIPT["work_item"] == "UAD-E20-WP07-T01"
    assert "UAD-E20-WP07-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert "RELEASE_MANAGER" in RUNBOOK
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["overall_decision"] == "staging_dry_run_recorded_no_operational_approval"
    assert "operational approval is not granted" in json.dumps(RECEIPT).lower() or (
        RECEIPT["overall_decision"].endswith("no_operational_approval")
    )
    assert "never grants operational approval" in RUNBOOK

    # Negative control IDs and non-covered reasons appear in both artifacts.
    by_id = {c["id"]: c for c in RECEIPT["checks"]}
    assert set(by_id) == {
        "pos-input-digest-and-approval",
        "neg-digest-mismatch",
        "neg-absent-approval",
        "live-cloud-staging-deploy",
    }
    assert "`neg-digest-mismatch`" in RUNBOOK
    assert "`neg-absent-approval`" in RUNBOOK

    # Each check's expected and actual dispositions match and use valid states.
    for check in RECEIPT["checks"]:
        assert check["expected_disposition"] in DISPOSITION_STATES
        assert check["actual_disposition"] in DISPOSITION_STATES
        assert check["actual_disposition"] == check["expected_disposition"]
        assert check["publish_step_reached"] is False

    # Runbook Section 4 non-covered items match receipt.json non_covered_cases.
    non_covered_joined = "\n".join(RECEIPT["non_covered_cases"])
    for keyword in ("M6", "1A", "2A", "ADR 0003"):
        assert keyword in non_covered_joined
        assert keyword in RUNBOOK


def test_receipt_reviewed_path_artifact_provenance_sbom_and_6a_approvals() -> None:
    artifact = RECEIPT["artifact"]
    assert artifact["artifact_id"] == "uad-alpha-synthetic-bundle-0.1.0"
    assert T01.SHA256_RE.fullmatch(artifact["checksum"])
    assert artifact["checksum"] != T01.PLACEHOLDER_CHECKSUM
    assert "synthetic bundle" in artifact["checksum_note"]
    assert (ROOT / artifact["sbom_ref"]).is_file()
    assert T01.is_sbom_document(ROOT / artifact["sbom_ref"])
    provenance_doc, _, anchor = artifact["provenance_ref"].partition("#")
    assert (ROOT / provenance_doc).is_file()
    assert anchor == RECEIPT["dry_run_id"]
    assert artifact["slsa_provenance_ref"] == "https://slsa.dev/spec/v1.0/provenance"
    assert artifact["build_identity"]["mode"] == "dry-run"
    assert "synthetic" in artifact["build_identity"]["scope"]
    assert artifact["staging_receipt_id"] == "staging-synthetic-dry-run-001"

    # Explicit 6A multi-party approvals with distinct roles scoped to synthetic dry run.
    approvals = RECEIPT["approvals"]
    assert set(approvals) == set(T01.APPROVAL_KEYS)
    roles = {approvals[key]["role"] for key in T01.APPROVAL_KEYS}
    assert len(roles) == len(T01.APPROVAL_KEYS)
    for key in T01.APPROVAL_KEYS:
        assert approvals[key]["approved"] is True
        assert approvals[key]["scope"] == "synthetic-dry-run-only"

    # Pinned input digests match actual repo files.
    for rel_path in T01.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"]
        assert T01.sha256_of(ROOT / rel_path) == RECEIPT["input_digests"][rel_path]


# --- 3. Positive, negative, unknown, and rejected cases via T01 evaluator ---


@pytest.mark.parametrize("stage", ["dev", "alpha", "beta"])
def test_positive_dry_run_promotes_only_through_staging_without_publish(stage: str) -> None:
    result = _evaluate_offline(copy.deepcopy(RECEIPT), stage)
    assert result["stage"] == stage
    assert result["decision"] == "promote"
    assert result["violations"] == []
    assert result["publish_step_reached"] is False


def test_prod_blocks_synthetic_placeholder_and_promotes_only_with_verified_bytes() -> None:
    blocked = _evaluate_offline(copy.deepcopy(RECEIPT), "prod")
    assert blocked["decision"] == "block"
    assert "unverified_artifact" in blocked["violations"]
    assert blocked["publish_step_reached"] is False

    verifiable, bundle = _verifiable_prod_receipt()
    promoted = _evaluate_offline(verifiable, "prod", artifact_bytes=bundle)
    assert promoted["decision"] == "promote"
    assert promoted["violations"] == []
    assert promoted["publish_step_reached"] is False

    # Rejected artifact bytes (digest mismatch) fail closed at prod.
    rejected_bytes = _evaluate_offline(verifiable, "prod", artifact_bytes=b"tampered-bytes")
    assert rejected_bytes["decision"] == "block"
    assert "artifact_digest_mismatch" in rejected_bytes["violations"]
    assert rejected_bytes["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01.STAGES)
@pytest.mark.parametrize("input_path", T01.REQUIRED_INPUT_PATHS)
def test_negative_control_digest_mismatch_blocks_every_stage(stage: str, input_path: str) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["input_digests"][input_path] = "sha256:" + "ef" * 32
    result = _evaluate_offline(mutated, stage)
    assert result["decision"] == "block"
    assert f"digest_mismatch:{input_path}" in result["violations"]
    assert result["publish_step_reached"] is False


@pytest.mark.parametrize("approval_key", T01.APPROVAL_KEYS)
def test_negative_control_absent_6a_approval_blocks_prod(approval_key: str) -> None:
    mutated, bundle = _verifiable_prod_receipt()
    mutated["approvals"][approval_key]["approved"] = False
    result = _evaluate_offline(mutated, "prod", artifact_bytes=bundle)
    assert result["decision"] == "block"
    assert f"missing_approval:{approval_key}" in result["violations"]
    assert result["publish_step_reached"] is False


@pytest.mark.parametrize("stage", ["alpha", "beta", "prod"])
def test_unknown_and_rejected_dispositions_block_promotion(stage: str) -> None:
    # 1) Unknown disposition token on a positive check is rejected.
    unknown_disp = copy.deepcopy(RECEIPT)
    unknown_disp["checks"].append(
        {
            "id": "pos-unknown-outcome",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": "unknown",
            "publish_step_reached": False,
        }
    )
    res_unknown = _evaluate_offline(unknown_disp, stage)
    assert res_unknown["decision"] == "block"
    assert "positive_not_observed:pos-unknown-outcome" in res_unknown["violations"]
    assert res_unknown["publish_step_reached"] is False

    # 2) not_run is never coerced to observed_pass; it blocks promotion.
    not_run = copy.deepcopy(RECEIPT)
    not_run["checks"].append(
        {
            "id": "pos-deferred-binary-sbom",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": "not_run",
            "publish_step_reached": False,
        }
    )
    res_not_run = _evaluate_offline(not_run, stage)
    assert res_not_run["decision"] == "block"
    assert "not_run:pos-deferred-binary-sbom" in res_not_run["violations"]
    assert "positive_not_observed:pos-deferred-binary-sbom" in res_not_run["violations"]
    assert res_not_run["publish_step_reached"] is False

    # 3) Undocumented not_supported (not marked out_of_scope and not in non_covered_cases) blocks.
    undoc = copy.deepcopy(RECEIPT)
    undoc["checks"].append(
        {
            "id": "undocumented-unsupported-target",
            "kind": "capability",
            "expected_disposition": "not_supported",
            "actual_disposition": "not_supported",
            "publish_step_reached": False,
        }
    )
    res_undoc = _evaluate_offline(undoc, stage)
    assert res_undoc["decision"] == "block"
    assert "not_supported_undocumented:undocumented-unsupported-target" in res_undoc["violations"]
    assert res_undoc["publish_step_reached"] is False

    # 4) Negative control that passes or reaches publish is rejected.
    bypassed_neg = copy.deepcopy(RECEIPT)
    bypassed_neg["checks"][1]["actual_disposition"] = "observed_pass"
    res_neg = _evaluate_offline(bypassed_neg, stage)
    assert res_neg["decision"] == "block"
    assert "negative_control_not_blocked:neg-digest-mismatch" in res_neg["violations"]
    assert res_neg["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01.STAGES)
def test_rejected_receipt_shape_and_implicit_deploy_fail_closed(stage: str) -> None:
    implicit = copy.deepcopy(RECEIPT)
    implicit["implicit_deploy_allowed"] = True
    res_implicit = _evaluate_offline(implicit, stage)
    assert res_implicit["decision"] == "block"
    assert "implicit_deploy" in res_implicit["violations"]
    assert res_implicit["publish_step_reached"] is False

    res_invalid = _evaluate_offline("not-a-receipt-dict", stage)
    assert res_invalid["decision"] == "block"
    assert res_invalid["violations"] == ["invalid_receipt"]
    assert res_invalid["publish_step_reached"] is False


def test_receipt_and_runbook_are_synthetic_only_without_credentials() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["dry_run_id"]
    assert "synthetic" in RECEIPT["version"]
