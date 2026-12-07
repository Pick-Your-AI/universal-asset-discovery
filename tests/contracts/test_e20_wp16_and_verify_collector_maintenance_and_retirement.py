"""Contract tests for collector compatibility maintenance and retirement (UAD-E20-WP16-T01, #1519).

Covers UAD-E20-WP16 (#1514), UAD-E20-WP16-T01 (#1519), ST01 (#1525), and ST02 (#1526):
- Independently compares docs/release/collector-compatibility.md with
  tests/fixtures/release/e20-wp16/receipt.json, including unknown/rejected cases.
- Verifies every changed source contract across all seven onboarded adapters
  (boinc, foldingathome, fleet, osquery, apple-mdm, android, network) records
  independent fixture evidence, permission requirements, and retirement/migration paths.
- Replays additive field, missing field, absent=unknown, and retired API fixtures
  against both the prior (1.0.0) and current (1.1.0) compatibility matrices.
- Verifies fail-closed blocking on failed negative controls, missing required fields,
  absent adapters/versions/platforms/APIs, digest mismatches, boundary violations,
  and guarantees synthetic evidence never grants operational approval.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "collector-compatibility.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp16" / "receipt.json"
MODULE_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp16_and_verify_collector_maintenance_and_retirement",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_evaluator()
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")
PRIOR_MATRIX = RECEIPT["compatibility_matrices"]["prior"]
CURRENT_MATRIX = RECEIPT["compatibility_matrices"]["current"]


# --- 1. Receipt & runbook independent comparison (ST01 / ST02) --------------


def test_receipt_verifies_cleanly_against_repo_inputs() -> None:
    result = ev.validate_maintenance_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_runbook_and_receipt_agree_on_decisions_digests_adapters_and_controls() -> None:
    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["owner"] in RUNBOOK
    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK
    assert PRIOR_MATRIX["matrix_version"] in RUNBOOK
    assert CURRENT_MATRIX["matrix_version"] in RUNBOOK

    for disposition in ev.VALID_DISPOSITIONS:
        assert disposition in RUNBOOK

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in RUNBOOK

    for contract in RECEIPT["changed_source_contracts"]:
        assert contract["adapter_id"] in RUNBOOK
        assert contract["owner"] in RUNBOOK
        assert contract["retirement_and_migration_path"]["migration_target"] in RUNBOOK

    for item in RECEIPT["checklist"]:
        assert item["id"] in RUNBOOK
        assert item["owner"] in RUNBOOK
        assert item["actual_disposition"] in RUNBOOK

    for fx in RECEIPT["replay_fixtures"]:
        assert fx["id"] in RUNBOOK
        assert fx["prior_outcome"]["classification"] in RUNBOOK
        assert fx["current_outcome"]["classification"] in RUNBOOK

    for ctrl in RECEIPT["controls"]:
        assert ctrl["id"] in RUNBOOK
        assert ctrl["owner"] in RUNBOOK
        assert ctrl["actual_disposition"] in RUNBOOK

    for ncc_id in RECEIPT["non_covered_cases"]:
        assert ncc_id in RUNBOOK


def test_independently_compare_runbook_unknown_and_rejected_cases() -> None:
    rejected = [
        c for c in RECEIPT["controls"] if c["expected_disposition"] == "expected_fail_blocked"
    ]
    assert len(rejected) >= 5
    for ctrl in rejected:
        res = ev.evaluate_fixture_against_matrix(CURRENT_MATRIX, ctrl["fixture"])
        assert res["disposition"] == "expected_fail_blocked"
        assert res["classification"] == ctrl["expected_classification"]
        assert res["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["expected_disposition"] in RUNBOOK

    unknown_ctrl = next(
        c for c in rejected if c["id"] == "neg-absent-adapter-or-platform-unknown"
    )
    res_unknown = ev.evaluate_fixture_against_matrix(CURRENT_MATRIX, unknown_ctrl["fixture"])
    assert res_unknown["state"] == "unknown"
    assert res_unknown["classification"] == "refuse_unknown"


def test_operational_approval_never_granted_from_synthetic_receipt() -> None:
    res = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
    assert res["approved"] is False
    assert "synthetic_evidence_only" in res["reasons"]
    assert "non_covered_cases_present" in res["reasons"]
    assert any(r.startswith("incomplete_for_ops:") for r in res["reasons"])


# --- 2. Changed source contracts completeness (AC-1) ------------------------


def test_all_seven_onboarded_adapters_record_evidence_permissions_and_retirement() -> None:
    contracts = RECEIPT["changed_source_contracts"]
    ids = {c["adapter_id"] for c in contracts}
    assert ids == set(ev.ONBOARDED_ADAPTERS)
    assert ev.validate_changed_source_contracts(RECEIPT, root=ROOT) == []


@pytest.mark.parametrize(
    ("mutator", "expected_violation_prefix"),
    [
        (
            lambda c: c.__setitem__("independent_fixture_evidence", []),
            "changed_contract_missing_fixture_evidence:",
        ),
        (
            lambda c: c["permission_requirements"].__setitem__("read_only_only", False),
            "changed_contract_not_read_only:",
        ),
        (
            lambda c: c["permission_requirements"].__setitem__("collection_scope", "hardware_catalog"),
            "changed_contract_collection_scope_not_user_data:",
        ),
        (
            lambda c: c["retirement_and_migration_path"].__setitem__("migration_target", ""),
            "changed_contract_incomplete_retirement_path:",
        ),
        (
            lambda c: c.__setitem__("owner", ""),
            "changed_contract_missing_owner:",
        ),
    ],
)
def test_incomplete_changed_source_contract_fails_closed(
    mutator, expected_violation_prefix: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered["changed_source_contracts"][0])
    res = ev.validate_maintenance_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith(expected_violation_prefix) for v in res["violations"])


# --- 3. Prior vs current matrix replay (TR-1: additive, missing, retired) ---


def test_replay_additive_field_against_prior_and_current_matrices() -> None:
    additive = [fx for fx in RECEIPT["replay_fixtures"] if fx["kind"] == "additive_field"]
    assert len(additive) >= 2
    for fx in additive:
        replayed = ev.replay_prior_and_current(PRIOR_MATRIX, CURRENT_MATRIX, fx)
        assert replayed["prior"]["compatible"] is True
        assert replayed["prior"]["classification"] == "compatible_additive_unknown_preserved"
        assert replayed["prior"]["unknown_fields"]
        assert replayed["prior"]["quality_state"] == "unknown"

        assert replayed["current"]["compatible"] is True
        assert replayed["current"]["classification"] == "compatible_additive_recognized"
        assert replayed["current"]["unknown_fields"] == []
        assert replayed["current"]["quality_state"] == "observed"
        assert replayed["operational_approval_granted"] is False


def test_replay_missing_field_against_prior_and_current_matrices() -> None:
    missing_req = next(
        fx for fx in RECEIPT["replay_fixtures"] if fx["id"] == "RPL-MISSING-REQUIRED-OSQUERY"
    )
    replayed_req = ev.replay_prior_and_current(PRIOR_MATRIX, CURRENT_MATRIX, missing_req)
    for phase in ("prior", "current"):
        assert replayed_req[phase]["compatible"] is False
        assert replayed_req[phase]["disposition"] == "expected_fail_blocked"
        assert replayed_req[phase]["classification"] == "refuse_missing_required_field"
        assert replayed_req[phase]["state"] == "unknown"
        assert replayed_req[phase]["missing_fields"] == ["source_record_id"]

    missing_cap = next(
        fx for fx in RECEIPT["replay_fixtures"] if fx["id"] == "RPL-MISSING-CAPABILITY-FAH-GPU"
    )
    replayed_cap = ev.replay_prior_and_current(PRIOR_MATRIX, CURRENT_MATRIX, missing_cap)
    for phase in ("prior", "current"):
        assert replayed_cap[phase]["compatible"] is True
        assert replayed_cap[phase]["disposition"] == "observed_pass"
        assert replayed_cap[phase]["classification"] == "partial_unknown_fields"
        assert replayed_cap[phase]["unknown_fields"] == ["gpu_memory_bytes"]
        assert replayed_cap[phase]["quality_state"] == "unknown"


def test_replay_retired_api_against_prior_and_current_matrices() -> None:
    perm_retired = next(
        fx for fx in RECEIPT["replay_fixtures"] if fx["id"] == "RPL-RETIRED-FAH-V7-TCP"
    )
    replayed_perm = ev.replay_prior_and_current(PRIOR_MATRIX, CURRENT_MATRIX, perm_retired)
    for phase in ("prior", "current"):
        assert replayed_perm[phase]["compatible"] is False
        assert replayed_perm[phase]["disposition"] == "expected_fail_blocked"
        assert replayed_perm[phase]["classification"] == "refuse_retired"
        assert replayed_perm[phase]["state"] == "retired"
        assert replayed_perm[phase]["migration_target"] == "bastet_ws_v8_5_readonly"

    transitioning = next(
        fx for fx in RECEIPT["replay_fixtures"] if fx["id"] == "RPL-RETIRED-FLEET-V4-50-TRANSITION"
    )
    replayed_trans = ev.replay_prior_and_current(PRIOR_MATRIX, CURRENT_MATRIX, transitioning)
    assert replayed_trans["prior"]["compatible"] is True
    assert replayed_trans["prior"]["classification"] == "deprecated_migration_required"
    assert replayed_trans["prior"]["state"] == "deprecated"
    assert replayed_trans["prior"]["migration_target"] == "fleet_rest_v4_62_readonly"

    assert replayed_trans["current"]["compatible"] is False
    assert replayed_trans["current"]["disposition"] == "expected_fail_blocked"
    assert replayed_trans["current"]["classification"] == "refuse_retired"
    assert replayed_trans["current"]["state"] == "retired"
    assert replayed_trans["current"]["migration_target"] == "fleet_rest_v4_62_readonly"


@pytest.mark.parametrize(
    ("overrides", "expected_reason_prefix"),
    [
        ({"adapter_id": "nonexistent-adapter"}, "absent_adapter_means_unknown:"),
        ({"collector_version": "99.99.99"}, "absent_collector_version_means_unknown:"),
        ({"collector_version": ""}, "absent_collector_version_means_unknown"),
        ({"platform": "plan9-mips"}, "absent_platform_means_unknown:"),
        ({"platform": ""}, "absent_platform_means_unknown"),
        ({"api_surface": "unregistered_rpc_v9"}, "absent_api_surface_means_unknown:"),
        ({"api_surface": ""}, "absent_api_surface_means_unknown"),
    ],
)
def test_absence_always_means_unknown_in_both_matrices(
    overrides: dict, expected_reason_prefix: str
) -> None:
    base = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "linux-x86_64",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": [
            "source_id",
            "source_record_id",
            "device_id",
            "observed_at",
            "collector_version",
            "schema_version",
        ],
    }
    fixture = {**base, **overrides}
    for mat in (PRIOR_MATRIX, CURRENT_MATRIX):
        res = ev.evaluate_fixture_against_matrix(mat, fixture)
        assert res["compatible"] is False
        assert res["state"] == "unknown"
        assert res["quality_state"] == "unknown"
        assert res["absent_means_unknown"] is True
        assert res["classification"] == "refuse_unknown"
        assert res["disposition"] == "expected_fail_blocked"
        assert any(r.startswith(expected_reason_prefix) for r in res["reasons"])


def test_explicit_unsupported_platform_distinguished_from_unknown() -> None:
    fixture = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "ios",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": [
            "source_id",
            "source_record_id",
            "device_id",
            "observed_at",
            "collector_version",
            "schema_version",
        ],
    }
    res = ev.evaluate_fixture_against_matrix(CURRENT_MATRIX, fixture)
    assert res["compatible"] is False
    assert res["state"] == "not_supported"
    assert res["disposition"] == "not_supported"
    assert res["classification"] == "refuse_not_supported"


# --- 4. Architectural, passive & receipt fail-closed gates ------------------


@pytest.mark.parametrize(
    ("overrides", "expected_classification", "expected_disposition"),
    [
        ({"compute_opt_in": True}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"action": "fold"}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"action": "run_benchmarks"}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"action": "snmp_set"}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"target_collection": "hardware_catalog"}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"target_collection": "software_catalog"}, "refuse_boundary_violation", "expected_fail_blocked"),
        ({"permission_granted": False}, "refuse_permission_denied", "expected_fail_blocked"),
        ({"targets_live_user_or_device": True}, "refuse_not_supported", "not_supported"),
        ({"environment": "production"}, "refuse_not_supported", "not_supported"),
    ],
)
def test_architectural_passive_and_permission_boundaries_fail_closed(
    overrides: dict, expected_classification: str, expected_disposition: str
) -> None:
    fixture = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "linux-x86_64",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": [
            "source_id",
            "source_record_id",
            "device_id",
            "observed_at",
            "collector_version",
            "schema_version",
        ],
        **overrides,
    }
    res = ev.evaluate_fixture_against_matrix(CURRENT_MATRIX, fixture)
    assert res["compatible"] is False
    assert res["classification"] == expected_classification
    assert res["disposition"] == expected_disposition
    assert res["operational_approval_granted"] is False


def test_failed_negative_control_blocks_entire_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["controls"] if c["kind"] == "negative_control")
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_maintenance_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any("failed_negative_control_blocks_receipt" in v for v in res["violations"])


def test_tampered_digest_unknown_disposition_or_not_run_as_pass_blocks_receipt() -> None:
    bad_digest = copy.deepcopy(RECEIPT)
    bad_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "0" * 64
    res_digest = ev.validate_maintenance_receipt(bad_digest, root=ROOT)
    assert res_digest["valid"] is False
    assert "input_digest_mismatch:schemas/observations/v1.json" in res_digest["violations"]

    bad_disp = copy.deepcopy(RECEIPT)
    bad_disp["controls"][0]["actual_disposition"] = "assumed_pass"
    res_disp = ev.validate_maintenance_receipt(bad_disp, root=ROOT)
    assert res_disp["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res_disp["violations"])

    bad_ops = copy.deepcopy(RECEIPT)
    bad_ops["operational_approval_granted"] = True
    res_ops = ev.validate_maintenance_receipt(bad_ops, root=ROOT)
    assert res_ops["valid"] is False
    assert "operational_approval_must_be_false" in res_ops["violations"]

    bad_ncc = copy.deepcopy(RECEIPT)
    deferred = next(c for c in bad_ncc["controls"] if c["kind"] == "deferred")
    deferred["actual_disposition"] = "observed_pass"
    res_ncc = ev.validate_maintenance_receipt(bad_ncc, root=ROOT)
    assert res_ncc["valid"] is False
    assert any("disposition_mismatch:" in v for v in res_ncc["violations"])
