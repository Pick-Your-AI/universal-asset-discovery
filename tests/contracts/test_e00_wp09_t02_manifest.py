"""Offline contract tests for E00 project manifest acceptance fixture (#167, #201).

Validates synthetic positive, negative, and boundary acceptance cases in
tests/fixtures/planning/e00/manifest.json against the parent contract validator
in docs/planning/e00/test_e00_manifest.py and docs/planning/e00/manifest.md.
Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "manifest.json"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_manifest.py"
MANIFEST_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "manifest.md"

_FORBIDDEN_SECRET_PATTERNS = ("ghp_", "github_pat_", "BEGIN PRIVATE KEY")
_FORBIDDEN_TELEMETRY_KEYS = {
    "device_id",
    "mac_address",
    "serial_number",
    "hardware_serial",
    "hostname",
    "user_email",
    "ip_address",
}


def _load_parent_contract() -> Any:
    """Load the parent T01 manifest contract module with sys.modules registered pre-exec."""
    mod_name = "e00_wp09_t01_manifest_contract"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _iter_all_cases(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    return [*fixture["cases"], *fixture["boundary_cases"]]


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_CONTRACT_PATH.is_file()
    assert MANIFEST_DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_no_telemetry_or_live_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "manifest.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["declared_repository"] == "Pick-Your-AI/universal-asset-discovery"

    preconditions = fixture["preconditions"]
    assert preconditions["network_access"] == "disabled"
    assert preconditions["live_operations_allowed"] is False
    assert preconditions["validator_mode"] == "read_only"
    assert preconditions["declared_repository"] == fixture["declared_repository"]
    assert "1.0.0" in preconditions["supported_schema_versions"]
    assert "live_project_mutation" in preconditions["unsupported_operations"]

    rendered = json.dumps(fixture)
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in rendered, marker

    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), found_keys & _FORBIDDEN_TELEMETRY_KEYS


def test_t01_core_cases_preserved_and_validated() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]

    assert len(fixture["cases"]) == 7
    for case in fixture["cases"]:
        errors = parent.validate_manifest(case["manifest"], declared_repo)
        assert errors == case["expected"]["errors"], case["case_id"]
        if "observed" in case:
            diff = parent.render_diff(case["manifest"]["planned"], case["observed"])
            assert len(diff["diff_lines"]) == case["expected"]["diff_lines"], case["case_id"]
            assert diff["match_count"] == case["expected"]["match_count"], case["case_id"]
            assert diff["drift_count"] == case["expected"]["drift_count"], case["case_id"]
            assert diff["observed_only"] == case["expected"]["observed_only"], case["case_id"]


def test_boundary_cases_validated_against_parent_contract() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]

    assert len(fixture["boundary_cases"]) >= 7
    for case in fixture["boundary_cases"]:
        pre = case["preconditions"]
        assert pre["read_only"] is True, case["case_id"]
        assert pre["live_operations_allowed"] is False, case["case_id"]

        errors = parent.validate_manifest(case["manifest"], declared_repo)
        assert errors == case["expected"]["errors"], case["case_id"]
        assert errors == case["observed_outcome"]["errors"], case["case_id"]
        assert case["observed_outcome"]["read_only_enforced"] is True, case["case_id"]
        assert case["observed_outcome"]["live_operations_executed"] == 0, case["case_id"]

        if "observed" in case:
            diff = parent.render_diff(case["manifest"]["planned"], case["observed"])
            assert len(diff["diff_lines"]) == case["expected"]["diff_lines"], case["case_id"]
            assert diff["match_count"] == case["expected"]["match_count"], case["case_id"]
            assert diff["drift_count"] == case["expected"]["drift_count"], case["case_id"]
            assert diff["observed_only"] == case["expected"]["observed_only"], case["case_id"]


def test_reject_duplicate_stable_keys() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    by_id = {c["case_id"]: c for c in _iter_all_cases(fixture)}

    dup_case = by_id["MANIFEST-002-DUPLICATE-STABLE-KEYS-REJECTED"]
    assert parent.validate_manifest(dup_case["manifest"], declared_repo) == ["duplicate_stable_key"]

    unique_list_case = by_id["MANIFEST-012-UNIQUE-LIST-PLANNED-KEYS-ACCEPTED"]
    assert parent.validate_manifest(unique_list_case["manifest"], declared_repo) == []

    mutated = copy.deepcopy(unique_list_case["manifest"])
    mutated["planned"].append({"key": "title", "value": "Duplicate Title"})
    assert parent.validate_manifest(mutated, declared_repo) == ["duplicate_stable_key"]


def test_reject_wrong_repo() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    by_id = {c["case_id"]: c for c in _iter_all_cases(fixture)}

    wrong_case = by_id["MANIFEST-003-WRONG-REPO-REJECTED"]
    assert parent.validate_manifest(wrong_case["manifest"], declared_repo) == ["wrong_repo"]

    mutated = copy.deepcopy(by_id["MANIFEST-001-VALID-MANIFEST-ACCEPTED"]["manifest"])
    mutated["repo"] = "Synthetic-Org/unrelated-repo-example"
    assert parent.validate_manifest(mutated, declared_repo) == ["wrong_repo"]


def test_reject_accidental_live_mode_defaults_and_read_only_boundary() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    by_id = {c["case_id"]: c for c in _iter_all_cases(fixture)}

    missing_live_case = by_id["MANIFEST-004-LIVE-MODE-NEVER-DEFAULTED"]
    assert "live_mode" not in missing_live_case["manifest"]
    assert parent.validate_manifest(missing_live_case["manifest"], declared_repo) == [
        "explicit_live_mode_required"
    ]

    explicit_live_case = by_id["MANIFEST-010-EXPLICIT-LIVE-MODE-READ-ONLY-BOUNDARY"]
    assert explicit_live_case["manifest"]["live_mode"] is True
    assert parent.validate_manifest(explicit_live_case["manifest"], declared_repo) == []
    assert explicit_live_case["expected"]["apply_allowed"] is False
    assert explicit_live_case["failure_state"]["live_apply_blocked"] is True
    assert explicit_live_case["failure_state"]["apply_blocked"] is True
    assert explicit_live_case["observed_outcome"]["status"] == "validated_read_only_not_live_pass"
    assert explicit_live_case["observed_outcome"]["live_operations_executed"] == 0


def test_reject_unknown_keys_schema_version_secrets_approvals_and_multi_gate() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    by_id = {c["case_id"]: c for c in _iter_all_cases(fixture)}

    expected_single_gates = {
        "MANIFEST-005-SECRET-MARKERS-REJECTED": ["secret_marker"],
        "MANIFEST-007-APPROVALS-REQUIRED": ["approvals_required"],
        "MANIFEST-008-UNKNOWN-TOP-LEVEL-KEY-REJECTED": ["unknown_key"],
        "MANIFEST-009-INVALID-SCHEMA-VERSION-REJECTED": ["invalid_schema_version"],
        "MANIFEST-014-SECRET-MARKER-IN-APPROVALS-REJECTED": ["secret_marker"],
    }
    for case_id, expected_errors in expected_single_gates.items():
        case = by_id[case_id]
        assert parent.validate_manifest(case["manifest"], declared_repo) == expected_errors, case_id

    multi = by_id["MANIFEST-011-MULTI-GATE-REJECTION-BOUNDARY"]
    assert parent.validate_manifest(multi["manifest"], declared_repo) == [
        "unknown_key",
        "invalid_schema_version",
        "wrong_repo",
        "explicit_live_mode_required",
        "duplicate_stable_key",
        "approvals_required",
    ]


def test_diff_rendering_value_drift_and_clean_match_boundary() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    by_id = {c["case_id"]: c for c in _iter_all_cases(fixture)}

    drift_case = by_id["MANIFEST-013-VALUE-DRIFT-DIFF-RENDERED"]
    diff = parent.render_diff(drift_case["manifest"]["planned"], drift_case["observed"])
    assert diff["match_count"] == 1
    assert diff["drift_count"] == 1
    assert diff["observed_only"] == []
    assert diff["diff_lines"] == [
        'key=title: planned="Synthetic Title" observed="Synthetic Title" -> match',
        'key=visibility: planned="private" observed="public" -> drift',
    ]

    clean_observed = copy.deepcopy(drift_case["manifest"]["planned"])
    clean_diff = parent.render_diff(drift_case["manifest"]["planned"], clean_observed)
    assert clean_diff["match_count"] == 2
    assert clean_diff["drift_count"] == 0
    assert clean_diff["observed_only"] == []


def test_observed_outcomes_recorded_separately_for_all_cases() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    all_cases = _iter_all_cases(fixture)
    outcomes = fixture["observed_outcomes"]

    assert set(outcomes) == {c["case_id"] for c in all_cases}
    for case in all_cases:
        cid = case["case_id"]
        record = outcomes[cid]
        actual_errors = parent.validate_manifest(case["manifest"], declared_repo)
        assert record["expected"]["errors"] == case["expected"]["errors"], cid
        assert record["observed_outcome"]["errors"] == actual_errors, cid
        assert record["observed_outcome"]["read_only_enforced"] is True, cid
        assert record["observed_outcome"]["live_operations_executed"] == 0, cid
        assert record["failure_state"]["apply_blocked"] is True, cid
        if actual_errors:
            assert record["failure_state"]["rejected"] is True, cid
        else:
            assert record["failure_state"]["rejected"] is False, cid


def test_validation_is_pure_and_fixture_digest_is_unchanged() -> None:
    parent = _load_parent_contract()
    before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    for case in _iter_all_cases(fixture):
        parent.validate_manifest(case["manifest"], fixture["declared_repository"])
        if "observed" in case and isinstance(case["manifest"].get("planned"), dict):
            parent.render_diff(case["manifest"]["planned"], case["observed"])

    assert fixture == snapshot
    after_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert before_digest == after_digest
