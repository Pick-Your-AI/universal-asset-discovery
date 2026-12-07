"""Offline synthetic acceptance tests for UAD-E00-WP02-T02 (#153).

Validates tests/fixtures/planning/e00/repositories.json against the parent
repository-bootstrap contract (docs/planning/e00/test_e00_repositories.py and
docs/planning/e00/repositories.md). Python stdlib only (>= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "repositories.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_repositories.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "repositories.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E00-WP02-T02.md"


def _load_parent_contract():
    """Load the parent E00 WP02 T01 module with sys.modules registration first."""
    module_name = "uad_e00_wp02_t01_repositories"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_preconditions_and_synthetic_safety() -> None:
    """Fixture records explicit synthetic preconditions and zero live ops or secrets."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["contract_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E00-WP02-T02"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    preconditions = fixture["preconditions"]
    assert preconditions["offline_replay_only"] is True
    assert preconditions["live_operations"] is False
    assert preconditions["credentials_committed"] is False
    assert preconditions["device_or_user_telemetry"] is False
    assert preconditions["apply_requires_owner_approval"] is True
    assert len(preconditions["unsupported_or_blocked_conditions"]) >= 4

    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password", "client_secret"):
        assert marker not in raw_text, marker


def test_fixture_cases_replay_against_parent_contract() -> None:
    """Every positive, negative, and boundary fixture case matches the parent contract."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])

    case_ids = {case["case_id"] for case in fixture["cases"]}
    required_cases = {
        "missing_repo_creates",
        "matching_repo_reuses",
        "name_collision_blocks",
        "public_visibility_blocks",
        "settings_mismatch_blocks",
        "ruleset_mismatch_blocks",
        "name_collision_precedes_public_visibility",
        "unrelated_repo_present_still_creates",
    }
    assert required_cases <= case_ids

    for case in fixture["cases"]:
        api = parent.SyntheticRepoApi(case["repos"])
        plan = parent.dry_run(desired, api)
        assert plan.decision == case["expected_decision"], case["case_id"]
        if "expected_operations" in case:
            assert list(plan.operations) == case["expected_operations"], case["case_id"]
        if "expected_reason" in case:
            assert plan.reason == case["expected_reason"], case["case_id"]
        if plan.decision != "create":
            assert plan.operations == (), case["case_id"]
        assert not any(entry.startswith("create_repo:") for entry in api.op_log), case["case_id"]


def test_second_dry_run_produces_zero_operations_and_matches_evidence() -> None:
    """Second dry-run after owner-approved apply produces zero operations (idempotent)."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]["second_dry_run_idempotency"]
    expected = evidence["expected"]
    observed = evidence["observed"]

    case = next(c for c in fixture["cases"] if c["case_id"] == evidence["input"]["case_id"])
    desired = parent.DesiredRepo(**fixture["desired"])
    api = parent.SyntheticRepoApi(case["repos"])

    first_plan = parent.dry_run(desired, api)
    assert first_plan.decision == expected["first_decision"] == observed["first_decision"]
    assert list(first_plan.operations) == expected["first_operations"] == observed["first_operations"]
    assert sum(1 for entry in api.op_log if entry.startswith("create_repo:")) == expected["create_calls_during_dry_runs"]

    parent.apply(first_plan, desired, api, approved=evidence["input"]["apply_approved"])
    create_calls_after_apply = sum(1 for entry in api.op_log if entry.startswith("create_repo:"))
    assert create_calls_after_apply == observed["apply_create_calls"] == 1

    log_len_before_second = len(api.op_log)
    second_plan = parent.dry_run(desired, api)
    second_dry_run_log = api.op_log[log_len_before_second:]

    assert second_plan.decision == expected["second_decision"] == observed["second_decision"]
    assert list(second_plan.operations) == expected["second_operations"] == observed["second_operations"] == []
    assert sum(1 for entry in second_dry_run_log if entry.startswith("create_repo:")) == 0


def test_failure_and_refusal_states_block_and_refuse_apply() -> None:
    """Name collision, public visibility, settings mismatch, and unapproved apply all block/refuse."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    cases_by_id = {case["case_id"]: case for case in fixture["cases"]}
    failures = fixture["acceptance_evidence"]["failure_and_refusal_states"]

    assert {entry["failure_id"] for entry in failures} >= {
        "unapproved_create_apply",
        "blocked_name_collision_apply",
        "blocked_public_visibility_apply",
        "blocked_settings_mismatch_apply",
    }

    for entry in failures:
        case = cases_by_id[entry["case_id"]]
        api = parent.SyntheticRepoApi(case["repos"])
        plan = parent.dry_run(desired, api)
        expected = entry["expected"]
        observed = entry["observed"]

        assert plan.decision == expected["dry_run_decision"] == observed["dry_run_decision"]
        if "reason" in expected:
            assert plan.reason == expected["reason"] == observed["reason"]

        try:
            parent.apply(plan, desired, api, approved=entry["apply_approved"])
        except parent.OwnerApprovalRequiredError as exc:
            error_name = type(exc).__name__
            assert error_name == expected["error"] == observed["error"]
        else:
            raise AssertionError(f"Expected OwnerApprovalRequiredError for {entry['failure_id']}")

        create_writes = sum(1 for log in api.op_log if log.startswith("create_repo:"))
        assert create_writes == expected["create_writes"] == observed["create_writes"] == 0


def test_work_item_and_contract_doc_alignment() -> None:
    """Deliverable fixture and core invariants align with UAD-E00-WP02-T02 and repositories.md."""
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e00/repositories.json" in work_item
    assert FIXTURE_PATH.is_file()
    for phrase in ("idempotent", "owner-approved", "name collision", "Public visibility"):
        assert phrase in doc, phrase
